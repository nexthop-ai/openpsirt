// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/rating"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// Cell is one count of a query's answer, as a reader opens it: the count's
// column, the period it sits in or a range of periods, and the values of the
// breakdowns its series names. A breakdown it names no value of is every
// value, as a series summed over it draws.
type Cell struct {
	// Measure is the count's column, by its name; empty is the first.
	Measure string
	// From and Through are the periods, by the dates an answer writes them,
	// both included; Through empty is From alone. Over time only.
	From, Through string
	// Values is a value of each breakdown named, as a row writes it.
	Values map[string]string
	// Change asks for what changed between From and Through rather than one
	// count: on moves and code_moves every move of their periods, in both
	// directions; on backlog the difference between From's snapshot and
	// Through's.
	Change bool
}

// Counted is what a count counted: the table it was read from, the count
// the cell holds worked out from the rows, and a page of the rows.
type Counted struct {
	Table string
	// Count is the cell's count; Total is how many rows the list holds after
	// its narrowing, which is the count but for a count of distinct issues or
	// components, or a list narrowed.
	Count int64
	Total int
	Rows  []CountedRow
	// Moved is what a change holds of each move, in the catalog's order; on a
	// backlog's change, joined and left. Nil for a count.
	Moved []MovedCount
	// Between is the snapshots a backlog's change compares, by the dates the
	// answer writes them.
	Between [2]string
	// Summaries and Groups are the list's summaries and its rows grouped by
	// component, where the listing asks for them.
	Summaries []Summary
	Groups    []CountedGroup
}

// MovedCount is how many of a change's rows moved one way: a move, which way
// it takes the line, and whether the chart marks it rather than counting it.
type MovedCount struct {
	Move  string
	Out   bool
	Mark  bool
	Count int
}

// CountedRow is one row behind a count: a move, an issue at a component on
// the backlog, or an issue at a component open now.
type CountedRow struct {
	// Day is the day moved, or the snapshot read, as 2026-03-31; over
	// open_findings by opened_at, the day the earliest finding opened.
	Day string
	// Move is the move by its catalog value, on moves alone.
	Move string
	// Band is the severity band counted.
	Band string
	// FixReleased and Dismissed are the backlog's two facts, nil elsewhere.
	FixReleased, Dismissed *bool
	// Moment is the findings the row was read from.
	Moment finding.BurnMoment
	// Decision is the dismissal that moved it, zero where none did.
	Decision int64
	// Occurrences is how many open findings it holds, on open_findings.
	Occurrences int64
	// Run is the run that moved it, on moves and backlog where a listing
	// summarizes them: the one closing its finding on a move out, the one
	// opening it otherwise; zero for none.
	Run int64
	// Code is the code finding counted, on a code finding table alone, where
	// Moment is empty.
	Code *CodeCounted
}

// movesOf is the catalog's move for each move a burndown records.
var movesOf = map[string]string{
	finding.MovedNew: moveNew, finding.MovedReturned: moveReturned, finding.MovedFixed: moveFixed,
	finding.MovedDismissed: moveDismissed, finding.MovedBaseline: moveBaseline,
	finding.MovedRestored: moveReturnedAfterGap, finding.MovedDeparted: moveLeftNotDone,
}

// The moves of a backlog's change: an issue at a component in the later
// snapshot and not the earlier, or the reverse.
const (
	MoveJoined = "joined"
	MoveLeft   = "left"
)

// MovedOut is whether a move takes an issue off the backlog.
func MovedOut(move string) bool {
	return move == moveFixed || move == moveDismissed || move == moveLeftNotDone || move == MoveLeft
}

// marked is whether a chart marks a move rather than counting it: what a
// first scan brought, a return after a gap, and a departure not done.
func marked(move string) bool {
	return move == moveBaseline || move == moveReturnedAfterGap || move == moveLeftNotDone
}

// RunCounted answers the rows behind one count of a checked query, read the
// way its answer was: a backlog or moves count from the burndown's own walk,
// told each issue at a component it counts, and an open_findings count from
// the statement the answer runs, ungrouped. The list therefore holds what the
// count counted, under the same filters and the subject's visibility. A page
// of the rows is kept as the listing asks.
func (s *Store) RunCounted(ctx context.Context, subject access.Subject, q Checked, scope finding.Scope,
	within finding.Within, cell Cell, listing Listing) (Counted, error) {
	m, values, err := q.counting(cell)
	if err != nil {
		return Counted{}, err
	}
	if q.releases != nil || (q.every != nil && q.every.table.codeFindings) {
		return Counted{}, errCode
	}
	if q.every != nil {
		return s.countedOverTime(ctx, subject, q, scope, within, cell, m, values, listing)
	}
	if len(listing.Narrow) > 0 {
		return Counted{}, refusal.Errorf("a list of what is open now is not narrowed: leave narrow out")
	}
	return s.countedOpen(ctx, subject, q, cell, m, values, listing.Limit, listing.Offset)
}

// errCode is a count of a code finding table asked of RunCounted, which reads
// a dependency finding scope: RunCountedCode answers it.
var errCode = fmt.Errorf("a count of a code finding table is answered by RunCountedCode")

// NothingCounted is what a count of a query over a table read over time
// counted where its selection names nothing the asker reads: no rows, after
// the cell is checked as any other.
func NothingCounted(q Checked, cell Cell) (Counted, error) {
	if _, _, err := q.counting(cell); err != nil {
		return Counted{}, err
	}
	return Counted{Table: q.table(), Rows: []CountedRow{}}, nil
}

// table is the name of the table a query reads.
func (c Checked) table() string {
	if c.releases != nil {
		return CodeReleases
	}
	if c.every != nil {
		return c.every.table.Name
	}
	return OpenFindings
}

// counting checks a cell against the query it opens a count of: a count the
// query holds, values of its breakdowns, and a period exactly where the
// answer has periods.
func (c Checked) counting(cell Cell) (checkedMeasure, map[string]any, error) {
	if len(c.measures) == 0 {
		return checkedMeasure{}, nil, fmt.Errorf("answer a query that was never checked")
	}
	switch {
	case c.OverTime() && cell.From == "":
		return checkedMeasure{}, nil, refusal.Errorf("a count over time sits in a period: send from, the period's date")
	case !c.OverTime() && (cell.From != "" || cell.Through != ""):
		return checkedMeasure{}, nil, refusal.Errorf("a count of what is open now sits in no period: leave from out")
	}
	if c.OverTime() {
		from, err := time.Parse(time.DateOnly, cell.From)
		if err != nil {
			return checkedMeasure{}, nil, refusal.Errorf("from is a date, written as 2026-03-31")
		}
		if cell.Through != "" {
			through, err := time.Parse(time.DateOnly, cell.Through)
			if err != nil {
				return checkedMeasure{}, nil, refusal.Errorf("through is a date, written as 2026-03-31")
			}
			if through.Before(from) {
				return checkedMeasure{}, nil, refusal.Errorf("through is the last period, on or after from")
			}
			if !cell.Change && c.every != nil && (c.every.table.Name == Backlog || c.every.table.Name == CodeFindings) &&
				!through.Equal(from) {
				// Only a backlog is answered as a change; the code findings' moves
				// are code_moves.
				instead := "or change=true for the difference between two"
				if c.every.table.Name == CodeFindings {
					instead = "or count code_moves over the range"
				}
				return checkedMeasure{}, nil, refusal.Errorf("a count of %s is one snapshot: send from alone, %s",
					c.every.table.Name, instead)
			}
		}
	}
	if cell.Change {
		return c.changing(cell)
	}
	m, err := c.cellMeasure(cell.Measure)
	if err != nil {
		return checkedMeasure{}, nil, err
	}
	values, err := c.cellValues(cell.Values)
	if err != nil {
		return checkedMeasure{}, nil, err
	}
	return m, values, nil
}

// changing checks a cell asking for a change: over time, every move of a
// moves table, its count left out, or the difference between two snapshots
// of a backlog count.
func (c Checked) changing(cell Cell) (checkedMeasure, map[string]any, error) {
	table := c.table()
	switch {
	case c.every == nil || table == CodeFindings:
		return checkedMeasure{}, nil, refusal.Errorf("a change is read from moves, code_moves or backlog over time, "+
			"and this query reads %s: send a query of one of those", table)
	case table == Backlog && (cell.Through == "" || cell.Through == cell.From):
		return checkedMeasure{}, nil, refusal.Errorf("a change of backlog compares two snapshots: send through, " +
			"a later period than from")
	case table != Backlog && cell.Measure != "":
		return checkedMeasure{}, nil, refusal.Errorf("a change of %s lists every move, whatever it counts: "+
			"leave count out", table)
	}
	values, err := c.cellValues(cell.Values)
	if err != nil {
		return checkedMeasure{}, nil, err
	}
	if table != Backlog {
		// Every move the query keeps: no count's own conditions.
		return checkedMeasure{}, values, nil
	}
	m, err := c.cellMeasure(cell.Measure)
	if err != nil {
		return checkedMeasure{}, nil, err
	}
	return m, values, nil
}

// cellMeasure is the count a cell names, by its column; the first where it
// names none.
func (c Checked) cellMeasure(column string) (checkedMeasure, error) {
	if column == "" {
		return c.measures[0], nil
	}
	for _, m := range c.measures {
		if m.column == column {
			return m, nil
		}
	}
	names := make([]string, 0, len(c.measures))
	for _, m := range c.measures {
		names = append(names, m.column)
	}
	return checkedMeasure{}, refusal.Errorf("the query counts no column called %q: send one of %s",
		column, strings.Join(names, ", "))
}

// cellValues checks the breakdown values a cell names: each of a breakdown
// of the query, read as its field holds it.
func (c Checked) cellValues(asked map[string]string) (map[string]any, error) {
	out := map[string]any{}
	for name, value := range asked {
		var f *Field
		for _, each := range c.by {
			if each.Name == name {
				f = each
			}
		}
		if f == nil {
			names := make([]string, 0, len(c.by))
			for _, each := range c.by {
				names = append(names, each.Name)
			}
			if len(names) == 0 {
				return nil, refusal.Errorf("the query breaks down by nothing, so a count names no value of %s", name)
			}
			return nil, refusal.Errorf("the query breaks down by %s, and not by %s", strings.Join(names, ", "), name)
		}
		switch {
		case f.Kind == Boolean:
			switch value {
			case "true":
				out[name] = true
			case "false":
				out[name] = false
			default:
				return nil, refusal.Errorf("%s takes true or false", name)
			}
		case len(f.Values) > 0 && !slices.Contains(f.Values, value):
			return nil, refusal.Errorf("%s takes %s", name, strings.Join(f.Values, ", "))
		default:
			out[name] = value
		}
	}
	return out, nil
}

// countedOverTime is the rows behind a count of backlog or moves: the
// burndown the answer reads, worked out again with each issue at a component
// it counts told, kept to the cell's periods and values and the count's own
// conditions. Moves by the day moved are read from the walk told only the
// cell's periods (finding.Store.BurndownMovesIn), whose moves there are the
// whole walk's.
func (s *Store) countedOverTime(ctx context.Context, subject access.Subject, q Checked, scope finding.Scope,
	within finding.Within, cell Cell, m checkedMeasure, values map[string]any, listing Listing) (Counted, error) {
	e := q.every
	out := Counted{Table: e.table.Name, Rows: []CountedRow{}}
	through := cell.Through
	if through == "" {
		through = cell.From
	}
	var window *[2]time.Time
	if e.table.Name == Moves && e.column.Name != fieldBuiltAt {
		// Both dates were checked with the cell. The first period starts a
		// unit before the day it is dated by ends.
		from, _ := time.Parse(time.DateOnly, cell.From)
		last, _ := time.Parse(time.DateOnly, through)
		window = &[2]time.Time{unitSteps[e.unit].Back(1, from.AddDate(0, 0, 1)), last}
	}
	rows, dated, spans, err := s.toldOverTime(ctx, subject, q, scope, within, window)
	if err != nil {
		return Counted{}, err
	}
	// The days of each period dated inside the range.
	var days []span
	for _, period := range spans {
		at := dated[period.to-1]
		if at >= cell.From && at <= through {
			days = append(days, period)
		}
	}
	if len(days) == 0 {
		// The answer has no such period: an empty selection answers no
		// periods at all, and a period not in the answer counts nothing.
		if cell.Change {
			out.Moved = []MovedCount{}
		}
		return out, nil
	}
	inDays := func(day int) bool {
		return slices.ContainsFunc(days, func(d span) bool { return day >= d.from && day < d.to })
	}
	kept := func(field string, value any, chosen []any) bool {
		if !slices.Contains(chosen, value) || !keeps(m.where, field, value) {
			return false
		}
		asked, named := values[field]
		return !named || asked == value
	}
	var listed []CountedRow
	switch {
	case e.table.Name == Moves:
		chosen := map[string][]any{}
		moves := e.moves
		if len(moves) == 0 {
			moves = moveValues
		}
		if e.column.Name == fieldBuiltAt {
			// A departure not done is no move between snapshots by build
			// date, as the answer counts them.
			moves = slices.DeleteFunc(slices.Clone(moves), func(m string) bool { return m == moveLeftNotDone })
		}
		for _, each := range moves {
			chosen[fieldMove] = append(chosen[fieldMove], each)
		}
		for _, band := range e.bands() {
			chosen[fieldSeverity] = append(chosen[fieldSeverity], band)
		}
		for _, each := range rows.Moves {
			move, band := movesOf[each.Move], finding.Band(each.Severity)
			// By build date a move is counted under no band, as the answer
			// counts it, and listed at the band the issue was open at.
			counted := band
			if e.column.Name == fieldBuiltAt {
				counted = finding.Band("")
			}
			if !kept(fieldMove, move, chosen[fieldMove]) || !kept(fieldSeverity, counted, chosen[fieldSeverity]) {
				continue
			}
			if !inDays(each.Day) {
				continue
			}
			listed = append(listed, CountedRow{Day: dated[each.Day], Move: move, Band: band,
				Moment: each.Moment, Decision: each.Decision})
		}
	case cell.Change:
		before, after := days[0].to-1, days[len(days)-1].to-1
		out.Between = [2]string{dated[before], dated[after]}
		listed = heldChange(e, rows.Held, before, after, dated, kept)
	default:
		snapshot := days[len(days)-1].to - 1
		listed = heldAt(e, rows.Held, snapshot, dated, kept)
	}
	rank := map[string]int{}
	for i, each := range append(slices.Clone(moveValues), MoveJoined, MoveLeft) {
		rank[each] = i
	}
	slices.SortStableFunc(listed, func(a, b CountedRow) int {
		return cmp.Or(
			cmp.Compare(a.Day, b.Day),
			cmp.Compare(rank[a.Move], rank[b.Move]),
			cmp.Compare(finding.Ranks(b.Band), finding.Ranks(a.Band)),
			cmp.Compare(a.Moment.VulnerabilityID, b.Moment.VulnerabilityID),
			cmp.Compare(a.Moment.Identifying, b.Moment.Identifying),
		)
	})
	out.Count = int64(len(listed))
	if cell.Change {
		out.Moved = movedCounts(listed, rank)
	}
	return s.listed(ctx, subject, out, listed, listing)
}

// heldAt is the issues at components a backlog count holds at one snapshot.
func heldAt(e *everyChecked, held []finding.BurnHeld, snapshot int, dated []string,
	kept func(string, any, []any) bool) []CountedRow {
	chosen := e.backlogKept()
	var out []CountedRow
	for _, each := range held {
		if snapshot < each.From || snapshot >= each.To {
			continue
		}
		band, fixed, dismissed := finding.Band(each.Severity), each.Fixed, !each.Left
		if !kept(fieldSeverity, band, chosen[fieldSeverity]) || !kept(fieldFixReleased, fixed, chosen[fieldFixReleased]) ||
			!kept(fieldDismissed, dismissed, chosen[fieldDismissed]) {
			continue
		}
		out = append(out, CountedRow{Day: dated[snapshot], Band: band,
			FixReleased: &fixed, Dismissed: &dismissed, Moment: each.Moment})
	}
	return out
}

// heldChange is the difference between two snapshots of a backlog count:
// each issue at a component the later holds and the earlier does not has
// joined it, as the later holds it, and each the earlier holds and the later
// does not has left it, as the earlier held it.
func heldChange(e *everyChecked, held []finding.BurnHeld, before, after int, dated []string,
	kept func(string, any, []any) bool) []CountedRow {
	type issueAt struct {
		vulnerability int64
		component     string
	}
	keyOf := func(r CountedRow) issueAt { return issueAt{r.Moment.VulnerabilityID, r.Moment.Identifying} }
	was, is := heldAt(e, held, before, dated, kept), heldAt(e, held, after, dated, kept)
	wasHeld, isHeld := map[issueAt]bool{}, map[issueAt]bool{}
	for _, r := range was {
		wasHeld[keyOf(r)] = true
	}
	for _, r := range is {
		isHeld[keyOf(r)] = true
	}
	var out []CountedRow
	for _, r := range is {
		if !wasHeld[keyOf(r)] {
			r.Move = MoveJoined
			out = append(out, r)
		}
	}
	for _, r := range was {
		if !isHeld[keyOf(r)] {
			r.Move, r.Day = MoveLeft, dated[after]
			out = append(out, r)
		}
	}
	return out
}

// movedCounts is how many rows of a change each move holds, in the order the
// rows sort by.
func movedCounts(rows []CountedRow, rank map[string]int) []MovedCount {
	counts := map[string]int{}
	for _, r := range rows {
		counts[r.Move]++
	}
	out := make([]MovedCount, 0, len(counts))
	for move, n := range counts {
		out = append(out, MovedCount{Move: move, Out: MovedOut(move), Mark: marked(move), Count: n})
	}
	slices.SortFunc(out, func(a, b MovedCount) int { return cmp.Compare(rank[a.Move], rank[b.Move]) })
	return out
}

// toldOverTime is every issue at a component a query over time counts, told
// by the walk its answer reads: the burndown, or the trend by build date. With
// them come the date each point is written as, and the points each period
// holds. Given a window, the burndown is told only the moves of its days.
func (s *Store) toldOverTime(ctx context.Context, subject access.Subject, q Checked, scope finding.Scope,
	within finding.Within, window *[2]time.Time) (*finding.BurnRows, []string, []span, error) {
	e := q.every
	var ends []time.Time
	var rows *finding.BurnRows
	var spans []span
	switch e.column.Name {
	case fieldBuiltAt:
		trended, err := ingest.NewStore(s.db).BuiltTrendRows(ctx, subject, scope, within, unitSteps[e.unit], e.since)
		if err != nil {
			return nil, nil, nil, err
		}
		rows = trended.Rows
		// A point a period, as the answer reads them.
		for i, p := range trended.Points {
			ends = append(ends, p.At)
			spans = append(spans, span{from: i, to: i + 1})
		}
	default:
		var b *finding.Burndown
		var told *finding.BurnRows
		var err error
		if window != nil {
			b, told, err = finding.NewStore(s.db).BurndownMovesIn(ctx, subject, scope, e.since, e.least, within,
				window[0], window[1])
		} else {
			b, told, err = finding.NewStore(s.db).BurndownRows(ctx, subject, scope, e.since, e.least, within,
				e.splitsFix(q.measures))
		}
		if err != nil {
			return nil, nil, nil, err
		}
		rows = told
		for _, p := range b.Points {
			ends = append(ends, p.At)
		}
		spans = periods(ends, unitSteps[e.unit])
	}
	if rows == nil {
		rows = &finding.BurnRows{}
	}
	dated := make([]string, len(ends))
	for i, end := range ends {
		dated[i] = lastDay(end)
	}
	return rows, dated, spans, nil
}

// paged is the rows from offset, limit of them where limit is above zero.
func paged(rows []CountedRow, limit, offset int) []CountedRow {
	if offset >= len(rows) {
		return []CountedRow{}
	}
	rows = rows[max(offset, 0):]
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

// cellRows is a cell of a count over open_findings as the statement reads it:
// the breakdown values it keeps, its count, and its periods as day numbers,
// the last period's end being today's.
type cellRows struct {
	values        map[string]any
	measure       checkedMeasure
	from, through int64
	last          int64
}

// cellRows narrows the second level to the cell: the count's own conditions,
// its periods, and the columns a row of the list reads, ungrouped.
func (s *Store) cellRows(second *bun.SelectQuery, q Checked, cell *cellRows, over *openedPeriods, identity bool,
	joinFor func(*Field)) *bun.SelectQuery {
	for _, c := range cell.measure.where {
		joinFor(c.field)
		second = second.Where(c.field.value(s.db)+` IN (?)`, bun.List(c.values))
	}
	if over != nil {
		period := over.period(`"grouped"."first_day"`)
		second = second.Where(period+` >= ?`, cell.from).ColumnExpr(`"grouped"."first_day" AS "first_day"`)
		// The last period ends today, whatever day its unit ends on.
		if cell.through < cell.last {
			second = second.Where(period+` <= ?`, cell.through)
		}
	}
	joinFor(&Field{joins: []join{joinIssue, joinRating}})
	second = second.
		ColumnExpr(`"grouped"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`"grouped"."product_id" AS "product_id"`).
		ColumnExpr(`"grouped"."occurrences" AS "occurrences"`).
		ColumnExpr(`"grouped"."component_id" AS "component_id"`).
		ColumnExpr(`"grouped"."named" AS "named"`).
		ColumnExpr(rating.BandExpr + ` AS "band"`)
	if identity {
		second = second.ColumnExpr(`"grouped"."component_key" AS "component_key"`)
	}
	return second
}

// countedOpen is the rows behind a count over open_findings: the first
// level's rows the cell counts, each an issue at a component in a product, or
// at a component's identifying name where the answer counts by it.
func (s *Store) countedOpen(ctx context.Context, subject access.Subject, q Checked, cell Cell, m checkedMeasure,
	values map[string]any, limit, offset int) (Counted, error) {
	out := Counted{Table: OpenFindings}
	readable, ok := finding.NewStore(s.db).OpenReadable(subject)
	if !ok {
		return out, nil
	}
	asked := &cellRows{values: map[string]any{}, measure: m}
	for name, value := range values {
		// A carried boolean is held as one or zero.
		if b, ok := value.(bool); ok {
			value = 0
			if b {
				value = 1
			}
		}
		asked.values[name] = value
	}
	var over *openedPeriods
	if p := q.opened; p != nil {
		// Both dates were checked with the cell.
		from, _ := time.Parse(time.DateOnly, cell.From)
		through := from
		if cell.Through != "" {
			through, _ = time.Parse(time.DateOnly, cell.Through)
		}
		var last int64
		over, last = s.openedOver(p)
		// A period is dated by its last day, so the first day of the range is
		// that of the period ending on from.
		asked.from, asked.through, asked.last = dayNumber(from), dayNumber(through), last
	}
	identity := q.byIdentity()
	if identity {
		readable = readable.ColumnExpr(`MIN("f"."component_id") AS "component_id"`)
	}
	listed := s.levels(q, subject, readable, over, asked)
	counted := s.db.NewSelect().TableExpr(`(?) AS "grouped"`, listed).
		ColumnExpr(m.count(identity, "") + ` AS "counted"`).
		ColumnExpr(`COUNT(*) AS "total"`)
	var totals struct {
		Counted int64 `bun:"counted"`
		Total   int   `bun:"total"`
	}
	if err := counted.Scan(ctx, &totals); err != nil {
		return Counted{}, fmt.Errorf("count the rows behind the count: %w", err)
	}
	out.Count, out.Total = totals.Counted, totals.Total
	page := s.db.NewSelect().TableExpr(`(?) AS "listed"`, listed).
		ColumnExpr(`"listed"."vulnerability_id", "listed"."product_id", "listed"."component_id"`).
		ColumnExpr(`"listed"."occurrences", "listed"."band", "listed"."named"`).
		OrderExpr(`"listed"."vulnerability_id" ASC, "listed"."product_id" ASC, "listed"."component_id" ASC`).
		OrderExpr(`"listed"."named" ASC`)
	if identity {
		page = page.ColumnExpr(`"listed"."component_key"`)
	}
	if over != nil {
		page = page.ColumnExpr(`"listed"."first_day"`)
	}
	if limit > 0 {
		page = page.Limit(int64(limit)).Offset(int64(max(offset, 0)))
	}
	var read []struct {
		VulnerabilityID int64  `bun:"vulnerability_id"`
		ProductID       int64  `bun:"product_id"`
		ComponentID     int64  `bun:"component_id"`
		ComponentKey    string `bun:"component_key"`
		Occurrences     int64  `bun:"occurrences"`
		Band            string `bun:"band"`
		Named           int64  `bun:"named"`
		FirstDay        *int64 `bun:"first_day"`
	}
	if err := page.Scan(ctx, &read); err != nil {
		return Counted{}, fmt.Errorf("read the rows behind the count: %w", err)
	}
	named := make([]int64, 0, len(read))
	for _, r := range read {
		named = append(named, r.Named)
	}
	placed, err := s.placesOf(ctx, named)
	if err != nil {
		return Counted{}, err
	}
	out.Rows = make([]CountedRow, 0, len(read))
	for _, r := range read {
		row := CountedRow{Band: r.Band, Occurrences: r.Occurrences, Moment: finding.BurnMoment{
			VulnerabilityID: r.VulnerabilityID, ProductID: r.ProductID, ComponentID: r.ComponentID,
			Identifying: r.ComponentKey, FindingID: r.Named,
		}}
		// By identifying name the row is one of several versions, shown as
		// the finding naming it holds it.
		if at, ok := placed[r.Named]; ok {
			row.Moment.BuildID, row.Moment.ComponentID = at.BuildID, at.ComponentID
		}
		if r.FirstDay != nil {
			row.Day = dayOf(*r.FirstDay)
		}
		out.Rows = append(out.Rows, row)
	}
	return out, nil
}

// findingPlace is the build and component a finding sits at.
type findingPlace struct {
	ID          int64 `bun:"id"`
	BuildID     int64 `bun:"build_id"`
	ComponentID int64 `bun:"component_id"`
}

// placesOf is the build and component of each finding named, read for rows
// whose findings the reader's own statement chose: a page, or a file's every
// row, in batches, since a list of identifiers meets the same ceiling a list
// of rows does.
func (s *Store) placesOf(ctx context.Context, findings []int64) (map[int64]findingPlace, error) {
	out := map[int64]findingPlace{}
	err := database.IDsInBatches(ctx, findings, func(ctx context.Context, batch []int64) error {
		var read []findingPlace
		if err := s.db.NewSelect().TableExpr(`"finding" AS "f"`).
			ColumnExpr(`"f"."id", "f"."build_id", "f"."component_id"`).
			Where(`"f"."id" IN (?)`, bun.List(batch)).Scan(ctx, &read); err != nil {
			return err
		}
		for _, r := range read {
			out[r.ID] = r
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read the builds of the rows listed: %w", err)
	}
	return out, nil
}
