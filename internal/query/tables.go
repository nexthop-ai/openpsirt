// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"context"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// The tables a query reads FROM. Only open_findings is read by a
// statement; backlog and moves are never stored, and are answered by the
// burndown's own computation, with its identity and dismissal rules.
const (
	OpenFindings = "open_findings"
	Backlog      = "backlog"
	Moves        = "moves"
)

// TimeKind is what a time column's moment is, which decides what EVERY
// does with the rows of a period.
type TimeKind string

const (
	// Event is a moment something happened: EVERY groups every row whose
	// moment falls in the period.
	Event TimeKind = "event"
	// Snapshot is a moment the table was read at: EVERY takes the period's
	// last snapshot, so a week is not counted seven times.
	Snapshot TimeKind = "snapshot"
)

// TimeKinds is every kind of time column, in the order a client reads them.
func TimeKinds() []TimeKind { return []TimeKind{Event, Snapshot} }

// The units EVERY divides a time column into.
const (
	UnitDay     = "day"
	UnitWeek    = "week"
	UnitRelease = "release"
)

// unitDays is how many days a unit of the calendar spans.
var unitDays = map[string]int{UnitDay: 1, UnitWeek: 7}

// TimeColumn is a column of a table holding a moment, which EVERY divides
// into periods.
type TimeColumn struct {
	Name        string
	Label       string
	Description string
	Kind        TimeKind
	// Units is the units the column is divided into.
	Units []string
}

// VirtualTable is a table a query reads FROM that is never stored: its row
// measure, its columns and its time columns.
type VirtualTable struct {
	Name        string
	Label       string
	Description string
	Measures    []Measure
	Fields      []Field
	Time        []TimeColumn
}

// measure is the table's measure of this name, or nil.
func (t *VirtualTable) measure(name string) *Measure {
	for i := range t.Measures {
		if t.Measures[i].Name == name {
			return &t.Measures[i]
		}
	}
	return nil
}

// field is the table's field of this name, or nil.
func (t *VirtualTable) field(name string) *Field {
	for i := range t.Fields {
		if t.Fields[i].Name == name {
			return &t.Fields[i]
		}
	}
	return nil
}

// timeColumn is the table's time column of this name, or nil.
func (t *VirtualTable) timeColumn(name string) *TimeColumn {
	for i := range t.Time {
		if t.Time[i].Name == name {
			return &t.Time[i]
		}
	}
	return nil
}

// The column names of backlog and moves beyond the open findings'.
const (
	fieldAsOf             = "as_of"
	fieldMovedAt          = "moved_at"
	fieldMove             = "move"
	fieldFixReleased      = "fix_released"
	fieldComponent        = "component"
	fieldPurl             = "purl"
	fieldBeneath          = "beneath"
	fieldBeneathVersion   = "beneath_version"
	fieldBeneathEcosystem = "beneath_ecosystem"
	fieldBeneathNamespace = "beneath_namespace"
	fieldBeneathPurl      = "beneath_purl"
)

// The row measures of backlog and moves, each COUNT(*) of its table.
const (
	measureMoves = "moves"
)

// The moves, in the order a chart draws them. A baseline and a return after
// a gap are moves of their own, counted in no other, so new and returned
// keep meaning what the burndown means by them.
const (
	moveNew              = "new"
	moveReturned         = "returned"
	moveFixed            = "fixed"
	moveDismissed        = "dismissed"
	moveBaseline         = "baseline"
	moveReturnedAfterGap = "returned_after_gap"
)

// moveValues is every move, in the order a chart draws them.
var moveValues = []string{moveNew, moveReturned, moveFixed, moveDismissed, moveBaseline, moveReturnedAfterGap}

// selection is the columns backlog and moves filter on alike: the scope,
// the ecosystem, and the narrowings to part of a tree.
func selection() []Field {
	beneath := "beside a filter naming one product, one branch or tag and one variant, since a subtree is a walk over one build's edges"
	return []Field{
		{
			Name: fieldProduct, Label: "Product", Kind: Text, Filter: true, One: true,
			Description: "The product, by name. One you cannot read contributes no rows, as one never declared",
		},
		{
			Name: fieldBranchOrTag, Label: "Branch or tag", Kind: Text, Filter: true, One: true, NeedsProduct: true,
			Description: "The branch or tag, by name, beside a filter naming one product",
		},
		{
			Name: fieldVariant, Label: "Variant", Kind: Text, Filter: true, One: true, NeedsProduct: true,
			Description: "The variant, by name, beside a filter naming one product",
		},
		{
			Name: fieldEcosystem, Label: "Ecosystem", Kind: Text, Filter: true, One: true,
			Description: "The type the component's package identifier names, such as deb, golang or pypi. " +
				"A component with no package identifier is in no ecosystem this filter names",
		},
		{
			Name: fieldComponent, Label: "Component", Kind: Text, Filter: true, One: true,
			Description: "Components of this name, at any version",
		},
		{
			Name: fieldPurl, Label: "Package identifier prefix", Kind: Text, Filter: true, One: true,
			Description: "Components whose package identifier this prefix chooses, at any version and qualifiers: " +
				"a package such as pkg:github/sonic-net/sonic-swss, or everything under a path ending in a slash. " +
				"Matched without regard to capitals",
		},
		{
			Name: fieldBeneath, Label: "At or under", Kind: Text, Filter: true, One: true, Typed: true,
			Description: "What sits at the component of this name or anywhere under it, " + beneath,
		},
		{
			Name: fieldBeneathVersion, Label: "At or under, version", Kind: Text, Filter: true, One: true, Typed: true,
			Needs: fieldBeneath, Description: "The version of the component beneath names, where the build holds it at several",
		},
		{
			Name: fieldBeneathEcosystem, Label: "At or under, ecosystem", Kind: Text, Filter: true, One: true, Typed: true,
			Needs: fieldBeneath, Description: "The ecosystem of the component beneath names, where the build holds the name at one version as two components",
		},
		{
			Name: fieldBeneathNamespace, Label: "At or under, namespace", Kind: Text, Filter: true, One: true, Typed: true,
			Needs: fieldBeneath, Description: "The namespace of the component beneath names, where the build holds the name at one version in one ecosystem as two components",
		},
		{
			Name: fieldBeneathPurl, Label: "At or under a package", Kind: Text, Filter: true, One: true, Typed: true,
			Description: "What sits at a component of this package, at any version the build ships it, or anywhere under one, " + beneath,
		},
	}
}

// severityOf is severity as backlog and moves hold it: the band each issue
// at a component held, filtered as a band and every worse one.
func severityOf(breakdown bool, held string) Field {
	return Field{
		Name: fieldSeverity, Label: "Severity", Kind: Text, Values: finding.Bands(),
		Breakdown: breakdown, Filter: true, AndWorse: true,
		Description: "The band each issue at a component held " + held + ". An issue no rating names counts as medium. " +
			"As a filter, a band and every worse one: critical alone, critical and high, and so on",
	}
}

// Tables is the catalog's tables beyond open_findings.
func Tables() []VirtualTable {
	backlog := VirtualTable{
		Name: Backlog, Label: "Backlog",
		Description: "One row for each issue at a component open at a snapshot moment and answered by no dismissal " +
			"in force, counted by identity. Read only through EVERY as_of",
		Measures: []Measure{{
			Name: measureIssuesAtComponents, Label: "Issues at components",
			Description: "Issues at components in the backlog at the period's last snapshot",
			Supports:    []string{fieldSeverity, fieldFixReleased},
		}},
		Fields: append([]Field{
			severityOf(true, "at the snapshot"),
			{
				Name: fieldFixReleased, Label: "Fix released", Kind: Boolean, Breakdown: true, Filter: true, One: true,
				Description: "Whether an open finding of the issue at the component held a fixed version at the snapshot. " +
					"False is the floor of what no upgrade can clear",
			},
		}, selection()...),
		Time: []TimeColumn{{
			Name: fieldAsOf, Label: "As of", Kind: Snapshot, Units: []string{UnitDay, UnitWeek},
			Description: "The moment the backlog is read at: each day's end, midnight UTC, through today's coming one. " +
				"A period holds its last snapshot",
		}},
	}
	moves := VirtualTable{
		Name: Moves, Label: "Moves",
		Description: "One row for each move of an issue at a component into or out of the backlog, counted by identity. " +
			"A move out is counted only where it has held through now. Read only through EVERY moved_at",
		Measures: []Measure{{
			Name: measureMoves, Label: "Moves",
			Description: "Moves in the period",
			Supports:    []string{fieldMove},
		}},
		Fields: append([]Field{
			{
				Name: fieldMove, Label: "Move", Kind: Text, Values: moveValues, Breakdown: true, Filter: true,
				Description: "new is in for the first time other than through a build's first scan; returned is back after " +
					"having been in, a dismissal that lapsed or was withdrawn included; fixed is out by a fix; dismissed is " +
					"out by a dismissal or a statement that it is not affected; baseline is in through a build's first scan; " +
					"returned_after_gap is back after an upload that removed a sharp share of its build's inventory",
			},
			severityOf(false, "when it moved"),
		}, selection()...),
		Time: []TimeColumn{{
			Name: fieldMovedAt, Label: "Moved at", Kind: Event, Units: []string{UnitDay, UnitWeek},
			Description: "The day the move happened, midnight UTC to midnight UTC. A period holds every move in it",
		}},
	}
	return []VirtualTable{backlog, moves}
}

// Narrowing is the selection a query over a table of the burndown names,
// for the caller to resolve after authorizing the asker: names it looks up
// in the catalog of products and in one build's tree.
type Narrowing struct {
	Product, BranchOrTag, Variant string
	Component                     string
	Purl                          graph.PurlPrefix
	Beneath                       string
	BeneathVersion                string
	BeneathEcosystem              string
	BeneathNamespace              string
	BeneathPurl                   string
}

// Every is the selection a query over backlog or moves names, and whether
// it is one.
func (c Checked) Every() (Narrowing, bool) {
	if c.every == nil {
		return Narrowing{}, false
	}
	return c.every.narrowing, true
}

// Notes is what an answer says about itself that is not a row.
type Notes struct {
	// DayZero is the start of the first period, as used: the day asked,
	// moved to the earliest one a burndown reaches, or the day the earliest
	// finding in the selection opened.
	DayZero *time.Time
	// Start and StartNoFix are what was in the backlog at day 0's start, and
	// how much of it had no fix released.
	Start, StartNoFix *int
	// Rate is the latest pace, and Toward where it takes the backlog: the
	// floor of what has no fix released, then zero.
	Rate   *finding.Projection
	Toward []Toward
	// LeftNow is what is in the backlog today, where a projection starts.
	LeftNow int
	// Chosen is the packages a name or a prefix chose, and MoreChosen
	// whether it chose more than are named.
	Chosen     []finding.ChosenPackage
	MoreChosen bool
}

// The targets a projection aims at.
const (
	TargetNoFixFloor = "no_fix_floor"
	TargetZero       = "zero"
)

// Toward is one target a projection aims at: what it is, the count it
// stands for, and the day the pace reaches it, where it does.
type Toward struct {
	Target    string
	Count     int
	ReachedOn *time.Time
}

// RunEvery answers a checked query over backlog or moves across a resolved
// selection: the scope its product, branch or tag and variant name, and the
// narrowing within it. The burndown is worked out once, narrowed to what the
// subject reads, and the query's periods are read from its days.
func (s *Store) RunEvery(ctx context.Context, subject access.Subject, q Checked, scope finding.Scope,
	within finding.Within) (Table, error) {
	out := Table{Columns: columnsEvery(q)}
	e := q.every
	if e == nil {
		return out, errNotEvery
	}
	b, err := finding.NewStore(s.db).Burndown(ctx, subject, scope, e.since, e.least, within, true)
	if err != nil {
		return Table{}, err
	}
	day0 := b.Since
	out.Notes = Notes{DayZero: &day0, Chosen: b.Chosen, MoreChosen: b.MoreChosen}
	if len(b.Points) == 0 {
		return out, nil
	}
	for _, period := range periods(len(b.Points), unitDays[e.unit]) {
		at := lastDay(b.Points[period.to-1].At)
		if e.table.Name == Backlog {
			out.Rows = append(out.Rows, e.backlogRows(at, b.Points[period.to-1])...)
		} else {
			out.Rows = append(out.Rows, e.moveRows(at, b.Points[period.from:period.to])...)
		}
	}
	if e.table.Name == Backlog && e.unit == UnitDay && e.fixReleased == nil {
		start, startNoFix, rate := b.Start, b.StartNoFix, b.Ahead
		out.Notes.Start, out.Notes.StartNoFix, out.Notes.Rate = &start, &startNoFix, &rate
		out.Notes.LeftNow = b.Points[len(b.Points)-1].Left
		out.Notes.Toward = []Toward{
			{Target: TargetNoFixFloor, Count: b.Ahead.Target, ReachedOn: b.Ahead.ReachedOn},
			{Target: TargetZero, Count: 0, ReachedOn: b.Zero.ReachedOn},
		}
	}
	return out, nil
}

// span is a period as indexes into the burndown's days: from, inclusive,
// to to, exclusive.
type span struct{ from, to int }

// periods divides days into periods of length days, the last ending today
// and the first holding what is left over.
func periods(days, length int) []span {
	var out []span
	for to := days; to > 0; to -= length {
		out = append(out, span{from: max(0, to-length), to: to})
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// lastDay is the day a period ending at a midnight is dated by.
func lastDay(end time.Time) string {
	return end.Add(-time.Nanosecond).UTC().Format(time.DateOnly)
}

// backlogRows is one snapshot as rows: one, or one for each value of the
// breakdowns, in the order the query names them.
func (e *everyChecked) backlogRows(at string, p finding.BurnPoint) [][]any {
	left, noFix := map[string]int{}, map[string]int{}
	for word, n := range p.BySeverity {
		left[finding.Band(word)] += n
	}
	for word, n := range p.NoFixBySeverity {
		noFix[finding.Band(word)] += n
	}
	count := func(bands []string, released []bool) int64 {
		total := 0
		for _, band := range bands {
			for _, r := range released {
				if r {
					total += left[band] - noFix[band]
				} else {
					total += noFix[band]
				}
			}
		}
		return int64(total)
	}
	released := []bool{true, false}
	if e.fixReleased != nil {
		released = []bool{*e.fixReleased}
	}
	bands := finding.Bands()
	var out [][]any
	var walk func(i int, row []any, bands []string, released []bool)
	walk = func(i int, row []any, bands []string, released []bool) {
		if i == len(e.by) {
			out = append(out, append(append([]any{at}, row...), count(bands, released)))
			return
		}
		switch e.by[i] {
		case fieldSeverity:
			for _, band := range bands {
				walk(i+1, append(row[:len(row):len(row)], band), []string{band}, released)
			}
		case fieldFixReleased:
			for _, r := range released {
				walk(i+1, append(row[:len(row):len(row)], r), bands, []bool{r})
			}
		}
	}
	walk(0, nil, bands, released)
	return out
}

// moveRows is one period's moves as rows: their sum over the moves kept, or
// one row for each move kept.
func (e *everyChecked) moveRows(at string, days []finding.BurnPoint) [][]any {
	sum := map[string]int{}
	for _, p := range days {
		sum[moveNew] += p.New
		sum[moveReturned] += p.Returned
		sum[moveFixed] += p.Fixed
		sum[moveDismissed] += p.Dismissed
		sum[moveBaseline] += p.Baseline
		sum[moveReturnedAfterGap] += p.Restored
	}
	kept := e.moves
	if len(kept) == 0 {
		kept = moveValues
	}
	if len(e.by) == 0 {
		total := 0
		for _, m := range kept {
			total += sum[m]
		}
		return [][]any{{at, int64(total)}}
	}
	out := make([][]any, 0, len(kept))
	for _, m := range kept {
		out = append(out, []any{at, m, int64(sum[m])})
	}
	return out
}

// Nothing is the answer a query over backlog or moves gets where its
// selection names nothing the asker reads: its columns, and no rows.
func Nothing(q Checked) Table {
	return Table{Columns: columnsEvery(q)}
}

// columnsEvery is the columns of an answer over a table of the burndown:
// the time column, each breakdown, then the measure.
func columnsEvery(q Checked) []Column {
	if q.every == nil {
		return nil
	}
	return append([]Column{{Name: q.every.column.Name, Kind: Date}}, columnsOf(q)...)
}
