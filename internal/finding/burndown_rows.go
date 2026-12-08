// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
)

// BurnRows is every issue at a component a burndown counted: each move on the
// day it moved, and each stretch of days the issue held one state. They are
// told by the walk that counts, so a list read from them and the count it
// opens cannot disagree.
type BurnRows struct {
	Moves []BurnMove
	Held  []BurnHeld
}

// BurnMove is one move a burndown counted.
type BurnMove struct {
	// Day is the index of the day in the burndown's points.
	Day int
	// Move is the field of a day counting it, MovedNew to MovedDeparted, and
	// Severity the rating word it was counted at.
	Move     string
	Severity string
	// Moment is the finding moment the move was read from: on the way in, the
	// one open with the severity counted; on the way out, the one that closed
	// in the day where one did, and the one open the day before otherwise.
	Moment BurnMoment
	// Decision is the dismissal that started or stopped answering the issue
	// on the day, zero where none did.
	Decision int64
}

// BurnHeld is one issue at a component holding one state over a stretch of
// days: on the backlog, or open and answered by a dismissal.
type BurnHeld struct {
	// From and To are the days held, as indexes into the burndown's points:
	// From inclusive, To exclusive.
	From, To int
	// Left is that it was on the backlog; otherwise every open finding of it
	// was answered.
	Left     bool
	Severity string
	// Fixed is that one of its open findings had a fixed version.
	Fixed  bool
	Moment BurnMoment
}

// BurnMoment is an issue at a component in one product, opened and closed at
// one moment each, by one run: what the burndown reads findings as.
type BurnMoment struct {
	VulnerabilityID int64
	// Identifying is the component's identifying name, folded: the
	// component the burndown counts the issue at.
	Identifying string
	ProductID   int64
	BuildID     int64
	ComponentID int64
	// FindingID is the finding the moment is named by where the count chose
	// it, zero where any finding of the moment names it.
	FindingID     int64
	OpenedAt      time.Time
	OpenedRunID   *int64
	ClosedAt      *time.Time
	ClosedBecause string
}

// burnRecorder collects what a burndown counts. A nil recorder collects
// nothing, and its helpers read nothing.
type burnRecorder struct {
	out BurnRows
}

func momentRow(row *trendRow, id trendKey) BurnMoment {
	if row == nil {
		return BurnMoment{VulnerabilityID: id.vulnerability, Identifying: id.component}
	}
	return BurnMoment{
		VulnerabilityID: row.VulnerabilityID, Identifying: id.component, ProductID: row.ProductID,
		BuildID: row.BuildID, ComponentID: row.ComponentID, OpenedAt: row.OpenedAt, OpenedRunID: row.OpenedRunID,
		ClosedAt: row.ClosedAt, ClosedBecause: row.ClosedBecause,
	}
}

// moved records one move.
func (r *burnRecorder) moved(day int, move, severity string, id trendKey, row *trendRow, decision int64) {
	if r == nil {
		return
	}
	r.out.Moves = append(r.out.Moves, BurnMove{
		Day: day, Move: move, Severity: severity, Moment: momentRow(row, id), Decision: decision,
	})
}

// held records an issue in one state from one day through to, exclusive, as
// the day counts hold it: left at the severity left, or open and answered at
// the severity open.
func (r *burnRecorder) held(from, to int, st burnState, id trendKey) {
	if r == nil || from >= to {
		return
	}
	switch {
	case st.left:
		r.out.Held = append(r.out.Held, BurnHeld{From: from, To: to, Left: true, Severity: st.held,
			Fixed: st.fixed, Moment: momentRow(st.leftRow, id)})
	case st.present:
		r.out.Held = append(r.out.Held, BurnHeld{From: from, To: to, Severity: st.heldOpen,
			Fixed: st.fixed, Moment: momentRow(st.openRow, id)})
	}
}

// at records an issue open at one reading of a trend by build date, on the
// backlog at the severity counted. That trend tells no fixed version, so it
// is told as fixed, as its snapshot is counted.
func (r *burnRecorder) at(reading int, severity string, id trendKey, row *trendRow) {
	if r == nil {
		return
	}
	r.out.Held = append(r.out.Held, BurnHeld{From: reading, To: reading + 1, Left: true, Severity: severity,
		Fixed: true, Moment: momentRow(row, id)})
}

// closedIn is the row of an issue that closed after one moment through
// another, one resolving it first, then a statement, then any; otherwise
// where none closed then.
func (r *burnRecorder) closedIn(rows []trendRow, after, through time.Time, otherwise *trendRow) *trendRow {
	if r == nil {
		return nil
	}
	var closed *trendRow
	rank := func(row *trendRow) int {
		switch reason := Closure(row.ClosedBecause); {
		case reason.Resolves():
			return 2
		case reason == Disclaimed:
			return 1
		}
		return 0
	}
	for i := range rows {
		row := &rows[i]
		if row.ClosedAt == nil || !row.ClosedAt.After(after) || row.ClosedAt.After(through) {
			continue
		}
		if closed == nil || rank(row) > rank(closed) {
			closed = row
		}
	}
	if closed == nil {
		return otherwise
	}
	return closed
}

// starting and ending are the dismissal whose hold on one of an issue's rows
// started, or stopped, after one moment through another; zero where none did.
func (r *burnRecorder) starting(rows []trendRow, answered map[momentKey]heldSpans, after, through time.Time) int64 {
	return r.spanEdge(rows, answered, after, through, func(s heldSpan) *time.Time { return &s.from })
}

func (r *burnRecorder) ending(rows []trendRow, answered map[momentKey]heldSpans, after, through time.Time) int64 {
	return r.spanEdge(rows, answered, after, through, func(s heldSpan) *time.Time { return s.to })
}

func (r *burnRecorder) spanEdge(rows []trendRow, answered map[momentKey]heldSpans, after, through time.Time,
	edge func(heldSpan) *time.Time) int64 {
	if r == nil {
		return 0
	}
	var decision int64
	var latest time.Time
	for _, row := range rows {
		for _, span := range answered[row.moment()] {
			at := edge(span)
			if span.decision == 0 || at == nil || !at.After(after) || at.After(through) {
				continue
			}
			if decision == 0 || at.After(latest) {
				decision, latest = span.decision, *at
			}
		}
	}
	return decision
}

// BurndownRows is Burndown with every issue at a component it counted, each
// move and each stretch of a state, told by the same walk.
func (s *Store) BurndownRows(ctx context.Context, subject access.Subject, scope Scope, since time.Time,
	least string, within Within, floor bool) (*Burndown, *BurnRows, error) {
	rec := &burnRecorder{}
	b, err := s.burndown(ctx, subject, scope, since, least, within, floor, rec, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	return b, &rec.out, nil
}

// MomentNamed is a moment as a list names it: the issue, the component at its
// version, where it sits, and the finding, runs and uploads behind it.
type MomentNamed struct {
	Issue       string
	Component   string
	Version     string
	Purl        string
	Product     string
	BranchOrTag string
	Variant     string
	// FindingID is one finding of the moment, zero where none is read.
	FindingID int64
	// OpenedRun and ClosedRun are the runs that opened and closed it.
	OpenedRun, ClosedRun *int64
	// OpenedRead and ClosedRead are what each run read.
	OpenedRead, ClosedRead RunRead
	// Decision is the outcome of the dismissal named beside the moment, empty
	// where none is.
	Decision string
}

// RunRead is what a run read: the upload it was the first of its build to
// read, a rescan of an upload an earlier run read, or neither where the run
// recorded nothing of it.
type RunRead struct {
	Upload *int64
	Rescan bool
}

// NameMoments reads what a list names of each moment, and of the dismissal
// beside it where decisions holds one. The moments are the subject's own
// burndown's, and the findings behind them are read through what the subject
// may read as well.
//
// One statement for the findings of every moment, read by issue and component
// and matched here, since a moment is several columns no engine compares as a
// tuple alike.
func (s *Store) NameMoments(ctx context.Context, subject access.Subject, moments []BurnMoment,
	decisions []int64) ([]MomentNamed, error) {
	out := make([]MomentNamed, len(moments))
	if len(moments) == 0 {
		return out, nil
	}
	products, all := subject.Products()
	if subject.Kind != access.Person || (!all && len(products) == 0) {
		return out, nil
	}
	var issues, components, builds []int64
	// Read by the moments' builds where each names one, so the read is the
	// page's, never the reader's whole estate.
	everyBuild := true
	for _, m := range moments {
		if m.BuildID == 0 {
			everyBuild = false
		} else if !slices.Contains(builds, m.BuildID) {
			builds = append(builds, m.BuildID)
		}
		if !slices.Contains(issues, m.VulnerabilityID) {
			issues = append(issues, m.VulnerabilityID)
		}
		if m.ComponentID != 0 && !slices.Contains(components, m.ComponentID) {
			components = append(components, m.ComponentID)
		}
	}
	type read struct {
		ID              int64      `bun:"id"`
		BuildID         int64      `bun:"build_id"`
		VulnerabilityID int64      `bun:"vulnerability_id"`
		ComponentID     int64      `bun:"component_id"`
		OpenedAt        time.Time  `bun:"opened_at"`
		ClosedAt        *time.Time `bun:"closed_at"`
		OpenedRun       *int64     `bun:"opened_run_id"`
		ClosedRun       *int64     `bun:"closed_run_id"`
		ProductID       int64      `bun:"product_id"`
		Product         string     `bun:"product"`
		BranchOrTag     string     `bun:"branch_or_tag"`
		Variant         string     `bun:"variant"`
	}
	var findings []read
	if len(components) > 0 {
		q := s.db.NewSelect().
			TableExpr(`"finding" AS "f"`).
			Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
			Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
			Join(`JOIN "product" AS "p" ON "p"."id" = "st"."product_id"`).
			Join(`JOIN "variant" AS "va" ON "va"."id" = "b"."variant_id"`).
			ColumnExpr(`"f"."id", "f"."build_id", "f"."vulnerability_id", "f"."component_id"`).
			ColumnExpr(`"f"."opened_at", "f"."closed_at"`).
			ColumnExpr(`"f"."opened_run_id", "f"."closed_run_id", "st"."product_id"`).
			ColumnExpr(`"p"."name" AS "product", "st"."name" AS "branch_or_tag", "va"."name" AS "variant"`).
			Where(`"f"."vulnerability_id" IN (?)`, bun.List(issues)).
			Where(`"f"."component_id" IN (?)`, bun.List(components)).
			OrderExpr(`"f"."id" ASC`)
		if everyBuild {
			q = q.Where(`"f"."build_id" IN (?)`, bun.List(builds))
		}
		if err := onlyReadable(q, subject, products, all).Scan(ctx, &findings); err != nil {
			return nil, fmt.Errorf("read the findings behind the moments listed: %w", err)
		}
	}
	runs := map[int64]bool{}
	same := func(a, b *time.Time) bool {
		return a == nil && b == nil || a != nil && b != nil && a.Equal(*b)
	}
	for i, m := range moments {
		for _, f := range findings {
			if f.VulnerabilityID != m.VulnerabilityID || f.ComponentID != m.ComponentID ||
				m.ProductID != 0 && f.ProductID != m.ProductID || m.BuildID != 0 && f.BuildID != m.BuildID ||
				m.FindingID != 0 && f.ID != m.FindingID {
				continue
			}
			// A moment with no opening is an issue at a component open now,
			// named by any finding of it still open.
			if m.OpenedAt.IsZero() && f.ClosedAt != nil ||
				!m.OpenedAt.IsZero() && (!f.OpenedAt.Equal(m.OpenedAt) || !same(f.ClosedAt, m.ClosedAt)) {
				continue
			}
			out[i] = MomentNamed{FindingID: f.ID, Product: f.Product, BranchOrTag: f.BranchOrTag, Variant: f.Variant,
				OpenedRun: f.OpenedRun, ClosedRun: f.ClosedRun}
			for _, run := range []*int64{f.OpenedRun, f.ClosedRun} {
				if run != nil {
					runs[*run] = true
				}
			}
			break
		}
	}
	if err := s.nameIssuesAndComponents(ctx, moments, out); err != nil {
		return nil, err
	}
	reads, err := s.RunsRead(ctx, runs)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if run := out[i].OpenedRun; run != nil {
			out[i].OpenedRead = reads[*run]
		}
		if run := out[i].ClosedRun; run != nil {
			out[i].ClosedRead = reads[*run]
		}
	}
	if err := s.nameDecisions(ctx, decisions, out); err != nil {
		return nil, err
	}
	return out, nil
}

// nameIssuesAndComponents puts each moment's issue identifier and component
// names on its row. Both are read by identifiers the subject's own moments
// carry.
func (s *Store) nameIssuesAndComponents(ctx context.Context, moments []BurnMoment, out []MomentNamed) error {
	var issues, components []int64
	for _, m := range moments {
		issues = append(issues, m.VulnerabilityID)
		if m.ComponentID != 0 {
			components = append(components, m.ComponentID)
		}
	}
	issued := map[int64]string{}
	err := database.IDsInBatches(ctx, issues, func(ctx context.Context, batch []int64) error {
		var read []struct {
			ID         int64  `bun:"id"`
			Identifier string `bun:"identifier"`
		}
		if err := s.db.NewSelect().TableExpr(`"vulnerability" AS "v"`).
			ColumnExpr(`"v"."id", "v"."identifier"`).
			Where(`"v"."id" IN (?)`, bun.List(batch)).Scan(ctx, &read); err != nil {
			return err
		}
		for _, v := range read {
			issued[v.ID] = v.Identifier
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("name the issues listed: %w", err)
	}
	type named struct {
		ID      int64  `bun:"id"`
		Name    string `bun:"name"`
		Version string `bun:"version"`
		Purl    string `bun:"purl"`
	}
	components = slices.Compact(slices.Sorted(slices.Values(components)))
	byID := map[int64]named{}
	err = database.IDsInBatches(ctx, components, func(ctx context.Context, batch []int64) error {
		var read []named
		if err := s.db.NewSelect().TableExpr(`"component" AS "c"`).
			ColumnExpr(`"c"."id", "c"."name", "c"."version", COALESCE("c"."purl", '') AS "purl"`).
			Where(`"c"."id" IN (?)`, bun.List(batch)).Scan(ctx, &read); err != nil {
			return err
		}
		for _, c := range read {
			byID[c.ID] = c
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("name the components listed: %w", err)
	}
	for i, m := range moments {
		out[i].Issue = issued[m.VulnerabilityID]
		if c, ok := byID[m.ComponentID]; ok {
			out[i].Component, out[i].Version, out[i].Purl = c.Name, c.Version, c.Purl
		} else {
			out[i].Component = m.Identifying
		}
	}
	return nil
}

// RunsRead is what each run read, by run.
func (s *Store) RunsRead(ctx context.Context, runs map[int64]bool) (map[int64]RunRead, error) {
	out := map[int64]RunRead{}
	ids := slices.Sorted(maps.Keys(runs))
	err := database.IDsInBatches(ctx, ids, func(ctx context.Context, batch []int64) error {
		var read []struct {
			ID       int64  `bun:"id"`
			ScanID   *int64 `bun:"scan_id"`
			Recorded bool   `bun:"upload_recorded"`
		}
		if err := s.db.NewSelect().TableExpr(`"scan_run" AS "r"`).
			ColumnExpr(`"r"."id", "r"."scan_id", "r"."upload_recorded"`).
			Where(`"r"."id" IN (?)`, bun.List(batch)).Scan(ctx, &read); err != nil {
			return err
		}
		for _, r := range read {
			out[r.ID] = RunRead{Upload: r.ScanID, Rescan: r.Recorded && r.ScanID == nil}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read what the runs listed read: %w", err)
	}
	return out, nil
}

// nameDecisions puts each named dismissal's outcome on its row.
func (s *Store) nameDecisions(ctx context.Context, decisions []int64, out []MomentNamed) error {
	var ids []int64
	for _, d := range decisions {
		if d != 0 {
			ids = append(ids, d)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	ids = slices.Compact(slices.Sorted(slices.Values(ids)))
	outcomes := map[int64]string{}
	err := database.IDsInBatches(ctx, ids, func(ctx context.Context, batch []int64) error {
		var read []struct {
			ID      int64  `bun:"id"`
			Outcome string `bun:"outcome"`
		}
		if err := s.db.NewSelect().TableExpr(`"decision" AS "d"`).
			ColumnExpr(`"d"."id", "d"."outcome"`).
			Where(`"d"."id" IN (?)`, bun.List(batch)).Scan(ctx, &read); err != nil {
			return err
		}
		for _, d := range read {
			outcomes[d.ID] = d.Outcome
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("name the dismissals listed: %w", err)
	}
	for i, d := range decisions {
		if i < len(out) {
			out[i].Decision = outcomes[d]
		}
	}
	return nil
}
