// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/analysis"
	"github.com/nexthop-ai/openpsirt/internal/database"
)

// CodeCounted is one code finding a row behind a count of a code finding
// table names: its occurrence, the finding it is read by, and what it was
// counted under.
type CodeCounted struct {
	Occurrence string
	Finding    int64
	// Tier, Series and Method are the splits the trend counts it in; on
	// code_releases, the tier alone.
	Tier, Series, Method string
	// Release is the release counting it, and States the states it stands
	// in on the release's builds, on code_releases alone.
	Release string
	States  []string
}

// RunCountedCode answers the rows behind one count of a checked query over
// a code finding table in a resolved scope, read the way its answer was: the
// code finding trend, or each release's code findings, told each code
// finding it counts by the same pass. A page of limit rows from offset is
// kept; a limit of zero or less keeps every row.
func (s *Store) RunCountedCode(ctx context.Context, subject access.Subject, q Checked, scope analysis.Scope,
	cell Cell, limit, offset int) (Counted, error) {
	m, values, err := q.counting(cell)
	if err != nil {
		return Counted{}, err
	}
	var listed []CountedRow
	if q.releases != nil {
		listed, err = s.countedReleases(ctx, subject, q, scope, m, values)
	} else {
		listed, err = s.countedCodeTrend(ctx, subject, q, scope, cell, m, values)
	}
	if err != nil {
		return Counted{}, err
	}
	out := Counted{Table: q.table(), Count: int64(len(listed)), Total: len(listed)}
	if cell.Change {
		out.Moved = movedCounts(listed, map[string]int{codeMoveOpened: 0, codeMoveFixed: 1})
	}
	out.Rows = paged(listed, limit, offset)
	return out, nil
}

// countedCodeTrend is the rows behind a count of code_findings or
// code_moves: what the trend's last snapshot of the period holds, or what
// opened or was fixed on each day of the periods, the first day of the window
// excepted, as the answer leaves it unknown.
func (s *Store) countedCodeTrend(ctx context.Context, subject access.Subject, q Checked, scope analysis.Scope,
	cell Cell, m checkedMeasure, values map[string]any) ([]CountedRow, error) {
	e := q.every
	since, days := e.codeWindow()
	points, told, err := analysis.TrendRows(ctx, s.db, subject, scope, since, 24*time.Hour, days)
	if err != nil {
		return nil, err
	}
	through := cell.Through
	if through == "" {
		through = cell.From
	}
	var in []span
	for _, period := range periods(trendEnds(points), unitSteps[e.unit]) {
		at := lastDay(points[period.to-1].At)
		if at >= cell.From && at <= through {
			in = append(in, period)
		}
	}
	listed := []CountedRow{}
	if len(in) == 0 {
		return listed, nil
	}
	// A breakdown's value the cell names keeps the code findings counted
	// under it.
	split := func(t analysis.TrendTold) bool {
		for field, value := range values {
			switch field {
			case fieldTier:
				if t.Tier != value {
					return false
				}
			case fieldSeries:
				if t.Series != value {
					return false
				}
			case fieldMethod:
				if t.Method != value {
					return false
				}
			}
		}
		return true
	}
	row := func(t analysis.TrendTold, day int, move string, id int64) CountedRow {
		return CountedRow{Day: lastDay(points[day].At), Move: move, Code: &CodeCounted{
			Occurrence: t.Occurrence, Finding: id, Tier: t.Tier, Series: t.Series, Method: t.Method,
		}}
	}
	if e.table.Name == CodeFindings {
		snapshot := in[len(in)-1].to - 1
		for _, t := range told {
			if !split(t) || !slices.ContainsFunc(t.Spans, func(s [2]int) bool { return s[0] <= snapshot && snapshot < s[1] }) {
				continue
			}
			listed = append(listed, row(t, snapshot, "", t.At(snapshot)))
		}
	} else {
		kept := codeMoveValues
		if len(e.moves) > 0 {
			kept = e.moves
		}
		counts := func(move string) bool {
			if !slices.Contains(kept, move) || !keeps(m.where, fieldMove, move) {
				return false
			}
			asked, named := values[fieldMove]
			return !named || asked == move
		}
		inDays := func(day int) bool {
			return day > 0 && slices.ContainsFunc(in, func(p span) bool { return day >= p.from && day < p.to })
		}
		for _, t := range told {
			for _, s := range t.Spans {
				if counts(codeMoveOpened) && inDays(s[0]) {
					listed = append(listed, row(t, s[0], codeMoveOpened, t.OpenedAt(s[0])))
				}
				if s[1] < len(points) && counts(codeMoveFixed) && inDays(s[1]) {
					listed = append(listed, row(t, s[1], codeMoveFixed, t.FixedAt(s[1])))
				}
			}
		}
	}
	tiers := tierNames()
	slices.SortStableFunc(listed, func(a, b CountedRow) int {
		return cmp.Or(
			cmp.Compare(a.Day, b.Day),
			cmp.Compare(slices.Index(codeMoveValues, a.Move), slices.Index(codeMoveValues, b.Move)),
			cmp.Compare(slices.Index(tiers, a.Code.Tier), slices.Index(tiers, b.Code.Tier)),
			cmp.Compare(a.Code.Occurrence, b.Code.Occurrence),
		)
	})
	return listed, nil
}

// countedReleases is the rows behind a count of code_releases: each code
// finding a release the answer shows counts, in the state or tiers the count
// keeps and at the cell's release, day and tier where it names them.
func (s *Store) countedReleases(ctx context.Context, subject access.Subject, q Checked, scope analysis.Scope,
	m checkedMeasure, values map[string]any) ([]CountedRow, error) {
	r := q.releases
	read := 0
	if r.limit > 0 {
		read = database.APlot.Most
	}
	released, _, err := analysis.ByReleaseRows(ctx, s.db, subject, scope, read)
	if err != nil {
		return nil, err
	}
	order, _ := r.shown(q, released)
	var state string
	tiered := false
	for _, c := range m.where {
		switch c.field.Name {
		case fieldState:
			state = c.values[0].(string)
		case fieldTier:
			tiered = true
		}
	}
	listed := []CountedRow{}
	for _, i := range order {
		each := released[i]
		if asked, named := values[fieldRelease]; named && asked != each.BranchOrTag {
			continue
		}
		if asked, named := values[fieldReleasedOn]; named && asked != each.Cut.UTC().Format(time.DateOnly) {
			continue
		}
		for _, t := range each.Told {
			if asked, named := values[fieldTier]; named && asked != t.Tier {
				continue
			}
			stands := make([]string, len(t.States))
			for k, st := range t.States {
				stands[k] = string(st)
			}
			switch {
			case state != "":
				if !slices.Contains(stands, state) {
					continue
				}
			case tiered:
				if !keeps(m.where, fieldTier, t.Tier) {
					continue
				}
			}
			listed = append(listed, CountedRow{Code: &CodeCounted{
				Occurrence: t.Occurrence, Finding: t.Finding, Tier: t.Tier, Release: each.BranchOrTag, States: stands,
			}})
		}
	}
	tiers := tierNames()
	rank := map[string]int{}
	for k, i := range order {
		rank[released[i].BranchOrTag] = k
	}
	slices.SortStableFunc(listed, func(a, b CountedRow) int {
		return cmp.Or(
			cmp.Compare(rank[a.Code.Release], rank[b.Code.Release]),
			cmp.Compare(slices.Index(tiers, a.Code.Tier), slices.Index(tiers, b.Code.Tier)),
			cmp.Compare(a.Code.Occurrence, b.Code.Occurrence),
		)
	})
	return listed, nil
}
