// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/analysis"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/weakness"
)

// CodeFindings is the table of code findings not fixed, read over time, and
// CodeMoves the table of their moves. Both are answered by the code finding
// trend's own computation, and only for a reader of security testing
// material.
const (
	CodeFindings = "code_findings"
	CodeMoves    = "code_moves"
)

// The columns of the code finding tables beyond the selection's.
const (
	fieldTier             = "tier"
	fieldSeries           = "series"
	fieldMethod           = "method"
	fieldComponentVersion = "component_version"
)

// The moves of a code finding.
const (
	codeMoveOpened = "opened"
	codeMoveFixed  = "fixed"
)

// codeMoveValues is every move of a code finding, in the order a chart draws
// them.
var codeMoveValues = []string{codeMoveOpened, codeMoveFixed}

// The row measures of the code finding tables.
const (
	measureCodeFindings = "code_findings"
	measureCodeMoves    = "code_moves"
)

// tierNames is every tier of a rule's weaknesses, in the order a chart draws
// them.
func tierNames() []string {
	out := make([]string, 0, len(weakness.Tiers()))
	for _, tier := range weakness.Tiers() {
		out = append(out, tier.Name())
	}
	return out
}

// tierLabels is the words each tier of a rule's weaknesses is shown by.
var tierLabels = map[string]string{
	"memory-safety": "Memory safety",
	"input":         "Input reaching where it should not",
	"resource":      "Resource or error unhandled",
	"other":         "Everything else",
}

// methodLabels is the words each testing method is shown by: its initials,
// as testing methods are spoken.
func methodLabels() map[string]string {
	out := map[string]string{}
	for _, method := range analysis.Methods() {
		out[method] = strings.ToUpper(method)
	}
	return out
}

// codeSelection is the selection both code finding tables take: the
// product, which may be left out, a build, a source package, and a subtree.
func codeSelection() []Field {
	byName := map[string]Field{}
	for _, f := range selection() {
		byName[f.Name] = f
	}
	product := byName[fieldProduct]
	product.Description = "The product, by name. Left out, every product in use whose security testing material you " +
		"read. One you cannot read contributes no rows, as one never declared; one you read without its security " +
		"testing material is refused"
	return []Field{
		{
			Name: fieldSeries, Label: "Series", Kind: Text, Breakdown: true, Filter: true, One: true,
			Description: "The analyzer series, by name, matched without regard to capitals. A name no product holds " +
				"a series under keeps nothing",
		},
		{
			Name: fieldMethod, Label: "Method", Kind: Text, Values: analysis.Methods(), Breakdown: true, Filter: true,
			Labels: methodLabels(),
			One:    true, Description: "The testing method that reported the code finding. sast is static analysis",
		},
		product, byName[fieldBranchOrTag], byName[fieldVariant],
		{
			Name: fieldComponent, Label: "Component", Kind: Text, Filter: true, One: true,
			Description: "Code findings placed on one source package: a source of this name, or the source a binary " +
				"of this name was built from, without regard to capitals. A build's root names the build itself",
		},
		{
			Name: fieldComponentVersion, Label: "Component version", Kind: Text, Filter: true, One: true, Typed: true,
			Needs: fieldComponent, Description: "The version of the source package component names",
		},
		byName[fieldBeneath], byName[fieldBeneathVersion], byName[fieldBeneathEcosystem], byName[fieldBeneathNamespace],
	}
}

// codeFindingsTables is code_findings and code_moves as the catalog lists
// them.
func codeFindingsTables() []VirtualTable {
	findings := VirtualTable{
		Name: CodeFindings, Label: "Code findings",
		Summary: "Code findings from security testing not fixed yet, as they stood each day",
		Description: "One row for each code finding not fixed at a snapshot moment, counted once however many builds " +
			"hold it. A decision answers a code finding without fixing it, and a run missing it fixes nothing. Read " +
			"only over time, by a reader of security testing material; a product named whose security testing " +
			"material you do not read is refused",
		codeFindings: true,
		oneBreakdown: true,
		Measures: []Measure{{
			Name: measureCodeFindings, Label: "Code findings",
			Description: "Code findings not fixed at the period's last snapshot",
			Supports:    []string{fieldTier, fieldSeries, fieldMethod},
		}},
		Fields: append([]Field{{
			Name: fieldTier, Label: "Tier", Kind: Text, Values: tierNames(), Breakdown: true, Labels: tierLabels,
			Description: "The tier of the rule's weaknesses as rated now",
		}}, codeSelection()...),
		Time: []TimeColumn{{
			Name: fieldAsOf, Label: "Scan date", Kind: Snapshot, Units: []string{UnitDay, UnitWeek, UnitMonth},
			Description: "The moment the code findings are read at: each day's end, midnight UTC, through today's " +
				"coming one. A code finding is dated by when the run that opened it was applied. A period holds its " +
				"last snapshot",
		}},
	}
	// The trend splits what is not fixed, never what moved, so a move is
	// broken down by its kind alone.
	selected := codeSelection()
	for i := range selected {
		selected[i].Breakdown = false
	}
	moves := VirtualTable{
		Name: CodeMoves, Label: "New and fixed code findings",
		Summary: "Code findings opened or fixed, by the day it happened",
		Description: "One row for each move of a code finding into or out of the set code_findings counts, on the " +
			"day it moved. Read only over time, refused as code_findings is",
		codeFindings: true,
		oneBreakdown: true,
		Measures: []Measure{{
			Name: measureCodeMoves, Label: "Code finding moves",
			Description: "Moves in the period",
			Supports:    []string{fieldMove},
		}},
		Fields: append([]Field{{
			Name: fieldMove, Label: "Move", Kind: Text, Values: codeMoveValues, Breakdown: true, Filter: true,
			Counted: true, Labels: map[string]string{codeMoveOpened: "Opened", codeMoveFixed: "Fixed"},
			Description: "opened is not fixed at the day's end and not at the day before's; fixed is closed as fixed " +
				"in the day. The first day has nothing before it, so nothing moves in it",
		}}, selected...),
		Time: []TimeColumn{{
			Name: fieldMovedAt, Label: "Date moved", Kind: Event, Units: []string{UnitDay, UnitWeek, UnitMonth},
			Description: "The day the move happened, midnight UTC to midnight UTC. A period holds every move in it",
		}},
	}
	return []VirtualTable{findings, moves}
}

// CodeFindingsAsked is whether a checked query reads a code finding table,
// and the series and method it keeps, empty for every one.
func (c Checked) CodeFindingsAsked() (series, method string, ok bool) {
	if c.every == nil || !c.every.table.codeFindings {
		return "", "", false
	}
	return c.every.series, c.every.method, true
}

// RunCodeFindings answers a checked query over a code finding table in a
// resolved scope: the code finding trend over every day from day 0, a
// period read at its last day, or its moves summed over its days. The trend
// counts only what the subject reads as security testing material; the
// caller refuses a named product the subject does not.
func (s *Store) RunCodeFindings(ctx context.Context, subject access.Subject, q Checked,
	scope analysis.Scope) (Table, error) {
	out := Table{Columns: columnsEvery(q)}
	e := q.every
	if e == nil || !e.table.codeFindings {
		return out, errNotEvery
	}
	since, days := e.codeWindow()
	trended, err := s.codeTrend(ctx, subject, scope, since, 24*time.Hour, days)
	if err != nil {
		return Table{}, err
	}
	out.Notes.DayZero = &since
	out.Notes.AnalyzerChanges = trended.Markers
	out.Notes.NoLongerDetected = &trended.NoLongerDetected
	if e.table.Name == CodeMoves {
		out.Rows = e.codeMoveRows(q.measures, trended.Points)
		return out, nil
	}
	var series []string
	if slices.Contains(e.by, fieldSeries) {
		named := map[string]bool{}
		for _, p := range trended.Points {
			for name := range p.BySeries {
				named[name] = true
			}
		}
		for name := range named {
			series = append(series, name)
		}
		sort.Strings(series)
	}
	for _, period := range periods(trendEnds(trended.Points), unitSteps[e.unit]) {
		p := trended.Points[period.to-1]
		at := lastDay(p.At)
		// Every count of a code finding table counts the same rows, since
		// none takes conditions of its own.
		each := func(n int) []any {
			row := make([]any, 0, len(q.measures))
			for range q.measures {
				row = append(row, int64(n))
			}
			return row
		}
		if len(e.by) == 0 {
			out.Rows = append(out.Rows, append([]any{at}, each(p.NotFixed)...))
			continue
		}
		split, values := p.ByTier, tierNames()
		switch e.by[0] {
		case fieldSeries:
			split, values = p.BySeries, series
		case fieldMethod:
			split, values = p.ByMethod, analysis.Methods()
		}
		for _, value := range values {
			out.Rows = append(out.Rows, append([]any{at, value}, each(split[value])...))
		}
	}
	if q.project != nil && len(trended.Points) > 0 {
		out.Projection = q.project.ofCodeFindings(e, q.measures, trended.Points, since, time.Now().UTC())
	}
	return out, nil
}

// codeWindow is the day a code finding table's trend starts at and how many
// days it reads: from the query's day 0 through today, at most the widest
// window back, as every table over time.
func (e *everyChecked) codeWindow() (time.Time, int) {
	day := 24 * time.Hour
	until := time.Now().UTC().Truncate(day).Add(day)
	since := e.since
	if earliest := until.AddDate(0, 0, -finding.MostBurndownDays); since.Before(earliest) {
		since = earliest
	}
	days := int(until.Sub(since) / day)
	return until.Add(-time.Duration(days) * day), days
}

// trendEnds is the midnight ending each day of the code finding trend.
func trendEnds(points []analysis.TrendPoint) []time.Time {
	out := make([]time.Time, len(points))
	for i, p := range points {
		out[i] = p.At
	}
	return out
}

// codeMoveRows is each period's moves, summed over its days: one row, or
// one for each move kept, each holding every count. The first day has no day
// before it to differ from, so what moved in it is unknown, and a period
// holding it answers nil rather than a sum missing a day.
func (e *everyChecked) codeMoveRows(measures []checkedMeasure, points []analysis.TrendPoint) [][]any {
	kept := codeMoveValues
	if len(e.moves) > 0 {
		kept = e.moves
	}
	var rows [][]any
	for _, period := range periods(trendEnds(points), unitSteps[e.unit]) {
		at := lastDay(points[period.to-1].At)
		moved := map[string]int64{}
		for i := max(period.from, 1); i < period.to; i++ {
			moved[codeMoveOpened] += int64(points[i].Opened)
			moved[codeMoveFixed] += int64(points[i].Fixed)
		}
		counts := func(moves []string) []any {
			row := make([]any, 0, len(measures))
			for _, m := range measures {
				var n int64
				for _, move := range moves {
					if keeps(m.where, fieldMove, move) {
						n += moved[move]
					}
				}
				if period.from == 0 {
					row = append(row, nil)
				} else {
					row = append(row, n)
				}
			}
			return row
		}
		if len(e.by) == 0 {
			rows = append(rows, append([]any{at}, counts(kept)...))
			continue
		}
		for _, move := range kept {
			rows = append(rows, append([]any{at, move}, counts([]string{move})...))
		}
	}
	return rows
}
