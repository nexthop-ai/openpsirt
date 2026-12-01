// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"context"
	"slices"
	"sort"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/analysis"
	"github.com/nexthop-ai/openpsirt/internal/weakness"
)

// CodeFindings is the table of code findings not fixed, read over time. It
// is answered by the code finding trend's own computation, and only for a
// reader of security testing material in the one product it names.
const CodeFindings = "code_findings"

// The columns of code_findings beyond the selection's.
const (
	fieldTier   = "tier"
	fieldSeries = "series"
	fieldMethod = "method"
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

// codeFindingsTable is code_findings as the catalog lists it.
func codeFindingsTable() VirtualTable {
	selection := selection()
	return VirtualTable{
		Name: CodeFindings, Label: "Code findings",
		Description: "One row for each code finding not fixed at a snapshot moment, counted once however many builds " +
			"hold it. A decision answers a code finding without fixing it, and a run missing it fixes nothing. Read " +
			"only over time, beside a filter naming one product, by a reader of security testing material in it; " +
			"anybody else is refused",
		needsProduct: true,
		oneBreakdown: true,
		Measures: []Measure{{
			Name: measureCodeFindings, Label: "Code findings",
			Description: "Code findings not fixed at the period's last snapshot",
			Supports:    []string{fieldTier, fieldSeries, fieldMethod},
		}},
		Fields: []Field{
			{
				Name: fieldTier, Label: "Tier", Kind: Text, Values: tierNames(), Breakdown: true,
				Description: "The tier of the rule's weaknesses as rated now",
			},
			{
				Name: fieldSeries, Label: "Series", Kind: Text, Breakdown: true, Filter: true, One: true,
				Description: "The analyzer series, by name, matched without regard to capitals. A name the product " +
					"holds no series under keeps nothing",
			},
			{
				Name: fieldMethod, Label: "Method", Kind: Text, Values: analysis.Methods(), Breakdown: true, Filter: true,
				One: true, Description: "The testing method that reported the code finding. sast is static analysis",
			},
			selection[0], selection[1], selection[2],
		},
		Time: []TimeColumn{{
			Name: fieldAsOf, Label: "As of", Kind: Snapshot, Units: []string{UnitDay, UnitWeek},
			Description: "The moment the code findings are read at: each day's end, midnight UTC, through today's " +
				"coming one. A code finding is dated by when the run that opened it was applied. A period holds its " +
				"last snapshot",
		}},
	}
}

// measureCodeFindings is code_findings' row measure.
const measureCodeFindings = "code_findings"

// CodeFindingsAsked is whether a checked query reads code_findings, and the
// series and method it keeps, empty for every one.
func (c Checked) CodeFindingsAsked() (series, method string, ok bool) {
	if c.every == nil || c.every.table.Name != CodeFindings {
		return "", "", false
	}
	return c.every.series, c.every.method, true
}

// RunCodeFindings answers a checked query over code_findings in a resolved
// scope: the code finding trend over every day from day 0, a period read at
// its last day. The trend refuses anybody who does not read security testing
// material in the scope's product.
func (s *Store) RunCodeFindings(ctx context.Context, subject access.Subject, q Checked,
	scope analysis.Scope) (Table, error) {
	out := Table{Columns: columnsEvery(q)}
	e := q.every
	if e == nil || e.table.Name != CodeFindings {
		return out, errNotEvery
	}
	day := 24 * time.Hour
	until := time.Now().UTC().Truncate(day).Add(day)
	days := int(until.Sub(e.since) / day)
	since := until.Add(-time.Duration(days) * day)
	trended, err := analysis.Trend(ctx, s.db, subject, scope, since, day, days)
	if err != nil {
		return Table{}, err
	}
	out.Notes.DayZero = &since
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
	for _, period := range periods(len(trended.Points), unitDays[e.unit]) {
		p := trended.Points[period.to-1]
		at := lastDay(p.At)
		if len(e.by) == 0 {
			out.Rows = append(out.Rows, []any{at, int64(p.NotFixed)})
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
			out.Rows = append(out.Rows, []any{at, value, int64(split[value])})
		}
	}
	return out, nil
}
