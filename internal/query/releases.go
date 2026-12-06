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
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// CodeReleases is the table of the code findings each tagged release of one
// product holds now, answered by the release line's own computation and only
// for a reader of security testing material.
const CodeReleases = "code_releases"

// The columns of code_releases beyond the code finding selection's.
const (
	fieldReleasedOn = "released_on"
	fieldState      = "state"
)

// The states a code finding of a release stands in, in the order a table
// shows them, spelled as the code finding list spells them.
const (
	stateOpen             = string(analysis.Open)
	stateDismissed        = string(analysis.Dismissed)
	stateNotSecurity      = string(analysis.NotSecurity)
	stateNoLongerDetected = string(analysis.NoLongerDetected)
)

var stateValues = []string{stateOpen, stateDismissed, stateNotSecurity, stateNoLongerDetected}

var stateLabels = map[string]string{
	stateOpen:             "Open",
	stateDismissed:        "Dismissed",
	stateNotSecurity:      "Not security",
	stateNoLongerDetected: "No longer detected",
}

// codeReleasesTable is code_releases as the catalog lists it.
func codeReleasesTable() VirtualTable {
	var selected []Field
	for _, f := range codeSelection() {
		switch f.Name {
		case fieldBranchOrTag, fieldBeneath, fieldBeneathVersion, fieldBeneathEcosystem, fieldBeneathNamespace:
			continue
		case fieldProduct:
			f.Description = "The product, by name: exactly one, whose security testing material you read"
		}
		f.Breakdown = false
		selected = append(selected, f)
	}
	return VirtualTable{
		Name: CodeReleases, Label: "Code findings by release",
		Summary: "Code findings not fixed in each tagged release of one product, counted now",
		Description: "One row for each code finding not fixed on a build of a tagged release, counted once however " +
			"many of the release's builds hold it, and answered now. A release is listed once a run of a series in " +
			"the selection was applied to one of its builds. Read now, never over time, one product at a time, by a " +
			"reader of security testing material",
		codeFindings: true,
		current:      true,
		Measures: []Measure{{
			Name: measureCodeFindings, Label: "Code findings",
			Description: "Code findings not fixed on the release's builds now",
			Supports:    []string{fieldRelease, fieldReleasedOn, fieldTier},
		}},
		Fields: append([]Field{
			{
				Name: fieldRelease, Label: "Release", Kind: Text, Breakdown: true, Leads: true,
				Description: "The tagged release, by name. Every answer is broken down by it. Releases come in the order " +
					"each went out, where somebody said, and the day it was declared otherwise",
			},
			{
				Name: fieldReleasedOn, Label: "Went out", Kind: Date, Breakdown: true,
				Description: "The day the release went out, where somebody said, and the day it was declared otherwise",
			},
			{
				Name: fieldTier, Label: "Tier", Kind: Text, Values: tierNames(), Breakdown: true, Counted: true,
				Labels: tierLabels, Description: "The tier of the rule's weaknesses as rated now",
			},
			{
				Name: fieldState, Label: "State", Kind: Text, Values: stateValues, Counted: true, Labels: stateLabels,
				Description: "What stands on the code finding on a build of the release: open is answered by nothing; " +
					"dismissed is dismissed by a decision or a suppression rule; not-security is decided not a security " +
					"issue; no-longer-detected is unseen by a comparable run. One on two builds in two states counts in " +
					"both, so a count names one state. Counted only",
			},
		}, selected...),
	}
}

// releasesChecked is a query over code_releases with its breakdowns,
// selection, order and limit checked.
type releasesChecked struct {
	table *VirtualTable
	// by is the breakdowns' names, release first.
	by []string
	// order is the index of the count the releases are ordered by, -1 for
	// the order they went out.
	order      int
	descending bool
	limit      int
	series     string
	method     string
	narrowing  Narrowing
}

// checkReleases checks a query over code_releases: counts, breakdowns led by
// release, one product, and an order by release or by a count.
func checkReleases(table *VirtualTable, t Tree, lim Limits) (Checked, error) {
	var out Checked
	if t.Every != nil {
		return out, refusal.Errorf("%s answers each release now, never over time: leave EVERY out", table.Name)
	}
	if t.Project != nil {
		return out, refusal.Errorf("PROJECT projects a count kept over time, and %s counts each release now: "+
			"project code_findings EVERY as_of DAY", table.Name)
	}
	if len(t.Measures) == 0 {
		return out, refusal.Errorf("the query names no measure: send %s", tableMeasures(table))
	}
	measures, err := checkMeasures(overTimeTable(table), t.Measures, lim)
	if err != nil {
		return out, err
	}
	for _, m := range measures {
		var tier, state *checkedCondition
		for i := range m.where {
			switch m.where[i].field.Name {
			case fieldTier:
				tier = &m.where[i]
			case fieldState:
				state = &m.where[i]
			}
		}
		if state != nil && len(state.values) != 1 {
			return out, refusal.Errorf("a code finding on two builds in two states counts in both, so a count names "+
				"one state: give %s one, and count each other state with a count of its own", m.column)
		}
		if state != nil && (tier != nil || slices.Contains(t.By, fieldTier)) {
			return out, refusal.Errorf("a release's states are not split by tier: count %s by state or by tier, "+
				"never both", m.column)
		}
	}
	out.measures = measures
	r := &releasesChecked{table: table}
	if len(t.By) > lim.Breakdowns {
		return out, refusal.Errorf("the query asks for %d breakdowns, and a query takes at most %d: drop %d",
			len(t.By), lim.Breakdowns, len(t.By)-lim.Breakdowns)
	}
	for _, name := range t.By {
		f := table.field(name)
		if f == nil || !f.Breakdown {
			return out, refusal.Errorf("%s breaks down by %s alone: drop %q", table.Name, tableBreakdowns(table), name)
		}
		if slices.Contains(out.by, f) {
			return out, refusal.Errorf("the breakdown %s is named twice: name each breakdown once", name)
		}
		out.by = append(out.by, f)
		r.by = append(r.by, f.Name)
	}
	if len(r.by) == 0 || r.by[0] != fieldRelease {
		return out, refusal.Errorf("%s answers a row for each release: GROUP BY release first", table.Name)
	}
	e := &everyChecked{table: table}
	if err := e.checkWhere(table, t.Where, lim); err != nil {
		return out, err
	}
	if e.narrowing.Product == "" {
		return out, refusal.Errorf("%s is one product's releases: add a condition on product naming one", table.Name)
	}
	r.series, r.method, r.narrowing = e.series, e.method, e.narrowing
	if s := t.Sort; s != nil {
		r.descending = s.Descending
		switch s.By {
		case fieldRelease, fieldReleasedOn:
			r.order = -1
		default:
			r.order = slices.IndexFunc(measures, func(m checkedMeasure) bool { return m.column == s.By })
			if r.order < 0 {
				return out, refusal.Errorf("the query is sorted by %q: sort by release, released_on or one of its "+
					"counts", s.By)
			}
		}
	} else {
		r.order = -1
	}
	if t.Limit != nil {
		most := min(lim.Groups, database.APlot.Most)
		if *t.Limit < 1 || *t.Limit > most {
			return out, refusal.Errorf("the limit is %d, and an answer holds from 1 to %d releases: "+
				"send a limit in that range, or none for the newest %d", *t.Limit, most, database.APlot.ByDefault)
		}
		r.limit = *t.Limit
	}
	out.releases = r
	out.limit = lim.Groups
	return out, nil
}

// Releases is the selection a query over code_releases names, the series
// and method it keeps, and whether it is one.
func (c Checked) Releases() (n Narrowing, series, method string, ok bool) {
	if c.releases == nil {
		return Narrowing{}, "", "", false
	}
	return c.releases.narrowing, c.releases.series, c.releases.method, true
}

// RunCodeReleases answers a checked query over code_releases in a resolved
// scope, each release a row or a row for each tier, in the order asked.
// Without LIMIT it is the plot's newest releases; with LIMIT n, the first n
// releases in that order out of the most a plot holds. Truncated says older
// releases, or releases past n, were left out.
func (s *Store) RunCodeReleases(ctx context.Context, subject access.Subject, q Checked,
	scope analysis.Scope) (Table, error) {
	r := q.releases
	if r == nil {
		return Table{}, errNotEvery
	}
	read := 0
	if r.limit > 0 {
		read = database.APlot.Most
	}
	released, cut, err := s.byRelease(ctx, subject, scope, read)
	if err != nil {
		return Table{}, err
	}
	columns := columnsOf(q)
	shown := map[string]string{}
	for _, each := range released {
		if each.Shown != "" && each.Shown != each.BranchOrTag {
			shown[each.BranchOrTag] = each.Shown
		}
	}
	if len(shown) > 0 {
		columns[0].Labels = shown
	}
	out := Table{Columns: columns, Truncated: cut}
	order, truncated := r.shown(q, released)
	out.Truncated = out.Truncated || truncated
	tiers := []string{""}
	if slices.Contains(r.by, fieldTier) {
		tiers = tierNames()
	}
	for _, i := range order {
		each := released[i]
		for _, tier := range tiers {
			row := make([]any, 0, len(columns))
			for _, name := range r.by {
				switch name {
				case fieldRelease:
					row = append(row, each.BranchOrTag)
				case fieldReleasedOn:
					row = append(row, each.Cut.UTC().Format(time.DateOnly))
				case fieldTier:
					row = append(row, tier)
				}
			}
			for _, m := range q.measures {
				row = append(row, releaseCount(m, each, tier))
			}
			out.Rows = append(out.Rows, row)
		}
	}
	return out, nil
}

// shown is the releases an answer shows, as indexes into those read, in the
// order asked, and whether a limit left some out.
func (r *releasesChecked) shown(q Checked, released []analysis.Release) ([]int, bool) {
	order := make([]int, len(released))
	for i := range order {
		order[i] = i
	}
	if r.order >= 0 {
		m := q.measures[r.order]
		sort.SliceStable(order, func(a, b int) bool {
			x, y := releaseCount(m, released[order[a]], ""), releaseCount(m, released[order[b]], "")
			if r.descending {
				return x > y
			}
			return x < y
		})
	} else if r.descending {
		slices.Reverse(order)
	}
	// In release order oldest first, a limit keeps the newest n, so the
	// window never shifts as older tags are read; any other order keeps its
	// first n.
	if r.limit > 0 && len(order) > r.limit {
		if r.order < 0 && !r.descending {
			return order[len(order)-r.limit:], true
		}
		return order[:r.limit], true
	}
	return order, false
}

// releaseCount is one count of a release: in the state its own FILTER names,
// or not fixed in the tiers it keeps, within one tier where the row is one.
func releaseCount(m checkedMeasure, r analysis.Release, tier string) int64 {
	for _, c := range m.where {
		if c.field.Name != fieldState {
			continue
		}
		switch c.values[0] {
		case stateOpen:
			return int64(r.Open)
		case stateDismissed:
			return int64(r.Dismissed)
		case stateNotSecurity:
			return int64(r.NotSecurity)
		default:
			return int64(r.NoLongerDetected)
		}
	}
	tierKept := func(name string) bool { return keeps(m.where, fieldTier, name) }
	if tier != "" {
		if !tierKept(tier) {
			return 0
		}
		return int64(r.ByTier[tier])
	}
	if !slices.ContainsFunc(m.where, func(c checkedCondition) bool { return c.field.Name == fieldTier }) {
		return int64(r.NotFixed)
	}
	var n int64
	for _, name := range tierNames() {
		if tierKept(name) {
			n += int64(r.ByTier[name])
		}
	}
	return n
}
