// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// Tree is a query in the language's abstract form, as JSON carries it.
type Tree struct {
	// From is the table the measures are read from: open_findings where
	// empty.
	From string
	// Every divides a time column of the table into periods; nil for a
	// table read now.
	Every *Every
	// Measures is the counts asked for, at least one.
	Measures []MeasureAsked
	// By is the breakdowns, in the order the answer's columns take.
	By []string
	// Where is the filters. Every condition must hold.
	Where []Condition
	// Sort orders the groups; nil is the first measure, most first.
	Sort *Sort
	// Limit is the most groups returned; nil is the deployment's cap.
	Limit *int
	// Project is where the recent pace takes one count, nil for none.
	Project *Project
}

// oneProduct is whether the query filters on exactly one product, the one
// thing a branch, tag or variant name means something within.
func (t Tree) oneProduct() bool {
	for _, c := range t.Where {
		if c.Field == fieldProduct {
			return len(c.Values) == 1
		}
	}
	return false
}

// Condition keeps findings whose field holds one of the values.
type Condition struct {
	Field  string
	Values []any
}

// Sort names a breakdown or a measure of the query to order by.
type Sort struct {
	By         string
	Descending bool
}

// Limits is how large a query may be: the groups one answer holds, the
// values one condition names, and the breakdowns one query asks for. Each
// is a setting.
type Limits struct {
	Groups       int
	FilterValues int
	Breakdowns   int
}

// Checked is a query every name of which was found in the catalog and every
// value of which was checked against its field. Only Check makes one, so a
// statement is only ever built from a checked query.
type Checked struct {
	measures   []checkedMeasure
	by         []*Field
	where      []checkedCondition
	sortBy     string
	sortField  *Field
	descending bool
	limit      int
	// every is a query over a table read over time, nil for one over
	// open_findings.
	every *everyChecked
	// opened is EVERY over open_findings' own time column, nil for a query
	// of what is open now.
	opened *period
	// project is PROJECT checked, nil for none.
	project *projectChecked
	// releases is a query over code_releases, nil for any other.
	releases *releasesChecked
}

// Limit is the most groups the answer holds.
func (c Checked) Limit() int { return c.limit }

// byIdentity is whether the query is a trend over open_findings, divided by
// opened_at or broken down by release, which counts a component as its
// identifying name at any version (REQ-54); a count of what is open now
// counts each component row.
func (c Checked) byIdentity() bool {
	if c.opened != nil {
		return true
	}
	for _, f := range c.by {
		if f.Name == fieldRelease {
			return true
		}
	}
	return false
}

// OverTime is whether the query is answered a period a row: over a table
// read over time, or over open_findings divided by its time column.
func (c Checked) OverTime() bool { return c.every != nil || c.opened != nil }

type checkedCondition struct {
	field  *Field
	values []any
}

// packageType is what an ecosystem filter value must look like: the type a
// package identifier names, as its specification allows one to be spelled.
var packageType = regexp.MustCompile(`^[a-z][a-z0-9.+-]{0,63}$`)

// Check finds every name of a query in the catalog and checks every value,
// refusing the first thing wrong in words that say what to send instead.
func Check(cat Catalog, t Tree, lim Limits) (Checked, error) {
	var out Checked
	if t.From != "" && t.From != OpenFindings {
		table := cat.table(t.From)
		if table == nil {
			return out, refusal.Errorf("no table is called %q: read FROM one of %s", t.From, tableNames(cat))
		}
		if table.current {
			return checkReleases(table, t, lim)
		}
		return checkEvery(table, t, lim)
	}
	if t.Every != nil {
		p, err := checkPeriod(OpenFindings, cat.Time, *t.Every)
		if err != nil {
			return out, err
		}
		out.opened = &p
	}
	isTime := func(name string) bool {
		for _, c := range cat.Time {
			if c.Name == name {
				return true
			}
		}
		return false
	}
	if len(t.Measures) == 0 {
		return out, refusal.Errorf("the query names no measure: send at least one of %s", measureNames(cat))
	}
	measures, err := checkMeasures(currentTable(cat), t.Measures, lim)
	if err != nil {
		return out, err
	}
	out.measures = measures
	if t.Project != nil {
		return out, refusal.Errorf("PROJECT projects a count kept over time, and open_findings counts what is open " +
			"now: read FROM backlog EVERY as_of DAY")
	}

	if len(t.By) > lim.Breakdowns {
		return out, refusal.Errorf("the query asks for %d breakdowns, and a query takes at most %d: drop %d",
			len(t.By), lim.Breakdowns, len(t.By)-lim.Breakdowns)
	}
	product := t.oneProduct()
	for _, name := range t.By {
		if isTime(name) {
			return out, refusal.Errorf("%s is a time column: EVERY groups by it, so leave it out of the breakdowns", name)
		}
		f := cat.field(name)
		if f == nil || !f.Breakdown {
			return out, refusal.Errorf("no breakdown is called %q: send one of %s", name, breakdownNames(cat))
		}
		if slices.Contains(out.by, f) {
			return out, refusal.Errorf("the breakdown %s is named twice: name each breakdown once", name)
		}
		for _, m := range out.measures {
			if !slices.Contains(m.Supports, name) {
				return out, refusal.Errorf("the measure %s cannot be broken down by %s: break it down by one of %s",
					m.Name, name, strings.Join(m.Supports, ", "))
			}
		}
		if f.NeedsProduct && !product {
			return out, refusal.Errorf("a breakdown by %s needs exactly one product, since two products may use one name: "+
				"add a condition on %s naming one", name, fieldProduct)
		}
		out.by = append(out.by, f)
	}

	seen := map[string]bool{}
	for _, c := range t.Where {
		if isTime(c.Field) {
			return out, refusal.Errorf("%s is bounded by EVERY's SINCE or LAST: leave the condition on it out", c.Field)
		}
		f := cat.field(c.Field)
		if f == nil || !f.Filter {
			return out, refusal.Errorf("no filter is called %q: send one of %s", c.Field, filterNames(cat))
		}
		if f.NeedsProduct && !product {
			return out, refusal.Errorf("a filter on %s needs exactly one product, since two products may use one name: "+
				"add a condition on %s naming one", f.Name, fieldProduct)
		}
		if seen[f.Name] {
			return out, refusal.Errorf("%s is filtered twice: send its values in one condition", f.Name)
		}
		seen[f.Name] = true
		values, err := checkValues(f, c.Values, lim)
		if err != nil {
			return out, err
		}
		out.where = append(out.where, checkedCondition{field: f, values: values})
	}

	if out.opened != nil {
		if t.Sort != nil {
			return out, refusal.Errorf("an answer over time comes in the order of its periods: leave the sort out")
		}
		if t.Limit != nil {
			return out, refusal.Errorf("an answer over time holds every period EVERY names: bound them with SINCE or LAST, " +
				"and leave the limit out")
		}
	}
	if err := out.checkSort(t.Sort); err != nil {
		return out, err
	}

	out.limit = lim.Groups
	if t.Limit != nil {
		if *t.Limit < 1 || *t.Limit > lim.Groups {
			return out, refusal.Errorf("the limit is %d, and an answer holds from 1 to %d groups: "+
				"send a limit in that range, or none for %d", *t.Limit, lim.Groups, lim.Groups)
		}
		out.limit = *t.Limit
	}
	return out, nil
}

// checkSort finds the sort key among the query's own breakdowns and
// measures. With none, a breakdown naming its own order orders the groups in
// it, and otherwise the first measure, most first.
func (c *Checked) checkSort(s *Sort) error {
	if s == nil {
		// A breakdown naming its own order, such as release, comes in it:
		// releases read in the order they went out.
		for _, f := range c.by {
			if f.order != "" {
				c.sortBy, c.sortField = breakdownColumn(f), f
				return nil
			}
		}
		c.sortBy, c.descending = measureColumn(c.measures[0]), true
		return nil
	}
	c.descending = s.Descending
	for _, m := range c.measures {
		if m.column == s.By {
			c.sortBy = measureColumn(m)
			return nil
		}
	}
	for _, f := range c.by {
		if f.Name == s.By {
			c.sortBy, c.sortField = breakdownColumn(f), f
			return nil
		}
	}
	var names []string
	for _, f := range c.by {
		names = append(names, f.Name)
	}
	for _, m := range c.measures {
		names = append(names, m.column)
	}
	return refusal.Errorf("the query is sorted by %q, which is none of its breakdowns or measures: sort by one of %s",
		s.By, strings.Join(names, ", "))
}

// checkValues checks a condition's values against its field: their number,
// their type and, for a closed field, their membership. A text value comes
// back lowered and a true or false as one or zero, the forms the statement
// compares.
func checkValues(f *Field, values []any, lim Limits) ([]any, error) {
	if len(values) == 0 {
		return nil, refusal.Errorf("the condition on %s names no value: send at least one, or leave the condition out", f.Name)
	}
	if len(values) > lim.FilterValues {
		return nil, refusal.Errorf("the condition on %s names %d values, and a condition takes at most %d",
			f.Name, len(values), lim.FilterValues)
	}
	out := make([]any, 0, len(values))
	for _, v := range values {
		var value any
		switch f.Kind {
		case Boolean:
			b, ok := v.(bool)
			if !ok {
				return nil, refusal.Errorf("%s takes true or false, and %s is neither", f.Name, said(v))
			}
			value = 0
			if b {
				value = 1
			}
		default:
			s, ok := v.(string)
			if !ok {
				return nil, refusal.Errorf("%s takes text, and %s is not text", f.Name, said(v))
			}
			s = strings.ToLower(strings.TrimSpace(s))
			if err := admits(f, s); err != nil {
				return nil, err
			}
			value = s
		}
		if slices.Contains(out, value) {
			return nil, refusal.Errorf("the condition on %s names %s twice: name each value once", f.Name, said(v))
		}
		out = append(out, value)
	}
	return out, nil
}

// admits refuses a text value its field does not take.
func admits(f *Field, value string) error {
	if len(f.Values) > 0 {
		if !slices.Contains(f.Values, value) {
			return refusal.Errorf("%q is not a value of %s: send one of %s", value, f.Name, strings.Join(f.Values, ", "))
		}
		return nil
	}
	if f.Name == fieldEcosystem && value != database.NoPackageType && !packageType.MatchString(value) {
		return refusal.Errorf("%q is not a package type: send a letter, then letters, digits, dots, pluses or dashes, "+
			"64 at most, or %s for a component with no package identifier", value, database.NoPackageType)
	}
	return nil
}

// said is a value as a refusal quotes it.
func said(v any) string {
	if s, ok := v.(string); ok {
		return fmt.Sprintf("%q", s)
	}
	if v == nil {
		return "null"
	}
	return fmt.Sprintf("%v", v)
}

func measureNames(cat Catalog) string {
	names := make([]string, 0, len(cat.Measures))
	for _, m := range cat.Measures {
		names = append(names, m.Name)
	}
	return strings.Join(names, ", ")
}

func breakdownNames(cat Catalog) string {
	var names []string
	for _, f := range cat.Fields {
		if f.Breakdown {
			names = append(names, f.Name)
		}
	}
	return strings.Join(names, ", ")
}

func filterNames(cat Catalog) string {
	var names []string
	for _, f := range cat.Fields {
		if f.Filter {
			names = append(names, f.Name)
		}
	}
	return strings.Join(names, ", ")
}
