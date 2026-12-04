// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// MeasureAsked is one count a query asks for: a catalog measure, the
// conditions it alone counts under, and the name its column takes.
type MeasureAsked struct {
	// Name is the catalog measure counted.
	Name string
	// Where is the conditions this count alone holds to, on fields the
	// table's catalog marks as taking a count's own conditions. Every one
	// holds, on top of the query's WHERE.
	Where []Condition
	// As is the name the answer's column takes, empty for the measure's.
	As string
}

// Column is the name the answer gives the count's column.
func (m MeasureAsked) Column() string {
	if m.As != "" {
		return m.As
	}
	return m.Name
}

// checkedMeasure is a count found in the catalog: the measure, its own
// conditions checked against their fields, and the column it answers in.
type checkedMeasure struct {
	*Measure
	where  []checkedCondition
	column string
}

// asName is what a count's or a projection's name may be: a letter, then
// letters, digits and underscores, in lower case, as the text writes a name.
// Sixty at most: a statement prefixes its column with two characters, and
// PostgreSQL cuts an identifier at 63, so two longer names could meet.
var asName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,59}$`)

// Readable is a column's name as a screen labels it: its underscores as
// spaces and its first letter in capitals, so no_fix_yet reads No fix yet.
func Readable(name string) string {
	if name == "" {
		return ""
	}
	said := strings.ReplaceAll(name, "_", " ")
	return strings.ToUpper(said[:1]) + said[1:]
}

// measureTable is what checking a query's counts reads of the table it
// names: its measures and fields by name, the names a column may not take,
// and what a refusal lists.
type measureTable struct {
	name     string
	measure  func(string) *Measure
	field    func(string) *Field
	measures string
	// taken is every name of the table's own columns, which a count's name
	// may not repeat.
	taken []string
}

// checkMeasures finds each count a query asks for in its table, checks the
// conditions it counts under, and names its column. Two counts may share a
// measure where each has its own name.
func checkMeasures(table measureTable, asked []MeasureAsked, lim Limits) ([]checkedMeasure, error) {
	var out []checkedMeasure
	for _, a := range asked {
		m := table.measure(a.Name)
		if m == nil {
			return nil, refusal.Errorf("no measure is called %q on %s: send one of %s", a.Name, table.name, table.measures)
		}
		column := a.Column()
		if a.As != "" {
			if !asName.MatchString(a.As) {
				return nil, refusal.Errorf("%q is no name a count takes: send a letter, then letters, digits and "+
					"underscores, 60 at most", a.As)
			}
			if slices.Contains(table.taken, a.As) {
				return nil, refusal.Errorf("%s is a column of %s: name the count something else", a.As, table.name)
			}
		}
		for _, held := range out {
			if held.column != column {
				continue
			}
			if a.As == "" {
				return nil, refusal.Errorf("the measure %s is named twice: name each measure once, or give each count "+
					"its own name with AS", a.Name)
			}
			return nil, refusal.Errorf("two counts are named %s: give each its own name", column)
		}
		where, err := checkCountWhere(table, a, lim)
		if err != nil {
			return nil, err
		}
		out = append(out, checkedMeasure{Measure: m, where: where, column: column})
	}
	return out, nil
}

// checkCountWhere checks the conditions one count holds to: each on a field
// of the table that takes a count's own conditions, once, with values its
// field takes. A severity here is the bands named, never a band and every
// worse one, since it picks rows the query already counts.
func checkCountWhere(table measureTable, a MeasureAsked, lim Limits) ([]checkedCondition, error) {
	var out []checkedCondition
	seen := map[string]bool{}
	for _, c := range a.Where {
		f := table.field(c.Field)
		if f == nil || !f.Counted {
			return nil, refusal.Errorf("a count's own FILTER on %s takes %s, and %q is not one of them",
				table.name, countedNames(table), c.Field)
		}
		if seen[f.Name] {
			return nil, refusal.Errorf("the count %s conditions %s twice: send its values in one condition",
				a.Column(), f.Name)
		}
		seen[f.Name] = true
		if c.Exclude && (f.Kind == Boolean || len(f.Values) == 0) {
			return nil, notLeftOut(f, table.name, c.Values)
		}
		values, err := checkValues(f, c.Values, lim)
		if err != nil {
			return nil, err
		}
		// A counted field is closed, so the values it leaves out are the
		// values it keeps of the rest: one form for every count to read.
		if c.Exclude {
			if err := keepsSomething(f, values); err != nil {
				return nil, err
			}
			values = complement(f, values)
		}
		out = append(out, checkedCondition{field: f, values: values})
	}
	return out, nil
}

// countedNames is the fields of a table a count's own conditions take.
func countedNames(table measureTable) string {
	var names []string
	for _, name := range table.fieldNames() {
		if f := table.field(name); f != nil && f.Counted {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return "no field"
	}
	return strings.Join(names, ", ")
}

// fieldNames is every name the table holds a field under, in the order
// taken lists them.
func (t measureTable) fieldNames() []string {
	var out []string
	for _, name := range t.taken {
		if t.field(name) != nil {
			out = append(out, name)
		}
	}
	return out
}

// keeps is whether a count's own conditions keep one value of a field. A
// field it names no condition on keeps every value. A boolean is compared as
// one or zero, the form checkValues answers.
func keeps(where []checkedCondition, field string, value any) bool {
	for _, c := range where {
		if c.field.Name != field {
			continue
		}
		if b, ok := value.(bool); ok {
			value = 0
			if b {
				value = 1
			}
		}
		return slices.Contains(c.values, value)
	}
	return true
}

// currentTable is open_findings as checking its counts reads it.
func currentTable(cat Catalog) measureTable {
	taken := make([]string, 0, len(cat.Fields)+len(cat.Time))
	for _, f := range cat.Fields {
		taken = append(taken, f.Name)
	}
	for _, c := range cat.Time {
		taken = append(taken, c.Name)
	}
	return measureTable{name: OpenFindings, measure: cat.measure, field: cat.field,
		measures: measureNames(cat), taken: taken}
}

// overTimeTable is a table read over time as checking its counts reads it.
func overTimeTable(table *VirtualTable) measureTable {
	taken := make([]string, 0, len(table.Fields)+len(table.Time))
	for _, f := range table.Fields {
		taken = append(taken, f.Name)
	}
	for _, c := range table.Time {
		taken = append(taken, c.Name)
	}
	return measureTable{name: table.Name, measure: table.measure, field: table.field,
		measures: tableMeasures(table), taken: taken}
}
