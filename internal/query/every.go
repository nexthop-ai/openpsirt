// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"slices"
	"strings"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// Every divides a time column into periods: the column, the unit, and
// either the day the first period starts or how many periods end today.
type Every struct {
	Column string
	Unit   string
	// Since is a date, written as 2026-03-31; empty is the day the earliest
	// finding in the selection opened.
	Since string
	// Last is how many periods of the unit, the last ending today; nil
	// where Since or nothing bounds them.
	Last *int
}

// Unit is one unit EVERY divides a time column into, as a client names it.
type Unit struct {
	Name string
	// Label names the unit's series, as a screen offers it.
	Label string
	// Periods names a count of the unit.
	Periods string
	// Most is how many periods of it EVERY answers at most.
	Most int
	// Window is how many periods a chart over the unit starts on.
	Window int
}

// Units is every unit EVERY divides by, in the order a client offers them:
// two years of days at most, the widest a burndown is drawn over, and the
// weeks and months inside them. LAST 24 MONTHS can reach 731 days, and its
// first month then starts where the window does.
func Units() []Unit {
	return []Unit{
		{Name: UnitDay, Label: "Every day", Periods: "Days", Most: finding.MostBurndownDays, Window: 30},
		{Name: UnitWeek, Label: "Every week", Periods: "Weeks", Most: finding.MostBurndownDays / 7, Window: 12},
		{Name: UnitMonth, Label: "Every month", Periods: "Months", Most: 24, Window: 12},
	}
}

// mostPeriods is how many periods of a unit EVERY answers at most, zero for
// a unit it does not divide by.
func mostPeriods(unit string) int {
	for _, each := range Units() {
		if each.Name == unit {
			return each.Most
		}
	}
	return 0
}

// everyChecked is a query over a table read over time with its columns,
// period and selection checked.
type everyChecked struct {
	table *VirtualTable
	period
	// by is the breakdowns' names, in the order the answer holds them.
	by []string
	// least is the least severe band kept, empty for every band.
	least string
	// fixReleased and dismissed are the one value of each kept, nil for
	// both.
	fixReleased *bool
	dismissed   *bool
	// moves is the moves kept, empty for every one.
	moves []string
	// series and method are the code findings kept, empty for every one.
	series, method string
	narrowing      Narrowing
}

// checkEvery checks a query over a table read over time: its measures,
// breakdowns and filters against the table's own, and its EVERY against the
// table's time columns.
func checkEvery(table *VirtualTable, t Tree, lim Limits) (Checked, error) {
	var out Checked
	e := &everyChecked{table: table}
	out.every = e
	if t.Every == nil {
		return out, refusal.Errorf("%s is read only over time: add EVERY %s %s, or every with column %s",
			table.Name, table.Time[0].Name, strings.ToUpper(table.Time[0].Units[0]), table.Time[0].Name)
	}
	p, err := checkPeriod(table.Name, table.Time, *t.Every)
	if err != nil {
		return out, err
	}
	e.period = p
	if len(t.Measures) == 0 {
		return out, refusal.Errorf("the query names no measure: send %s", tableMeasures(table))
	}
	measures, err := checkMeasures(overTimeTable(table), t.Measures, lim)
	if err != nil {
		return out, err
	}
	out.measures = measures

	if len(t.By) > lim.Breakdowns {
		return out, refusal.Errorf("the query asks for %d breakdowns, and a query takes at most %d: drop %d",
			len(t.By), lim.Breakdowns, len(t.By)-lim.Breakdowns)
	}
	if table.oneBreakdown && len(t.By) > 1 {
		return out, refusal.Errorf("%s is split one way at a time: break it down by one of %s",
			table.Name, tableBreakdowns(table))
	}
	if table.codeFindings && t.Every.Since == "" && t.Every.Last == nil {
		return out, refusal.Errorf("%s is read over the periods SINCE or LAST names: add one", table.Name)
	}
	lacked := func(name string) error {
		if slices.Contains(e.column.lacks, name) {
			return refusal.Errorf("%s over %s is not offered: %s. Leave %s out, or read EVERY %s",
				name, e.column.Name, e.column.why, name, table.Time[0].Name)
		}
		return nil
	}
	for _, c := range t.Where {
		if err := lacked(c.Field); err != nil {
			return out, err
		}
	}
	for _, m := range t.Measures {
		for _, c := range m.Where {
			if err := lacked(c.Field); err != nil {
				return out, err
			}
		}
	}
	if err := builtNamesNoDeparture(e.column, t); err != nil {
		return out, err
	}
	for _, name := range t.By {
		if err := lacked(name); err != nil {
			return out, err
		}
		if table.timeColumn(name) != nil {
			return out, refusal.Errorf("%s is a time column: EVERY groups by it, so leave it out of the breakdowns", name)
		}
		f := table.field(name)
		if f == nil || !f.Breakdown {
			return out, refusal.Errorf("%s breaks down by %s alone: drop %q", table.Name, tableBreakdowns(table), name)
		}
		if slices.Contains(out.by, f) {
			return out, refusal.Errorf("the breakdown %s is named twice: name each breakdown once", name)
		}
		out.by = append(out.by, f)
		e.by = append(e.by, f.Name)
	}

	if err := e.checkWhere(table, t.Where, lim); err != nil {
		return out, err
	}
	if t.Sort != nil {
		return out, refusal.Errorf("an answer over time comes in the order of its periods: leave the sort out")
	}
	if t.Limit != nil {
		return out, refusal.Errorf("an answer over time holds every period EVERY names: bound them with SINCE or LAST, " +
			"and leave the limit out")
	}
	if t.Project != nil {
		if err := checkProject(&out, t, lim); err != nil {
			return out, err
		}
	}
	return out, nil
}

// period is EVERY checked: the time column, the unit, and day 0.
type period struct {
	column *TimeColumn
	unit   string
	// since is day 0, zero for the day the earliest row of the selection
	// holds.
	since time.Time
}

// checkPeriod checks EVERY against a table's time columns and the unit's
// bounds.
func checkPeriod(table string, columns []TimeColumn, every Every) (period, error) {
	var out period
	for i := range columns {
		if columns[i].Name == every.Column {
			out.column = &columns[i]
		}
	}
	if out.column == nil {
		return out, refusal.Errorf("EVERY divides a time column of %s, and %q is none: send %s",
			table, every.Column, timeColumns(columns))
	}
	unit := strings.ToLower(every.Unit)
	if !slices.Contains(out.column.Units, unit) {
		return out, refusal.Errorf("%s is divided by %s: send one of those as the unit", out.column.Name, unitNames(out.column))
	}
	out.unit = unit
	today := time.Now().UTC().Truncate(24 * time.Hour)
	switch {
	case every.Since != "" && every.Last != nil:
		return out, refusal.Errorf("SINCE and LAST both bound the periods: send one of them")
	case every.Since != "":
		day, err := time.Parse(time.DateOnly, every.Since)
		if err != nil {
			return out, refusal.Errorf("SINCE takes a date, written as 2026-03-31")
		}
		if day.After(today) {
			return out, refusal.Errorf("SINCE is today or earlier")
		}
		out.since = day
	case every.Last != nil:
		most := mostPeriods(unit)
		if *every.Last < 1 || *every.Last > most {
			return out, refusal.Errorf("LAST takes from 1 to %d periods of a %s: send a number in that range", most, unit)
		}
		out.since = unitSteps[unit].Back(*every.Last, today.AddDate(0, 0, 1))
	}
	return out, nil
}

// checkWhere checks each filter against the table's own columns: each names
// exactly one value but a severity filter, which names a band and every worse
// one, and a move filter, which names any moves.
func (e *everyChecked) checkWhere(table *VirtualTable, where []Condition, lim Limits) error {
	seen := map[string]bool{}
	for _, c := range where {
		if table.timeColumn(c.Field) != nil {
			return refusal.Errorf("%s is bounded by EVERY's SINCE or LAST: leave the condition on it out", c.Field)
		}
		f := table.field(c.Field)
		if f == nil || !f.Filter {
			return refusal.Errorf("%s takes no filter called %q: send one of %s", table.Name, c.Field, tableFilters(table))
		}
		if seen[f.Name] {
			return refusal.Errorf("%s is filtered twice: send its values in one condition", f.Name)
		}
		seen[f.Name] = true
		if c.Exclude && !f.Excludes {
			return notLeftOut(f, table.Name, c.Values)
		}
	}
	product := false
	for _, c := range where {
		if c.Field == fieldProduct && len(c.Values) == 1 && !c.Exclude {
			product = true
		}
	}
	for _, c := range where {
		f := table.field(c.Field)
		if f.NeedsProduct && !product {
			return refusal.Errorf("a filter on %s needs exactly one product, since two products may use one name: "+
				"add a condition on %s naming one", f.Name, fieldProduct)
		}
		if f.Needs != "" && !seen[f.Needs] {
			return refusal.Errorf("%s narrows %s: add a condition on %s, or leave %s out", f.Name, f.Needs, f.Needs, f.Name)
		}
		switch {
		case f.AndWorse:
			least, err := andWorse(f, c.Values, lim)
			if err != nil {
				return err
			}
			e.least = least
			continue
		case f.Name == fieldMethod:
			values, err := checkValues(f, c.Values, lim)
			if err != nil {
				return err
			}
			if len(values) != 1 {
				return refusal.Errorf("%s over time takes exactly one value: send one", f.Name)
			}
			e.method = values[0].(string)
			continue
		case f.Name == fieldMove:
			values, err := checkValues(f, c.Values, lim)
			if err != nil {
				return err
			}
			if c.Exclude {
				if err := keepsSomething(f, values); err != nil {
					return err
				}
				values = complement(f, values)
			}
			for _, m := range f.Values {
				if slices.Contains(values, any(m)) {
					e.moves = append(e.moves, m)
				}
			}
			continue
		case !f.One && (f.Name == fieldComponent || f.Name == fieldPurl || f.Name == fieldEcosystem):
			if err := e.packages(f, c, lim); err != nil {
				return err
			}
			continue
		}
		if len(c.Values) != 1 {
			return refusal.Errorf("%s over time takes exactly one value: send one", f.Name)
		}
		if f.Kind == Boolean {
			b, ok := c.Values[0].(bool)
			if !ok {
				return refusal.Errorf("%s takes true or false, and %s is neither", f.Name, said(c.Values[0]))
			}
			if f.Name == fieldDismissed {
				e.dismissed = &b
			} else {
				e.fixReleased = &b
			}
			continue
		}
		s, ok := c.Values[0].(string)
		if !ok {
			return refusal.Errorf("%s takes text, and %s is not text", f.Name, said(c.Values[0]))
		}
		s = strings.TrimSpace(s)
		if !f.Typed {
			s = strings.ToLower(s)
		}
		if s == "" {
			return refusal.Errorf("the condition on %s names an empty value: send a name, or leave the condition out", f.Name)
		}
		// A source package is one name; a * there would match itself and
		// keep nothing.
		if f.Name == fieldComponent && strings.Contains(s, "*") {
			return refusal.Errorf("component on %s names one source package, and takes no *: send the whole name",
				table.Name)
		}
		if err := e.narrow(f.Name, s); err != nil {
			return err
		}
	}
	if seen[fieldEcosystem] && seen[fieldPurl] {
		return refusal.Errorf("ecosystem and purl both choose packages by their identifier: " +
			"send the ecosystem as the start of the prefix, such as pkg:deb/debian/, and leave ecosystem out")
	}
	return nil
}

// packages records a filter choosing packages by several names, prefixes or
// ecosystems, kept or left out. An ecosystem is the prefix every identifier
// of its type starts with, so it chooses as a prefix does.
func (e *everyChecked) packages(f *Field, c Condition, lim Limits) error {
	values, err := checkValues(f, c.Values, lim)
	if err != nil {
		return err
	}
	n := &e.narrowing
	for _, v := range values {
		value := v.(string)
		if value == "" {
			return refusal.Errorf("the condition on %s names an empty value: send a name, or leave the condition out", f.Name)
		}
		switch f.Name {
		case fieldComponent:
			n.Components = append(n.Components, value)
		case fieldPurl:
			prefix := graph.ParsePurlStart(value)
			if prefix.Empty() {
				return refusal.Errorf("purl is a package identifier prefix, such as pkg:github/sonic-net/ or pkg:deb/debian/curl")
			}
			n.Purls = append(n.Purls, prefix)
		default:
			// A component with no package identifier is chosen by name.
			if value == database.NoPackageType {
				return refusal.Errorf("ecosystem over time names a package type: a component with no package identifier " +
					"is chosen by component or beneath")
			}
			n.Purls = append(n.Purls, graph.ParsePurlPrefix("pkg:"+value+"/"))
		}
	}
	if f.Name == fieldComponent {
		n.LeaveComponents = c.Exclude
	} else {
		n.LeavePurls = c.Exclude
	}
	return nil
}

// narrow records one filter's value in the selection.
func (e *everyChecked) narrow(field, value string) error {
	n := &e.narrowing
	switch field {
	case fieldProduct:
		n.Product = value
	case fieldBranchOrTag:
		n.BranchOrTag = value
	case fieldVariant:
		n.Variant = value
	case fieldComponent:
		n.Component = value
	case fieldComponentVersion:
		n.ComponentVersion = value
	case fieldBeneath:
		n.Beneath = value
	case fieldBeneathVersion:
		n.BeneathVersion = value
	case fieldBeneathEcosystem:
		n.BeneathEcosystem = value
	case fieldBeneathNamespace:
		n.BeneathNamespace = value
	case fieldBeneathPurl:
		n.BeneathPurl = value
	case fieldSeries:
		e.series = value
	}
	return nil
}

// andWorse checks a severity filter that keeps a band and every worse one,
// and answers the least severe band kept.
func andWorse(f *Field, values []any, lim Limits) (string, error) {
	if len(values) == 0 {
		return "", refusal.Errorf("the condition on %s names no value: send at least one, or leave the condition out", f.Name)
	}
	if len(values) > lim.FilterValues {
		return "", refusal.Errorf("the condition on %s names %d values, and a condition takes at most %d",
			f.Name, len(values), lim.FilterValues)
	}
	bands := finding.Bands()
	kept := map[string]bool{}
	for _, v := range values {
		s, ok := v.(string)
		if !ok {
			return "", refusal.Errorf("%s takes text, and %s is not text", f.Name, said(v))
		}
		s = strings.ToLower(strings.TrimSpace(s))
		if err := admits(f, s); err != nil {
			return "", err
		}
		if kept[s] {
			return "", refusal.Errorf("the condition on %s names %s twice: name each value once", f.Name, said(v))
		}
		kept[s] = true
	}
	// The least severe band named decides the bands kept: it and every
	// worse one.
	least := 0
	for i, band := range bands {
		if kept[band] {
			least = i
		}
	}
	if len(kept) != least+1 {
		return "", refusal.Errorf("%s keeps a band and every worse one: to keep %s and worse, send %s",
			f.Name, bands[least], strings.Join(bands[:least+1], ", "))
	}
	return bands[least], nil
}

func tableNames(cat Catalog) string {
	names := []string{OpenFindings}
	for _, t := range cat.Tables {
		names = append(names, t.Name)
	}
	return strings.Join(names, ", ")
}

func tableMeasures(table *VirtualTable) string {
	names := make([]string, 0, len(table.Measures))
	for _, m := range table.Measures {
		names = append(names, m.Name)
	}
	return strings.Join(names, ", ")
}

func tableBreakdowns(table *VirtualTable) string {
	var names []string
	for _, f := range table.Fields {
		if f.Breakdown {
			names = append(names, f.Name)
		}
	}
	return strings.Join(names, ", ")
}

func tableFilters(table *VirtualTable) string {
	var names []string
	for _, f := range table.Fields {
		if f.Filter {
			names = append(names, f.Name)
		}
	}
	return strings.Join(names, ", ")
}

func timeColumns(columns []TimeColumn) string {
	names := make([]string, 0, len(columns))
	for _, c := range columns {
		names = append(names, c.Name)
	}
	return strings.Join(names, " or ")
}

func unitNames(column *TimeColumn) string {
	units := column.Units
	if len(units) < 2 {
		return strings.Join(units, "")
	}
	return strings.Join(units[:len(units)-1], ", ") + " or " + units[len(units)-1]
}

// builtNamesNoDeparture refuses a moves query by build date that keeps
// left_not_done by name: a departure not done is no flow between two
// snapshots by build date, so no count of it is known. A count that keeps
// it through an exclusion reads the other moves.
func builtNamesNoDeparture(column *TimeColumn, t Tree) error {
	if column.Name != fieldBuiltAt {
		return nil
	}
	named := func(c Condition) bool {
		return c.Field == fieldMove && !c.Exclude && slices.Contains(c.Values, any(moveLeftNotDone))
	}
	conditions := slices.Clone(t.Where)
	for _, m := range t.Measures {
		conditions = append(conditions, m.Where...)
	}
	for _, c := range conditions {
		if named(c) {
			return refusal.Errorf("%s over %s is not offered: a departure not done is no flow between snapshots "+
				"by build date. Leave it out, or read EVERY %s", moveLeftNotDone, fieldBuiltAt, fieldMovedAt)
		}
	}
	return nil
}
