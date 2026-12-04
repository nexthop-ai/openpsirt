// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"reflect"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// filtered is a filter's tree, beside what the field needs to be filtered on
// at all: one product kept, the field it refines, a table's period.
func filtered(table string, f Field, exclude bool) Tree {
	one := 1
	tree := Tree{From: table}
	if f.Name != fieldProduct {
		tree.Where = append(tree.Where, Condition{Field: fieldProduct, Values: []any{"x"}})
	}
	if f.Needs != "" {
		tree.Where = append(tree.Where, Condition{Field: f.Needs, Values: []any{"x"}})
	}
	value := any("x")
	switch {
	case f.Name == fieldPurl:
		value = "pkg:deb/"
	case f.Kind == Boolean:
		value = false
	case len(f.Values) > 0:
		value = f.Values[0]
	}
	tree.Where = append(tree.Where, Condition{Field: f.Name, Values: []any{value}, Exclude: exclude})
	return tree.withPeriod(table, &one)
}

func (t Tree) withPeriod(table string, one *int) Tree {
	cat := Shipped()
	if table == "" || table == OpenFindings {
		t.Measures = Counts(measureFindings)
		return t
	}
	vt := cat.table(table)
	t.Measures = Counts(vt.Measures[0].Name)
	if vt.current {
		t.By = []string{fieldRelease}
		return t
	}
	t.Every = &Every{Column: vt.Time[0].Name, Unit: vt.Time[0].Units[0], Last: one}
	return t
}

// Every filter the catalog says leaves values out is checked leaving one out,
// and every other is refused saying what to send, on every table.
func TestAFilterLeavesValuesOutExactlyWhereTheCatalogSaysItMay(t *testing.T) {
	cat := Shipped()
	tables := map[string][]Field{OpenFindings: cat.Fields}
	for _, table := range cat.Tables {
		tables[table.Name] = table.Fields
	}
	excluding, refused := 0, 0
	for table, fields := range tables {
		for _, f := range fields {
			if !f.Filter {
				continue
			}
			if _, err := Check(cat, filtered(table, f, false), roomy); err != nil {
				t.Errorf("%s keeping a value of %s was refused: %v", table, f.Name, err)
				continue
			}
			_, err := Check(cat, filtered(table, f, true), roomy)
			switch {
			case f.Excludes && err != nil:
				t.Errorf("%s leaving out a value of %s was refused: %v", table, f.Name, err)
			case f.Excludes:
				excluding++
			case err == nil:
				t.Errorf("%s leaving out a value of %s was taken, and the catalog says it is not", table, f.Name)
			case !refusal.In(err) || !strings.Contains(err.Error(), "send"):
				t.Errorf("%s leaving out a value of %s was refused saying nothing to send: %v", table, f.Name, err)
			default:
				refused++
			}
		}
	}
	if excluding == 0 || refused == 0 {
		t.Fatalf("%d filters left values out and %d were refused, so this checked one side only", excluding, refused)
	}
}

func TestLeavingOutOneOfTrueOrFalseIsRefusedNamingTheOther(t *testing.T) {
	_, err := Check(Shipped(), Tree{Measures: Counts(measureFindings),
		Where: []Condition{{Field: fieldExploited, Values: []any{true}, Exclude: true}}}, roomy)
	if err == nil || !strings.Contains(err.Error(), "send exploited = FALSE") {
		t.Errorf("leaving out exploited answered %v", err)
	}
}

func TestLeavingOutABandOverTimeIsRefusedNamingTheBandsToKeep(t *testing.T) {
	one := 1
	tree := Tree{From: Backlog, Measures: Counts(measureIssuesAtComponents),
		Every: &Every{Column: fieldAsOf, Unit: UnitDay, Last: &one}}
	for values, says := range map[string]string{
		"low":  "send severity IN ('critical', 'high', 'medium')",
		"high": "send the bands kept, from critical down to the least",
	} {
		tree.Where = []Condition{{Field: fieldSeverity, Values: []any{values}, Exclude: true}}
		_, err := Check(Shipped(), tree, roomy)
		if err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("leaving out %s over time answered %v, want it to say %q", values, err, says)
		}
	}
}

func TestLeavingOutAClosedValueWhereTheFieldOnlyKeepsNamesTheValuesToKeep(t *testing.T) {
	one := 1
	_, err := Check(Shipped(), Tree{From: CodeMoves, Measures: Counts(measureCodeMoves),
		Every: &Every{Column: fieldMovedAt, Unit: UnitDay, Last: &one},
		Where: []Condition{{Field: fieldMove, Values: []any{codeMoveOpened}, Exclude: true}}}, roomy)
	if err == nil || !strings.Contains(err.Error(), "send move IN ('"+codeMoveFixed+"')") {
		t.Errorf("leaving out an opened code move answered %v", err)
	}
}

func TestAProductLeftOutIsNoOneProductABranchNeeds(t *testing.T) {
	_, err := Check(Shipped(), Tree{Measures: Counts(measureFindings), Where: []Condition{
		{Field: fieldProduct, Values: []any{"mine"}, Exclude: true},
		{Field: fieldBranchOrTag, Values: []any{"master"}},
	}}, roomy)
	if err == nil || !strings.Contains(err.Error(), "needs exactly one product") {
		t.Errorf("a branch beside a product left out answered %v", err)
	}
}

func TestLeavingOutEveryValueOfAClosedFieldIsRefused(t *testing.T) {
	bands := []any{"critical", "high", "medium", "low"}
	for name, tree := range map[string]Tree{
		"where": {Measures: Counts(measureFindings), Where: []Condition{
			{Field: fieldSeverity, Values: bands, Exclude: true}}},
		"a count": {Measures: []MeasureAsked{{Name: measureFindings, As: "none_left", Where: []Condition{
			{Field: fieldSeverity, Values: bands, Exclude: true}}}}},
	} {
		_, err := Check(Shipped(), tree, Limits{Groups: 10, FilterValues: 10, Breakdowns: 3})
		if err == nil || !strings.Contains(err.Error(), "keeps nothing") {
			t.Errorf("leaving out every band in %s answered %v", name, err)
		}
	}
}

func TestLeavingValuesOutIsBoundedAsKeepingThem(t *testing.T) {
	_, err := Check(Shipped(), Tree{Measures: Counts(measureFindings), Where: []Condition{
		{Field: fieldComponent, Values: []any{"a", "b", "c", "d"}, Exclude: true}}}, roomy)
	if err == nil || !strings.Contains(err.Error(), "at most 3") {
		t.Errorf("four names left out under a bound of three answered %v", err)
	}
}

func TestACountsOwnConditionLeavingValuesOutKeepsTheRest(t *testing.T) {
	q, err := Check(Shipped(), Tree{Measures: []MeasureAsked{{Name: measureFindings, As: "worse", Where: []Condition{
		{Field: fieldSeverity, Values: []any{"low", "Medium"}, Exclude: true}}}}}, roomy)
	if err != nil {
		t.Fatal(err)
	}
	if got := q.measures[0].where[0].values; !reflect.DeepEqual(got, []any{"critical", "high"}) {
		t.Errorf("leaving out low and medium keeps %v", got)
	}
}

func TestPackagesOverTimeAreChosenBySeveralNamesKeptOrLeftOut(t *testing.T) {
	one := 1
	every := &Every{Column: fieldAsOf, Unit: UnitDay, Last: &one}
	q, err := Check(Shipped(), Tree{From: Backlog, Measures: Counts(measureIssuesAtComponents), Every: every,
		Where: []Condition{
			{Field: fieldComponent, Values: []any{"Linux", "linux-libc-dev"}, Exclude: true},
			{Field: fieldEcosystem, Values: []any{"deb", "golang"}},
		}}, roomy)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := q.Every()
	if !reflect.DeepEqual(n.Components, []string{"linux", "linux-libc-dev"}) || !n.LeaveComponents {
		t.Errorf("the components are %v, left out %v", n.Components, n.LeaveComponents)
	}
	want := []graph.PurlPrefix{graph.ParsePurlPrefix("pkg:deb/"), graph.ParsePurlPrefix("pkg:golang/")}
	if !reflect.DeepEqual(n.Purls, want) || n.LeavePurls {
		t.Errorf("the ecosystems chose %v, left out %v", n.Purls, n.LeavePurls)
	}
	for _, values := range [][]any{{"none"}, {"deb", "none"}} {
		_, err := Check(Shipped(), Tree{From: Backlog, Measures: Counts(measureIssuesAtComponents), Every: every,
			Where: []Condition{{Field: fieldEcosystem, Values: values, Exclude: true}}}, roomy)
		if err == nil || !strings.Contains(err.Error(), "chosen by component or beneath") {
			t.Errorf("leaving out ecosystem %v over time answered %v", values, err)
		}
	}
}
