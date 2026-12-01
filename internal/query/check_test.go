// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

var roomy = Limits{Groups: 10, FilterValues: 3, Breakdowns: 2}

func TestAMeasureIsBrokenDownOnlyByWhatItSupports(t *testing.T) {
	// No measure of the current catalog refuses a breakdown, so the rule is
	// held over a catalog where one does.
	cat := Current()
	cat.Measures[0].Supports = []string{fieldSeverity}
	if _, err := Check(cat, Tree{Measures: []string{cat.Measures[0].Name}, By: []string{fieldSeverity}}, roomy); err != nil {
		t.Errorf("a supported breakdown was refused: %v", err)
	}
	_, err := Check(cat, Tree{Measures: []string{cat.Measures[0].Name}, By: []string{fieldEcosystem}}, roomy)
	if err == nil || !refusal.In(err) || !strings.Contains(err.Error(), "cannot be broken down by ecosystem") {
		t.Errorf("an unsupported breakdown answered %v", err)
	}
}

func TestEveryNameOfTheCurrentCatalogIsOneACheckedQueryTakes(t *testing.T) {
	// Each field is asked of a query the way the catalog offers it, so a
	// field the catalog lists and the checker or translator cannot use is
	// caught here.
	cat := Current()
	checked := 0
	for _, m := range cat.Measures {
		for _, f := range cat.Fields {
			// One product named, so a field that needs one has it.
			tree := Tree{Measures: []string{m.Name}, Where: []Condition{{Field: fieldProduct, Values: []any{"x"}}}}
			if f.Breakdown {
				tree.By = []string{f.Name}
			}
			if f.Filter {
				value := any("x")
				switch {
				case f.Kind == Boolean:
					value = true
				case len(f.Values) > 0:
					value = f.Values[0]
				}
				if f.Name != fieldProduct {
					tree.Where = append(tree.Where, Condition{Field: f.Name, Values: []any{value}})
				}
			}
			q, err := Check(cat, tree, roomy)
			if err != nil {
				t.Errorf("%s with %s was refused: %v", m.Name, f.Name, err)
				continue
			}
			if f.Breakdown && (len(q.by) != 1 || q.by[0].value == nil) {
				t.Errorf("%s breaks down by nothing it can read", f.Name)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no query was checked, so this checked nothing")
	}
}

func TestEveryCheckedValueIsInTheFormTheStatementCompares(t *testing.T) {
	q, err := Check(Current(), Tree{
		Measures: []string{"findings"},
		Where: []Condition{
			{Field: fieldSeverity, Values: []any{" High "}},
			{Field: fieldExploited, Values: []any{true, false}},
		},
	}, roomy)
	if err != nil {
		t.Fatal(err)
	}
	if got := q.where[0].values; len(got) != 1 || got[0] != "high" {
		t.Errorf("a severity is compared as %v", got)
	}
	if got := q.where[1].values; len(got) != 2 || got[0] != 1 || got[1] != 0 {
		t.Errorf("true and false are compared as %v", got)
	}
}
