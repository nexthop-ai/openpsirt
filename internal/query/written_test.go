// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// writtenTexts is the chart builder's own pairs of a tree and the text it
// writes for it. The interface's tests hold the writer to each text; this
// holds the parser to each tree, so the text a builder writes is read back as
// the tree it was written from.
const writtenTexts = "../../web/src/ui/queryTexts.json"

// writtenTree is a tree as the interface sends it, in the API's members.
type writtenTree struct {
	From  string `json:"from"`
	Every *struct {
		Column string `json:"column"`
		Unit   string `json:"unit"`
		Since  string `json:"since"`
		Last   *int   `json:"last"`
	} `json:"every"`
	Measures []string `json:"measures"`
	By       []string `json:"by"`
	Where    []struct {
		Field  string `json:"field"`
		Values []any  `json:"values"`
	} `json:"where"`
	Sort *struct {
		By         string `json:"by"`
		Descending bool   `json:"descending"`
	} `json:"sort"`
	Limit *int `json:"limit"`
}

func (w writtenTree) tree() Tree {
	out := Tree{From: w.From, Measures: w.Measures, By: w.By, Limit: w.Limit}
	if e := w.Every; e != nil {
		out.Every = &Every{Column: e.Column, Unit: e.Unit, Since: e.Since, Last: e.Last}
	}
	for _, c := range w.Where {
		out.Where = append(out.Where, Condition{Field: c.Field, Values: c.Values})
	}
	if s := w.Sort; s != nil {
		out.Sort = &Sort{By: s.By, Descending: s.Descending}
	}
	return out
}

func TestTheTextTheChartBuilderWritesReadsBackAsItsTree(t *testing.T) {
	raw, err := os.ReadFile(writtenTexts)
	if err != nil {
		t.Fatal(err)
	}
	var pairs []struct {
		Tree writtenTree `json:"tree"`
		Text string      `json:"text"`
	}
	if err := json.Unmarshal(raw, &pairs); err != nil {
		t.Fatal(err)
	}
	if len(pairs) == 0 {
		t.Fatal("no pairs were found, so this checked nothing")
	}
	for _, pair := range pairs {
		got, err := Parse(pair.Text)
		if err != nil {
			t.Errorf("%s was refused: %v", pair.Text, err)
			continue
		}
		if want := pair.Tree.tree(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s wrote %+v, want %+v", pair.Text, got, want)
		}
		if _, err := Check(Shipped(), got, Limits{Groups: 500, FilterValues: 50, Breakdowns: 3}); err != nil {
			t.Errorf("%s does not check: %v", pair.Text, err)
		}
	}
}
