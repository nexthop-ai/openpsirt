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
	Measures []writtenMeasure `json:"measures"`
	By       []string         `json:"by"`
	Where    []struct {
		Field   string `json:"field"`
		Values  []any  `json:"values"`
		Exclude bool   `json:"exclude"`
	} `json:"where"`
	Sort *struct {
		By         string `json:"by"`
		Descending bool   `json:"descending"`
	} `json:"sort"`
	Limit   *int `json:"limit"`
	Project *struct {
		Measure string `json:"measure"`
		Toward  []struct {
			Measure string `json:"measure"`
			Count   *int   `json:"count"`
		} `json:"toward"`
		Pace *struct {
			Last int    `json:"last"`
			Unit string `json:"unit"`
		} `json:"pace"`
		As string `json:"as"`
	} `json:"project"`
}

// writtenMeasure is a count as the interface sends it: a measure's name, or
// the measure with its own conditions and name.
type writtenMeasure struct{ MeasureAsked }

func (m *writtenMeasure) UnmarshalJSON(raw []byte) error {
	if err := json.Unmarshal(raw, &m.Name); err == nil {
		return nil
	}
	var asked struct {
		Measure string `json:"measure"`
		Where   []struct {
			Field   string `json:"field"`
			Values  []any  `json:"values"`
			Exclude bool   `json:"exclude"`
		} `json:"where"`
		As string `json:"as"`
	}
	if err := json.Unmarshal(raw, &asked); err != nil {
		return err
	}
	m.Name, m.As = asked.Measure, asked.As
	for _, c := range asked.Where {
		m.Where = append(m.Where, Condition{Field: c.Field, Values: c.Values, Exclude: c.Exclude})
	}
	return nil
}

func (w writtenTree) tree() Tree {
	out := Tree{From: w.From, By: w.By, Limit: w.Limit}
	for _, m := range w.Measures {
		out.Measures = append(out.Measures, m.MeasureAsked)
	}
	if p := w.Project; p != nil {
		out.Project = &Project{Measure: p.Measure, As: p.As}
		for _, target := range p.Toward {
			out.Project.Toward = append(out.Project.Toward, Target{Measure: target.Measure, Count: target.Count})
		}
		if p.Pace != nil {
			out.Project.Pace = &Pace{Last: p.Pace.Last, Unit: p.Pace.Unit}
		}
	}
	if e := w.Every; e != nil {
		out.Every = &Every{Column: e.Column, Unit: e.Unit, Since: e.Since, Last: e.Last}
	}
	for _, c := range w.Where {
		out.Where = append(out.Where, Condition{Field: c.Field, Values: c.Values, Exclude: c.Exclude})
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
	// Every table and measure the catalog offers is written by some pair, so a
	// measure the writer has no aggregate for fails here, where the parser
	// would refuse its bare name.
	written := map[string]bool{}
	for _, pair := range pairs {
		from := pair.Tree.From
		if from == "" {
			from = OpenFindings
		}
		for _, m := range pair.Tree.Measures {
			written[from+"."+m.Name] = true
		}
	}
	cat := Shipped()
	offered := map[string][]Measure{OpenFindings: cat.Measures}
	for _, table := range cat.Tables {
		offered[table.Name] = table.Measures
	}
	for table, measures := range offered {
		for _, m := range measures {
			if !written[table+"."+m.Name] {
				t.Errorf("no pair writes %s on %s, so nothing holds the text the builder writes for it", m.Name, table)
			}
		}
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
