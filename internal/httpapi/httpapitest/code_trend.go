// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package httpapitest

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// CodeTrend is code findings over time as the charts read them from the
// code_findings and code_moves tables: each period's not fixed, split each
// way, its moves, and the answer's notes.
type CodeTrend struct {
	Points           []CodePoint
	Markers          []CodeChange
	NoLongerDetected int
}

// CodePoint is one period of a CodeTrend.
type CodePoint struct {
	At                         string
	NotFixed, Opened, Fixed    int
	ByTier, BySeries, ByMethod map[string]int
}

// CodeChange is one analyzer change a code finding table's notes name.
type CodeChange struct {
	At      string `json:"at"`
	Product string `json:"product"`
	Series  string `json:"series"`
	Change  string `json:"change"`
	Reason  string `json:"reason"`
	From    string `json:"from"`
	To      string `json:"to"`
	Builds  int    `json:"builds"`
}

// codeAnswer is a chart query's answer as a CodeTrend is read from it.
type codeAnswer struct {
	Rows  [][]any `json:"rows"`
	Notes struct {
		AnalyzerChanges  []CodeChange `json:"analyzer_changes"`
		NoLongerDetected *int         `json:"no_longer_detected"`
	} `json:"notes"`
}

// CodeTrendQuery is a chart query over a code finding table, from a
// narrowing written as a query string: weeks or days for the periods, twelve
// weeks where neither is, and each other key a filter on the field of that
// name. Product names the product, or none for every product.
func CodeTrendQuery(t *testing.T, table, product, by, params string) string {
	t.Helper()
	asked, err := url.ParseQuery(strings.TrimPrefix(params, "?"))
	if err != nil {
		t.Fatal(err)
	}
	column, unit, last := "as_of", "week", 12
	if table == "code_moves" {
		column = "moved_at"
	}
	type condition struct {
		Field  string   `json:"field"`
		Values []string `json:"values"`
	}
	where := []condition{}
	if product != "" {
		where = append(where, condition{"product", []string{product}})
	}
	for key, values := range asked {
		switch key {
		case "weeks", "days":
			n, err := strconv.Atoi(values[0])
			if err != nil {
				t.Fatal(err)
			}
			unit, last = strings.TrimSuffix(key, "s"), n
		default:
			where = append(where, condition{key, values})
		}
	}
	q := map[string]any{
		"from": table, "measures": []string{table}, "where": where,
		"every": map[string]any{"column": column, "unit": unit, "last": last},
	}
	if by != "" {
		q["by"] = []string{by}
	}
	out, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// CodeTrendFile is the file link of CodeTrendQuery's query, read with GET.
func CodeTrendFile(t *testing.T, product, params string) string {
	t.Helper()
	return "/v1/query.json?query=" + url.QueryEscape(CodeTrendQuery(t, "code_findings", product, "tier", params))
}

// ReadCodeTrend reads code findings over time as a chart does: not fixed by
// tier, by series and by method, and the moves, from the narrowing
// CodeTrendQuery takes.
func ReadCodeTrend(t *testing.T, r *Reach, who, product, params string) CodeTrend {
	t.Helper()
	ask := func(table, by string) codeAnswer {
		t.Helper()
		body := CodeTrendQuery(t, table, product, by, params)
		got := AsPerson(t, r, who, http.MethodPost, "/v1/query", body)
		if got.Code != http.StatusOK {
			t.Fatalf("%s answered %d: %s", body, got.Code, got.Body.String())
		}
		var out codeAnswer
		if err := json.Unmarshal(got.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s: %v", got.Body.String(), err)
		}
		return out
	}
	var out CodeTrend
	index := map[string]int{}
	point := func(at any) *CodePoint {
		day, _ := at.(string)
		i, ok := index[day]
		if !ok {
			i = len(out.Points)
			index[day] = i
			out.Points = append(out.Points, CodePoint{At: day,
				ByTier: map[string]int{}, BySeries: map[string]int{}, ByMethod: map[string]int{}})
		}
		return &out.Points[i]
	}
	count := func(cell any) int {
		n, _ := cell.(float64)
		return int(n)
	}
	tiers := ask("code_findings", "tier")
	for _, row := range tiers.Rows {
		p := point(row[0])
		p.NotFixed += count(row[2])
		p.ByTier[row[1].(string)] = count(row[2])
	}
	for _, row := range ask("code_findings", "series").Rows {
		point(row[0]).BySeries[row[1].(string)] = count(row[2])
	}
	for _, row := range ask("code_findings", "method").Rows {
		point(row[0]).ByMethod[row[1].(string)] = count(row[2])
	}
	for _, row := range ask("code_moves", "move").Rows {
		p := point(row[0])
		switch row[1] {
		case "opened":
			p.Opened = count(row[2])
		case "fixed":
			p.Fixed = count(row[2])
		}
	}
	out.Markers = tiers.Notes.AnalyzerChanges
	if tiers.Notes.NoLongerDetected != nil {
		out.NoLongerDetected = *tiers.Notes.NoLongerDetected
	}
	return out
}
