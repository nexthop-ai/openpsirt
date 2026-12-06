// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package httpapitest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// CountedAnswer is the rows behind a count, as the API sends them.
type CountedAnswer struct {
	Table string `json:"table"`
	Count int    `json:"count"`
	Total int    `json:"total"`
	Rows  []struct {
		Day           string `json:"day"`
		Move          string `json:"move"`
		Severity      string `json:"severity"`
		Issue         string `json:"issue"`
		Component     string `json:"component"`
		Product       string `json:"product"`
		BranchOrTag   string `json:"branch_or_tag"`
		Variant       string `json:"variant"`
		Finding       *int64 `json:"finding"`
		OpenedRun     *int64 `json:"opened_run"`
		OpenedUpload  *int64 `json:"opened_upload"`
		OpenedRescan  bool   `json:"opened_rescan"`
		ClosedRun     *int64 `json:"closed_run"`
		ClosedUpload  *int64 `json:"closed_upload"`
		ClosedRescan  bool   `json:"closed_rescan"`
		ClosedBecause string `json:"closed_because"`
		Decision      *struct {
			ID      int64  `json:"id"`
			Outcome string `json:"outcome"`
		} `json:"decision"`
		Occurrences int      `json:"occurrences"`
		Occurrence  string   `json:"occurrence"`
		Path        string   `json:"path"`
		Tier        string   `json:"tier"`
		Series      string   `json:"series"`
		Release     string   `json:"release"`
		States      []string `json:"states"`
	} `json:"rows"`
	Moved []struct {
		Move  string `json:"move"`
		Out   bool   `json:"out"`
		Mark  bool   `json:"mark"`
		Count int    `json:"count"`
	} `json:"moved"`
	Between   []string `json:"between"`
	Summaries []struct {
		Field   string `json:"field"`
		Values  int    `json:"values"`
		Entries []struct {
			Key   string `json:"key"`
			Label string `json:"label"`
			Rows  int    `json:"rows"`
		} `json:"entries"`
	} `json:"summaries"`
	Groups []struct {
		Key   string            `json:"key"`
		Label string            `json:"label"`
		Rows  int               `json:"rows"`
		First []json.RawMessage `json:"first"`
	} `json:"groups"`
}

// Net is what a change moved the line it explains by: its moves in less its
// moves out, marks included.
func (a CountedAnswer) Net() int {
	net := 0
	for _, m := range a.Moved {
		if m.Out {
			net -= m.Count
		} else {
			net += m.Count
		}
	}
	return net
}

// ChangeLink is the address of what changed over a range of a query sent as
// text, a page of 200, narrowed to a key of each field named.
func ChangeLink(text, from, through string, narrow map[string]string) string {
	q := url.Values{"text": {text}, "limit": {"200"}, "change": {"true"}, "from": {from}, "through": {through}}
	for field, key := range narrow {
		q.Add("narrow", field+":"+key)
	}
	return "/v1/query/counted?" + q.Encode()
}

// CountedLink is the address of the rows behind one count of a query sent
// as text, a page of 200, or the whole as a file where a format is named.
func CountedLink(format, text, count, from, through string, values map[string]string) string {
	q := url.Values{"text": {text}, "limit": {"200"}}
	if format != "" {
		q.Del("limit")
	}
	if count != "" {
		q.Set("count", count)
	}
	if from != "" {
		q.Set("from", from)
	}
	if through != "" {
		q.Set("through", through)
	}
	for field, value := range values {
		q.Add("value", field+":"+value)
	}
	path := "/v1/query/counted"
	if format != "" {
		path += "." + format
	}
	return path + "?" + q.Encode()
}

// OpenedCount opens one count as somebody, failing on anything but a 200.
func OpenedCount(t *testing.T, r *Reach, who, link string) CountedAnswer {
	t.Helper()
	got := AsPerson(t, r, who, http.MethodGet, link, "")
	if got.Code != http.StatusOK {
		t.Fatalf("%s opened %s and got %d: %s", who, link, got.Code, got.Body.String())
	}
	var out CountedAnswer
	if err := json.Unmarshal(got.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// EachCountHolds opens every count of every query as somebody, and each
// series of a query broken down twice, and reports a list that does not hold
// its count, a page that lists one row twice, and a series whose list is not
// its cells' lists together. Over time, each count of each value is also
// opened as a range from the first period to the last, and holds their sum
// where the table takes a range. It answers how many counts it opened. A
// count the answer leaves unknown is not opened.
func EachCountHolds(t *testing.T, r *Reach, who string, queries []string) int {
	t.Helper()
	cells := 0
	for _, text := range queries {
		body, err := json.Marshal(map[string]string{"text": text})
		if err != nil {
			t.Fatal(err)
		}
		got := AsPerson(t, r, who, http.MethodPost, "/v1/query", string(body))
		if got.Code != http.StatusOK {
			t.Fatalf("%s asked %s and got %d: %s", who, text, got.Code, got.Body.String())
		}
		var answer struct {
			Columns []struct {
				Name string `json:"name"`
				Kind string `json:"kind"`
			} `json:"columns"`
			Rows [][]any `json:"rows"`
		}
		if err := json.Unmarshal(got.Body.Bytes(), &answer); err != nil {
			t.Fatal(err)
		}
		timed := len(answer.Columns) > 0 && answer.Columns[0].Kind == "date"
		var by []int
		for i, c := range answer.Columns {
			if c.Kind != "count" && (i > 0 || !timed) {
				by = append(by, i)
			}
		}
		// series is the sum of each count over a period and the first
		// breakdown's value, as a chart's series draws it.
		series := map[string]int{}
		listed := map[string][]string{}
		known := map[string]bool{}
		// ranged is each count of each value over the periods after the last
		// the answer leaves unknown.
		type spanned struct {
			count, from, through string
			values               map[string]string
			sum                  int
		}
		ranged := map[string]*spanned{}
		for _, row := range answer.Rows {
			from := ""
			if timed {
				from = row[0].(string)
			}
			values := map[string]string{}
			for _, i := range by {
				values[answer.Columns[i].Name] = fmt.Sprint(row[i])
			}
			for i, c := range answer.Columns {
				if c.Kind != "count" {
					continue
				}
				var key string
				if len(by) > 0 {
					key = fmt.Sprint(from, c.Name, row[by[0]])
				}
				if timed {
					span := fmt.Sprint(c.Name, values)
					if ranged[span] == nil || row[i] == nil {
						ranged[span] = &spanned{count: c.Name, values: values}
					}
					if row[i] != nil {
						if ranged[span].from == "" {
							ranged[span].from = from
						}
						ranged[span].through = from
						ranged[span].sum += int(row[i].(float64))
					}
				}
				if row[i] == nil {
					known[key] = false
					continue
				}
				if _, seen := known[key]; !seen {
					known[key] = true
				}
				want := int(row[i].(float64))
				opened := OpenedCount(t, r, who, CountedLink("", text, c.Name, from, "", values))
				cells++
				if opened.Count != want {
					t.Errorf("%s at %s %v counts %d, and its list holds %d", text, from, values, want, opened.Count)
				}
				if len(opened.Rows) != min(opened.Total, 200) {
					t.Errorf("%s at %s %v: a page of %d rows of %d", text, from, values, len(opened.Rows), opened.Total)
				}
				rows := opened.rows(t)
				if len(slices.Compact(slices.Clone(rows))) != len(rows) {
					t.Errorf("%s at %s %v lists a row twice:\n%s", text, from, values, strings.Join(rows, "\n"))
				}
				series[key] += want
				listed[key] = append(listed[key], rows...)
			}
		}
		for _, span := range ranged {
			if span.from == "" || span.from == span.through {
				continue
			}
			got := AsPerson(t, r, who, http.MethodGet, CountedLink("", text, span.count, span.from, span.through,
				span.values), "")
			if got.Code == http.StatusUnprocessableEntity && strings.Contains(got.Body.String(), "one snapshot") {
				continue
			}
			var opened CountedAnswer
			if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &opened) != nil {
				t.Errorf("%s from %s through %s %v answered %d: %s", text, span.from, span.through, span.values,
					got.Code, got.Body.String())
				continue
			}
			cells++
			if opened.Count != span.sum {
				t.Errorf("%s from %s through %s %v sums to %d, and its list holds %d", text, span.from, span.through,
					span.values, span.sum, opened.Count)
			}
		}
		if len(by) < 2 {
			continue
		}
		first := answer.Columns[by[0]].Name
		opened := map[string]bool{}
		for _, row := range answer.Rows {
			from := ""
			if timed {
				from = row[0].(string)
			}
			for _, c := range answer.Columns {
				key := fmt.Sprint(from, c.Name, row[by[0]])
				if c.Kind != "count" || !known[key] || opened[key] {
					continue
				}
				opened[key] = true
				got := OpenedCount(t, r, who, CountedLink("", text, c.Name, from, "",
					map[string]string{first: fmt.Sprint(row[by[0]])}))
				cells++
				if want := series[key]; got.Count != want {
					t.Errorf("%s at %s, series %v, sums to %d, and its list holds %d", text, from, row[by[0]], want,
						got.Count)
				}
				want := slices.Sorted(slices.Values(listed[key]))
				if rows := got.rows(t); !slices.Equal(rows, want) {
					t.Errorf("%s at %s, series %v, lists\n%s\nand its cells list\n%s", text, from, row[by[0]],
						strings.Join(rows, "\n"), strings.Join(want, "\n"))
				}
			}
		}
	}
	return cells
}

// rows is each row of a page as its members, sorted.
func (a CountedAnswer) rows(t *testing.T) []string {
	t.Helper()
	out := make([]string, 0, len(a.Rows))
	for _, row := range a.Rows {
		said, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(said))
	}
	slices.Sort(out)
	return out
}

// Listed is the issues, or rules, a list behind a count names, in order.
func (a CountedAnswer) Listed() []string {
	out := make([]string, 0, len(a.Rows))
	for _, row := range a.Rows {
		out = append(out, row.Issue)
	}
	slices.Sort(out)
	return out
}
