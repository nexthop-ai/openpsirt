// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// changeLink is httpapitest's, as these tests name it.
var changeLink = httpapitest.ChangeLink

// levels is each period of an answer over time and the first count at it.
func levels(t *testing.T, r *httpapitest.Reach, who, text string) ([]string, []int) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		t.Fatal(err)
	}
	got := httpapitest.AsPerson(t, r, who, http.MethodPost, "/v1/query", string(body))
	if got.Code != http.StatusOK {
		t.Fatalf("%s answered %d: %s", text, got.Code, got.Body.String())
	}
	var answer struct {
		Rows [][]any `json:"rows"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	var days []string
	var counts []int
	for _, row := range answer.Rows {
		n, _ := row[1].(float64)
		days, counts = append(days, row[0].(string)), append(counts, int(n))
	}
	return days, counts
}

// explained is a line and the moves beside it, under one selection, as the
// burndown draws them.
var explained = []string{
	"",
	"WHERE severity IN ('critical', 'high')",
	"WHERE product = 'mine'",
	"WHERE component NOT IN ('libyang')",
	"WHERE component IN ('linux*')",
	"WHERE component NOT IN ('linux*')",
}

func TestADraggedRangeExplainsTheLinesChange(t *testing.T) {
	// Every move of a range, in both directions, moves the line from the day
	// before the range to its last day: the moves in, marks included, less
	// the moves out, under each selection the line is drawn under.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		everyMove(t, r)
		ranges, moved := 0, 0
		for _, where := range explained {
			kept := strings.TrimPrefix(where, "WHERE ")
			line := "SELECT as_of, COUNT(*) FROM backlog WHERE dismissed = FALSE"
			if kept != "" {
				line += " AND " + kept
			}
			line += " EVERY as_of DAY LAST 7 DAYS"
			moves := strings.TrimSpace("SELECT moved_at, COUNT(*) FROM moves "+where) + " EVERY moved_at DAY LAST 7 DAYS"
			days, open := levels(t, r, "private", line)
			moveDays, _ := levels(t, r, "private", moves)
			if fmt.Sprint(days) != fmt.Sprint(moveDays) {
				t.Fatalf("%q and %q are drawn over different days: %v and %v", line, moves, days, moveDays)
			}
			for from := 1; from < len(days); from++ {
				for through := from; through < len(days); through++ {
					got := opened(t, r, "private", changeLink(moves, days[from], days[through], nil))
					ranges++
					if want := open[through] - open[from-1]; got.Net() != want {
						t.Errorf("%s: open moved by %+d from %s through %s, and its moves say %+d: %+v",
							where, want, days[from], days[through], got.Net(), got.Moved)
					}
					held := 0
					for _, m := range got.Moved {
						held += m.Count
					}
					if held != got.Count || got.Total != got.Count {
						t.Errorf("%s from %s through %s: %d moves by kind, %d counted, %d listed",
							where, days[from], days[through], held, got.Count, got.Total)
					}
					moved += got.Count
				}
			}
		}
		if ranges == 0 || moved == 0 {
			t.Fatalf("%d ranges held %d moves, so this checked nothing", ranges, moved)
		}
	})
}

func TestAChangeOfABacklogIsTheDifferenceBetweenItsSnapshots(t *testing.T) {
	// A line with no moves beside it explains a range by its two snapshots:
	// what joined the later and what left it, each held by exactly one of
	// them.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		everyMove(t, r)
		ranges := 0
		for _, text := range []string{
			"SELECT as_of, COUNT(*) FROM backlog EVERY as_of DAY LAST 7 DAYS",
			"SELECT as_of, COUNT(*) FROM backlog WHERE dismissed = FALSE AND component NOT IN ('libyang') " +
				"EVERY as_of DAY LAST 7 DAYS",
			"SELECT as_of, COUNT(*) FILTER (WHERE severity = 'critical') FROM backlog EVERY as_of DAY LAST 7 DAYS",
		} {
			days, counts := levels(t, r, "private", text)
			for from := 0; from < len(days); from++ {
				for through := from + 1; through < len(days); through++ {
					got := opened(t, r, "private", changeLink(text, days[from], days[through], nil))
					ranges++
					if want := counts[through] - counts[from]; got.Net() != want {
						t.Errorf("%s moved by %+d from %s to %s, and its snapshots differ by %+d: %+v",
							text, want, days[from], days[through], got.Net(), got.Moved)
					}
					if len(got.Between) != 2 || got.Between[0] != days[from] || got.Between[1] != days[through] {
						t.Errorf("%s from %s to %s compares %v", text, days[from], days[through], got.Between)
					}
					was := opened(t, r, "private", countedLink("", text, "", days[from], "", nil))
					is := opened(t, r, "private", countedLink("", text, "", days[through], "", nil))
					held := func(a httpapitest.CountedAnswer, issue, component string) bool {
						for _, row := range a.Rows {
							if row.Issue == issue && row.Component == component {
								return true
							}
						}
						return false
					}
					for _, row := range got.Rows {
						joined := row.Move == "joined"
						if held(was, row.Issue, row.Component) == joined || held(is, row.Issue, row.Component) != joined {
							t.Errorf("%s from %s to %s lists %s at %s as %s", text, days[from], days[through],
								row.Issue, row.Component, row.Move)
						}
					}
				}
			}
		}
		if ranges == 0 {
			t.Fatal("no change of a backlog was opened, so this checked nothing")
		}
	})
}

func TestAListNarrowsToEachValueItsSummaryNames(t *testing.T) {
	// Each summary spreads the list's every row over its field's values, and
	// a list narrowed to a value holds as many rows as the summary says; a
	// list grouped by component holds every row in its groups.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		everyMove(t, r)
		days, _ := levels(t, r, "private", "SELECT moved_at, COUNT(*) FROM moves EVERY moved_at DAY LAST 14 DAYS")
		moves := "SELECT moved_at, COUNT(*) FROM moves EVERY moved_at DAY LAST 14 DAYS"
		link := changeLink(moves, days[0], days[len(days)-1], nil) + "&grouped=true"
		got := opened(t, r, "private", link)
		if got.Count == 0 || len(got.Summaries) == 0 {
			t.Fatalf("the range lists %d moves in %d summaries, so this checks nothing", got.Count, len(got.Summaries))
		}
		narrowed := 0
		for _, summary := range got.Summaries {
			held := 0
			for _, e := range summary.Entries {
				held += e.Rows
				if e.Label == "" {
					t.Errorf("%s %q is named by nothing", summary.Field, e.Key)
				}
				one := opened(t, r, "private", changeLink(moves, days[0], days[len(days)-1],
					map[string]string{summary.Field: e.Key}))
				narrowed++
				if one.Total != e.Rows || len(one.Rows) != e.Rows || one.Count != got.Count {
					t.Errorf("narrowed to %s %q the list holds %d rows of %d counted, and the summary says %d",
						summary.Field, e.Key, one.Total, one.Count, e.Rows)
				}
			}
			if held != got.Total || summary.Values != len(summary.Entries) {
				t.Errorf("the %s summary holds %d rows in %d of %d values, and the list %d", summary.Field, held,
					len(summary.Entries), summary.Values, got.Total)
			}
		}
		grouped := 0
		for _, g := range got.Groups {
			grouped += g.Rows
			if len(g.First) != min(g.Rows, 5) {
				t.Errorf("the group %s holds %d rows and shows %d", g.Key, g.Rows, len(g.First))
			}
		}
		if grouped != got.Total {
			t.Errorf("the groups hold %d rows, and the list %d", grouped, got.Total)
		}
		if narrowed == 0 {
			t.Fatal("no list was narrowed, so this checked nothing")
		}
	})
}

func TestAFileOfAChangeSaysItIsOne(t *testing.T) {
	// A change and a count over the same range are different rows, so the
	// file of a change states it, and the file of a count does not.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		everyMove(t, r)
		text := "SELECT as_of, COUNT(*) FROM backlog EVERY as_of DAY LAST 7 DAYS"
		days, _ := levels(t, r, "private", text)
		if len(days) < 2 {
			t.Fatalf("%q is drawn over %v, so no range of it is a change", text, days)
		}
		for _, c := range []struct {
			link   string
			stated bool
		}{
			{strings.Replace(strings.Replace(changeLink(text, days[0], days[len(days)-1], nil),
				"/v1/query/counted?", "/v1/query/counted.json?", 1), "limit=200&", "", 1), true},
			{countedLink("json", text, "", days[0], "", nil), false},
		} {
			file := httpapitest.AsPerson(t, r, "private", http.MethodGet, c.link, "")
			if file.Code != http.StatusOK {
				t.Fatalf("%s answered %d: %s", c.link, file.Code, file.Body.String())
			}
			var about struct {
				Change string `json:"change"`
			}
			if err := json.Unmarshal(file.Body.Bytes(), &about); err != nil {
				t.Fatal(err)
			}
			if (about.Change == "true") != c.stated {
				t.Errorf("%s states change %q", c.link, about.Change)
			}
		}
	})
}
