// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// countedAnswer is the rows behind a count, as the API sends them.
type countedAnswer struct {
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
		Finding       *int64 `json:"finding"`
		ClosedBecause string `json:"closed_because"`
		Decision      *struct {
			ID      int64  `json:"id"`
			Outcome string `json:"outcome"`
		} `json:"decision"`
		Occurrences int `json:"occurrences"`
	} `json:"rows"`
}

// countedLink is the address of the rows behind one count of a query sent
// as text.
func countedLink(format, text, count, from, through string, values map[string]string) string {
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

// opened opens one count as somebody, failing on anything but a 200.
func opened(t *testing.T, r *httpapitest.Reach, who, link string) countedAnswer {
	t.Helper()
	got := httpapitest.AsPerson(t, r, who, http.MethodGet, link, "")
	if got.Code != http.StatusOK {
		t.Fatalf("%s opened %s and got %d: %s", who, link, got.Code, got.Body.String())
	}
	var out countedAnswer
	if err := json.Unmarshal(got.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// everyMove is a scene holding a move of most kinds in the last few days:
// two issues on the kernel opened ten days back and a second variant's first
// scan of two more today; CVE-2026-1000 left not done two days back,
// CVE-2026-1 fixed by an upgrade three days back, and CVE-2026-9999
// dismissed today.
func everyMove(t *testing.T, r *httpapitest.Reach) {
	t.Helper()
	r.ScannedTwoIssues(t)
	openedTenDaysBack(t, r)
	r.AlsoIn(t, "mellanox")
	closedNoFix(t, r, "CVE-2026-1000")
	if _, err := r.DB.DB.NewUpdate().Table("finding").
		Set(`"closed_at" = ?`, time.Now().UTC().AddDate(0, 0, -3)).
		Set(`"closed_because" = ?`, finding.Upgraded).
		Set(`"opened_at" = ?`, time.Now().UTC().AddDate(0, 0, -6)).
		Where(`"vulnerability_id" IN (SELECT "id" FROM "vulnerability" WHERE "identifier" = ?)`, "CVE-2026-1").
		Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	decision, _ := r.Claimed(t, "triager", "CVE-2026-9999", "linux-image", httpapitest.Dismissal)
	r.Agreed(t, decision)
}

// countedQueries is queries of each table a count opens a list of, each
// read over the last week where it is read over time.
var countedQueries = []string{
	"SELECT moved_at, move, COUNT(*) FROM moves EVERY moved_at DAY LAST 7 DAYS GROUP BY move",
	"SELECT moved_at, move, severity, COUNT(*) FROM moves WHERE product = 'mine' EVERY moved_at DAY LAST 7 DAYS " +
		"GROUP BY move, severity",
	"SELECT moved_at, COUNT(*) FILTER (WHERE move IN ('fixed', 'dismissed')) AS done, COUNT(*) FILTER " +
		"(WHERE move = 'left_not_done') AS left_out FROM moves EVERY moved_at DAY LAST 7 DAYS",
	"SELECT moved_at, move, COUNT(*) FROM moves WHERE severity IN ('critical', 'high') AND component NOT IN " +
		"('libyang') EVERY moved_at WEEK LAST 2 WEEKS GROUP BY move",
	"SELECT as_of, severity, COUNT(*) FROM backlog WHERE dismissed = FALSE EVERY as_of DAY LAST 7 DAYS GROUP BY severity",
	"SELECT as_of, dismissed, fix_released, COUNT(*) FROM backlog WHERE product = 'mine' EVERY as_of DAY " +
		"LAST 7 DAYS GROUP BY dismissed, fix_released",
	"SELECT as_of, COUNT(*) FILTER (WHERE fix_released = FALSE) AS no_fix_yet FROM backlog " +
		"WHERE component NOT IN ('libyang') EVERY as_of WEEK LAST 2 WEEKS",
	"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity",
	"SELECT product, variant, COUNT(*) AS findings FROM open_findings WHERE product = 'mine' GROUP BY product, variant",
	"SELECT exploited, COUNT(DISTINCT issue) AS issues FROM open_findings GROUP BY exploited",
	"SELECT opened_at, severity, COUNT(*) FROM open_findings EVERY opened_at DAY LAST 14 DAYS GROUP BY severity",
}

func TestEveryCountOpensAListOfExactlyWhatItCounted(t *testing.T) {
	// For every cell of every query, and for each series of a query broken
	// down twice, the list behind the count holds the count: a move, an issue
	// at a component on the backlog, or one open now, under the query's
	// filters, exclusions and the count's own conditions.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		everyMove(t, r)
		cells := 0
		for _, text := range countedQueries {
			answer := askOver(t, r, "private", `{"text":`+quoted(text)+`}`)
			timed := len(answer.Columns) > 0 && answer.Columns[0].Kind == "date"
			var by []string
			for i, c := range answer.Columns {
				if c.Kind != "count" && (i > 0 || !timed) {
					by = append(by, c.Name)
				}
			}
			// series is the sum of each count over a period and the first
			// breakdown's value, as a chart's series draws it.
			series := map[string]int{}
			for _, row := range answer.Rows {
				from := ""
				if timed {
					from = row[0].(string)
				}
				values := map[string]string{}
				for i, c := range answer.Columns {
					if slices.Contains(by, c.Name) {
						values[c.Name] = fmt.Sprint(row[i])
					}
				}
				for i, c := range answer.Columns {
					if c.Kind != "count" || row[i] == nil {
						continue
					}
					want := int(row[i].(float64))
					got := opened(t, r, "private", countedLink("", text, c.Name, from, "", values))
					cells++
					if got.Count != want {
						t.Errorf("%s at %s %v counts %d, and its list holds %d", text, from, values, want, got.Count)
					}
					if len(got.Rows) != min(got.Total, 200) {
						t.Errorf("%s at %s %v: a page of %d rows of %d", text, from, values, len(got.Rows), got.Total)
					}
					if len(by) > 0 {
						series[fmt.Sprint(from, c.Name, values[by[0]])] += want
					}
				}
			}
			if len(by) < 2 {
				continue
			}
			for _, row := range answer.Rows {
				from := ""
				if timed {
					from = row[0].(string)
				}
				for i, c := range answer.Columns {
					if c.Kind != "count" {
						continue
					}
					first := fmt.Sprint(row[slices.IndexFunc(answer.Columns, func(c struct {
						Name string `json:"name"`
						Kind string `json:"kind"`
					}) bool {
						return c.Name == by[0]
					})])
					got := opened(t, r, "private", countedLink("", text, c.Name, from, "", map[string]string{by[0]: first}))
					if want := series[fmt.Sprint(from, c.Name, first)]; got.Count != want {
						t.Errorf("%s at %s, series %s, sums to %d, and its list holds %d", text, from, first, want, got.Count)
					}
					_ = i
				}
			}
		}
		if cells == 0 {
			t.Fatal("no count was opened, so this checked nothing")
		}
	})
}

// quoted is text as a JSON string.
func quoted(text string) string {
	out, _ := json.Marshal(text)
	return string(out)
}

func TestARangeOfMovesHoldsEveryMoveOfItsPeriods(t *testing.T) {
	// A dragged range opens the moves of every period in it: the sum of the
	// counts the periods draw, and the reason and dismissal each moved by.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		everyMove(t, r)
		text := "SELECT moved_at, move, COUNT(*) FROM moves EVERY moved_at DAY LAST 7 DAYS GROUP BY move"
		answer := askOver(t, r, "private", `{"text":`+quoted(text)+`}`)
		sum := map[string]int{}
		for _, row := range answer.Rows {
			sum[row[1].(string)] += int(row[2].(float64))
		}
		first, last := answer.Rows[0][0].(string), answer.Rows[len(answer.Rows)-1][0].(string)
		all := opened(t, r, "private", countedLink("", text, "", first, last, nil))
		total := 0
		for _, n := range sum {
			total += n
		}
		if all.Count != total || total == 0 {
			t.Fatalf("the week's moves count %d, and the range lists %d", total, all.Count)
		}
		moved := map[string]string{}
		for _, row := range all.Rows {
			moved[row.Issue+" "+row.Move] = row.ClosedBecause
			if row.Move == "dismissed" && (row.Decision == nil || row.Decision.Outcome == "") {
				t.Errorf("the dismissal of %s names no decision: %+v", row.Issue, row)
			}
			if row.Finding == nil || row.Product != "mine" {
				t.Errorf("the move of %s names no finding of mine: %+v", row.Issue, row)
			}
		}
		for want, because := range map[string]string{
			"CVE-2026-1 fixed":            string(finding.Upgraded),
			"CVE-2026-1000 left_not_done": string(finding.Unexplained),
			"CVE-2026-9999 dismissed":     "",
			"CVE-2026-2 baseline":         "",
		} {
			got, listed := moved[want]
			if !listed || got != because {
				t.Errorf("the range lists %v, want %s closed as %q", moved, want, because)
			}
		}
		file := httpapitest.AsPerson(t, r, "private", http.MethodGet, countedLink("csv", text, "", first, last, nil), "")
		if rows := fileRows(t, file); !slices.ContainsFunc(rows, func(row string) bool {
			return strings.Contains(row, "CVE-2026-1 ") && strings.Contains(row, "fixed") &&
				strings.Contains(row, string(finding.Upgraded))
		}) {
			t.Errorf("the range's file holds no fix of CVE-2026-1:\n%s", file.Body.String())
		}
	})
}

func TestACountOpensOnlyWhatTheReaderMaySee(t *testing.T) {
	// One issue of two undisclosed: the list behind a count is a disclosure
	// with the details, so it holds what the reader's own count counts, in
	// the list, its total and its file alike, on each table. A product the
	// reader cannot read lists nothing, as one never declared.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		undisclosed(t, r, "CVE-2026-1000")
		today := time.Now().UTC().Format(time.DateOnly)
		for _, text := range []string{
			"SELECT as_of, COUNT(*) FROM backlog %sEVERY as_of DAY LAST 3 DAYS",
			"SELECT moved_at, COUNT(*) FROM moves %sEVERY moved_at DAY LAST 3 DAYS",
			"SELECT COUNT(*) FROM open_findings %s",
		} {
			from := today
			if strings.Contains(text, "open_findings") {
				from = ""
			}
			// The disclosed issue is CVE-2026-9999; a reader of undisclosed
			// work alone reads CVE-2026-1000 alone.
			both, disclosed, undisclosedOnly := []string{"CVE-2026-1000", "CVE-2026-9999"},
				[]string{"CVE-2026-9999"}, []string{"CVE-2026-1000"}
			for _, c := range []struct {
				who, product string
				sees         []string
			}{
				{"private", "mine", both},
				{"private", "", both},
				{"reader", "mine", disclosed},
				{"reader", "", disclosed},
				{"embargo-reader", "mine", undisclosedOnly},
				{"triager", "", disclosed},
				{"outsider", "", nil},
				{"outsider", "mine", nil},
				{"approver", "mine", nil},
				{"private", "never-declared", nil},
			} {
				where := ""
				if c.product != "" {
					where = "WHERE product = '" + c.product + "' "
				}
				query := fmt.Sprintf(text, where)
				got := opened(t, r, c.who, countedLink("", query, "", from, "", nil))
				var listed []string
				for _, row := range got.Rows {
					listed = append(listed, row.Issue)
				}
				slices.Sort(listed)
				if got.Count != len(c.sees) || got.Total != len(c.sees) || !slices.Equal(listed, c.sees) {
					t.Errorf("%q as %s lists %v of %d counted, want %v", query, c.who, listed, got.Count, c.sees)
				}
				if chart := askOver(t, r, c.who, `{"text":`+quoted(query)+`}`); len(chart.Rows) > 0 &&
					chart.lastOf(t, chart.Columns[len(chart.Columns)-1].Name) != got.Count {
					t.Errorf("%q as %s draws %d and lists %d", query, c.who,
						chart.lastOf(t, chart.Columns[len(chart.Columns)-1].Name), got.Count)
				}
				file := httpapitest.AsPerson(t, r, c.who, http.MethodGet, countedLink("csv", query, "", from, "", nil), "")
				if rows := fileRows(t, file); len(rows) != len(c.sees)+1 {
					t.Errorf("the file of %q as %s holds %d rows, want %d and a header", query, c.who,
						len(rows), len(c.sees))
				}
			}
			unseen := httpapitest.AsPerson(t, r, "outsider", http.MethodGet,
				countedLink("", fmt.Sprintf(text, "WHERE product = 'mine' "), "", from, "", nil), "")
			never := httpapitest.AsPerson(t, r, "outsider", http.MethodGet,
				countedLink("", fmt.Sprintf(text, "WHERE product = 'never-declared' "), "", from, "", nil), "")
			if unasked(t, unseen.Body.String()) != unasked(t, never.Body.String()) {
				t.Errorf("%s listed an unseen product and an undeclared one differently:\n%s\n%s",
					text, unseen.Body.String(), never.Body.String())
			}
		}
		got := httpapitest.AsPerson(t, r, "", http.MethodGet,
			countedLink("", "SELECT COUNT(*) FROM open_findings", "", "", "", nil), "")
		if got.Code != http.StatusUnauthorized {
			t.Errorf("nobody signed in was answered %d", got.Code)
		}
	})
}

func TestACountNamingNoListIsRefusedSayingWhatToRead(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		today := time.Now().UTC().Format(time.DateOnly)
		for _, c := range []struct {
			text, from, through string
			values              map[string]string
			says                string
		}{
			{"SELECT built_at, COUNT(*) FROM moves EVERY built_at DAY LAST 3 DAYS", today, "", nil, "built_at"},
			{"SELECT as_of, COUNT(*) FROM backlog EVERY as_of DAY LAST 3 DAYS", "", "", nil, "send from"},
			{"SELECT as_of, COUNT(*) FROM backlog EVERY as_of DAY LAST 3 DAYS", today, "2026-01-01", nil, "on or after"},
			{"SELECT as_of, COUNT(*) FROM backlog EVERY as_of DAY LAST 3 DAYS", "2026-01-01", today, nil, "one snapshot"},
			{"SELECT COUNT(*) FROM open_findings", today, "", nil, "leave from out"},
			{"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity", "", "", map[string]string{"product": "mine"},
				"breaks down by severity"},
			{"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity", "", "", map[string]string{"severity": "dire"},
				"severity takes"},
		} {
			got := httpapitest.AsPerson(t, r, "private", http.MethodGet,
				countedLink("", c.text, "", c.from, c.through, c.values), "")
			if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), c.says) {
				t.Errorf("%s from %q through %q %v answered %d, want 422 saying %q: %s", c.text, c.from, c.through,
					c.values, got.Code, c.says, got.Body.String())
			}
		}
	})
}
