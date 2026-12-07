// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// overAnswer is an answer over time as the API sends it.
type overAnswer struct {
	Columns []struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	} `json:"columns"`
	Rows  [][]any `json:"rows"`
	Notes struct {
		Limit   *int   `json:"limit"`
		DayZero string `json:"day_0"`
		Chosen  []struct {
			Package   string `json:"package"`
			Ecosystem string `json:"ecosystem"`
		} `json:"chosen"`
	} `json:"notes"`
	Projection *struct {
		Measure string `json:"measure"`
		Name    string `json:"name"`
		Label   string `json:"label"`
		Start   *int   `json:"start"`
		Pace    struct {
			Days       int     `json:"days"`
			From       int     `json:"from"`
			To         int     `json:"to"`
			Marks      int     `json:"marks"`
			PerDay     float64 `json:"per_day"`
			Converging bool    `json:"converging"`
		} `json:"pace"`
		Targets []struct {
			Measure   string `json:"measure"`
			Count     int    `json:"count"`
			Start     *int   `json:"start"`
			ReachedOn string `json:"reached_on"`
		} `json:"targets"`
		Points []struct {
			At    string  `json:"at"`
			Count float64 `json:"count"`
		} `json:"points"`
	} `json:"projection"`
}

// askOver runs a query over time as somebody and decodes the answer,
// failing on anything but a 200.
func askOver(t *testing.T, r *httpapitest.Reach, who, body string) overAnswer {
	t.Helper()
	got := httpapitest.AsPerson(t, r, who, http.MethodPost, "/v1/query", body)
	if got.Code != http.StatusOK {
		t.Fatalf("%s asked %s and got %d: %s", who, body, got.Code, got.Body.String())
	}
	var out overAnswer
	if err := json.Unmarshal(got.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// lastOf is a column's value in an answer's last row, -1 where there is no
// row.
func (a overAnswer) lastOf(t *testing.T, column string) int {
	t.Helper()
	at := slices.IndexFunc(a.Columns, func(c struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	}) bool {
		return c.Name == column
	})
	if at < 0 {
		t.Fatalf("the answer has no column %s: %+v", column, a.Columns)
	}
	if len(a.Rows) == 0 {
		return -1
	}
	n, ok := a.Rows[len(a.Rows)-1][at].(float64)
	if !ok {
		t.Fatalf("%s is no count: %v", column, a.Rows[len(a.Rows)-1])
	}
	return int(n)
}

// lastInFile is a column's value in a file's last row, -1 where there is no
// row.
func lastInFile(t *testing.T, body, column string) int {
	t.Helper()
	read := csv.NewReader(strings.NewReader(body))
	read.FieldsPerRecord = -1
	records, err := read.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var header, last []string
	for _, record := range records {
		switch {
		case header == nil && slices.Contains(record, column):
			header = record
		case header != nil && len(record) == len(header):
			last = record
		}
	}
	if header == nil {
		t.Fatalf("the file has no column %s:\n%s", column, body)
	}
	if last == nil {
		return -1
	}
	var n int
	if _, err := fmt.Sscan(last[slices.Index(header, column)], &n); err != nil {
		t.Fatal(err)
	}
	return n
}

// openedTenDaysBack moves every finding's opening ten days back, so a day 0
// three days back starts with them left.
func openedTenDaysBack(t *testing.T, r *httpapitest.Reach) {
	t.Helper()
	if _, err := r.DB.DB.NewUpdate().Table("finding").
		Set(`"opened_at" = ?`, time.Now().UTC().AddDate(0, 0, -10)).
		Where("1 = 1").Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// closedNoFix closes one issue's findings two days back with no fix: the
// scanner stopped reporting the component unchanged.
func closedNoFix(t *testing.T, r *httpapitest.Reach, identifier string) {
	t.Helper()
	if _, err := r.DB.DB.NewUpdate().Table("finding").
		Set(`"closed_at" = ?`, time.Now().UTC().AddDate(0, 0, -2)).
		Set(`"closed_because" = ?`, finding.Unexplained).
		Where(`"vulnerability_id" IN (SELECT "id" FROM "vulnerability" WHERE "identifier" = ?)`, identifier).
		Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestADropLeftNotDoneIsTakenOutOfThePace(t *testing.T) {
	// Both issues open ten days back; CVE-2026-9999 leaves two days back by a
	// closure that is no fix, a departure left, not done. The line falls
	// from two to one over the four days read, all of it the departure,
	// which is taken out: no pace, and no date.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		openedTenDaysBack(t, r)
		closedNoFix(t, r, "CVE-2026-9999")
		since := time.Now().UTC().AddDate(0, 0, -3).Format(time.DateOnly)

		moves := askOver(t, r, "private", `{"text":"SELECT moved_at, COUNT(*) FILTER (WHERE move = 'left_not_done') `+
			`AS left_not_done, COUNT(*) FILTER (WHERE move IN ('fixed', 'dismissed')) AS done FROM moves `+
			`WHERE product = 'mine' EVERY moved_at DAY SINCE DATE '`+since+`'"}`)
		left, done := 0, 0
		for _, row := range moves.Rows {
			left += int(row[1].(float64))
			done += int(row[2].(float64))
		}
		if left != 1 || done != 0 {
			t.Fatalf("the moves answered %v, want one left, not done and nothing done", moves.Rows)
		}
		for _, pace := range []string{"", " PACE LAST 3 DAYS"} {
			p := askOver(t, r, "private", `{"text":"SELECT as_of, COUNT(*) AS open FROM backlog WHERE product = 'mine' `+
				`AND dismissed = FALSE EVERY as_of DAY SINCE DATE '`+since+`' PROJECT open TOWARD 0`+pace+`"}`).Projection
			if p == nil || p.Pace.From != 2 || p.Pace.To != 1 || p.Pace.Marks != -1 || p.Pace.PerDay != 0 ||
				p.Pace.Converging || len(p.Targets) != 1 || p.Targets[0].ReachedOn != "" {
				t.Errorf("projected%s answered %+v, want two to one, -1 by marks, no pace and no date", pace, p)
			}
		}
	})
}

func TestThePaceReadsEveryDayDrawnUnlessAWindowIsNamed(t *testing.T) {
	// CVE-2026-9999 is fixed by an upgrade three days back, inside a drawn
	// range of six days. Read over every day, the pace is the fit of all six
	// and converges; read over the latest two, the line is flat and there is
	// none.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		openedTenDaysBack(t, r)
		if _, err := r.DB.DB.NewUpdate().Table("finding").
			Set(`"closed_at" = ?`, time.Now().UTC().AddDate(0, 0, -3)).Set(`"closed_because" = ?`, finding.Upgraded).
			Where(`"vulnerability_id" IN (SELECT "id" FROM "vulnerability" WHERE "identifier" = ?)`, "CVE-2026-9999").
			Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		since := time.Now().UTC().AddDate(0, 0, -5).Format(time.DateOnly)
		ask := func(pace string) overAnswer {
			return askOver(t, r, "private", `{"text":"SELECT as_of, COUNT(*) AS open FROM backlog WHERE product = 'mine' `+
				`AND dismissed = FALSE EVERY as_of DAY SINCE DATE '`+since+`' PROJECT open TOWARD 0`+pace+`"}`)
		}
		if p := ask("").Projection; p == nil || p.Pace.Days != 6 || p.Pace.From != p.Pace.To+1 || !p.Pace.Converging ||
			p.Pace.PerDay <= 0 {
			t.Errorf("over every day the projection answered %+v, want six days, one fixed, converging", p)
		}
		if p := ask(" PACE LAST 2 DAYS").Projection; p == nil || p.Pace.Days != 2 || p.Pace.From != p.Pace.To ||
			p.Pace.Converging || p.Pace.PerDay != 0 {
			t.Errorf("over the latest two days the projection answered %+v, want a flat line and no pace", p)
		}
	})
}

func TestAFirstScanInsideTheWindowIsTakenOutOfThePaceInTheBandsKept(t *testing.T) {
	// Two issues open ten days back, one high and one low; today a second
	// variant's first scan brings one high and one low more. The line rises
	// by what the first scan brought, which is all taken out, in the bands
	// the count keeps.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		openedTenDaysBack(t, r)
		r.AlsoIn(t, "mellanox")
		since := time.Now().UTC().AddDate(0, 0, -3).Format(time.DateOnly)
		for bands, want := range map[string][3]int{
			"":                                      {2, 4, 2},
			"AND severity IN ('critical', 'high') ": {1, 2, 1},
		} {
			p := askOver(t, r, "private", `{"text":"SELECT as_of, COUNT(*) AS open FROM backlog WHERE product = 'mine' `+
				`AND dismissed = FALSE `+bands+`EVERY as_of DAY SINCE DATE '`+since+`' PROJECT open TOWARD 0"}`).Projection
			if p == nil || p.Pace.From != want[0] || p.Pace.To != want[1] || p.Pace.Marks != want[2] ||
				p.Pace.PerDay != 0 || p.Pace.Converging {
				t.Errorf("the projection %qanswered %+v, want %d to %d, %+d by first scans, and no pace",
					bands, p, want[0], want[1], want[2])
			}
		}
	})
}

// undisclosed makes one issue's findings undisclosed.
func undisclosed(t *testing.T, r *httpapitest.Reach, identifier string) {
	t.Helper()
	if _, err := r.DB.DB.NewUpdate().Table("finding").
		Set(`"visibility" = ?`, "private").
		Where(`"vulnerability_id" IN (SELECT "id" FROM "vulnerability" WHERE "identifier" = ?)`, identifier).
		Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// everyQueries is a query of each table over time, each read over the last
// three days with the column holding today's count.
var everyQueries = []struct {
	table, query string
}{
	{"backlog", `{"from":"backlog","measures":["issues_at_components"],"every":{"column":"as_of","unit":"day","last":3}%s}`},
	{"backlog by week", `{"from":"backlog","measures":["issues_at_components"],"every":{"column":"as_of","unit":"week","last":2}%s}`},
	{"moves", `{"from":"moves","measures":["moves"],"every":{"column":"moved_at","unit":"day","last":3}%s}`},
}

// whereProduct is a query's filter on one product, or nothing.
func whereProduct(product string) string {
	if product == "" {
		return ""
	}
	return `,"where":[{"field":"product","values":["` + product + `"]}]`
}

func TestAQueryOverTimeCountsOnlyWhatTheReaderMaySee(t *testing.T) {
	// One issue of two undisclosed: a count over time is a disclosure with the
	// details removed, in an answer and its file alike, across products and
	// within one. A product the reader cannot read contributes no rows, as
	// one never declared, and no refusal. Both issues are new today, so the
	// backlog holds them and moves holds their arrival.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		undisclosed(t, r, "CVE-2026-1000")
		for _, each := range everyQueries {
			for _, c := range []struct {
				who, product string
				count        int
			}{
				{"private", "mine", 2},
				{"private", "", 2},
				{"reader", "mine", 1},
				{"reader", "", 1},
				{"embargo-reader", "mine", 1},
				{"triager", "", 1},
				// Reading another product is no reading of this one: the
				// periods are there, holding nothing.
				{"outsider", "", 0},
				{"outsider", "mine", -1},
				{"approver", "mine", -1},
				{"private", "never-declared", -1},
			} {
				body := fmt.Sprintf(each.query, whereProduct(c.product))
				measure := "issues_at_components"
				if each.table == "moves" {
					measure = "moves"
				}
				if got := askOver(t, r, c.who, body).lastOf(t, measure); got != c.count {
					t.Errorf("%s as %q over %q answered %d, want %d", each.table, c.who, c.product, got, c.count)
				}
				file := exported(t, r, c.who, "csv", body)
				if file.Code != http.StatusOK {
					t.Fatalf("the file of %s as %q answered %d: %s", body, c.who, file.Code, file.Body.String())
				}
				if got := lastInFile(t, file.Body.String(), measure); got != c.count {
					t.Errorf("the file of %s as %q over %q holds %d, want %d", each.table, c.who, c.product, got, c.count)
				}
			}
			unseen := httpapitest.AsPerson(t, r, "outsider", http.MethodPost, "/v1/query",
				fmt.Sprintf(each.query, whereProduct("mine")))
			never := httpapitest.AsPerson(t, r, "outsider", http.MethodPost, "/v1/query",
				fmt.Sprintf(each.query, whereProduct("never-declared")))
			if unasked(t, unseen.Body.String()) != unasked(t, never.Body.String()) {
				t.Errorf("%s answered an unseen product and an undeclared one differently:\n%s\n%s",
					each.table, unseen.Body.String(), never.Body.String())
			}
		}
		got := httpapitest.AsPerson(t, r, "", http.MethodPost, "/v1/query", fmt.Sprintf(everyQueries[0].query, ""))
		if got.Code != http.StatusUnauthorized {
			t.Errorf("nobody signed in was answered %d", got.Code)
		}
	})
}

// cells is an answer's rows, each written as one string.
func (a overAnswer) cells() []string {
	out := make([]string, 0, len(a.Rows))
	for _, row := range a.Rows {
		words := make([]string, 0, len(row))
		for _, v := range row {
			words = append(words, fmt.Sprint(v))
		}
		out = append(out, strings.Join(words, " "))
	}
	return out
}

func TestAQueryOverTimeAnswersAPeriodARowAndAValueARow(t *testing.T) {
	// CVE-2026-9999 is high with a fixed version; CVE-2026-1000 is low with
	// none, both opened ten days back.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		openedTenDaysBack(t, r)
		today := time.Now().UTC().Format(time.DateOnly)
		since := time.Now().UTC().AddDate(0, 0, -3).Format(time.DateOnly)

		daily := askOver(t, r, "private", `{"from":"backlog","measures":["issues_at_components"],`+
			`"by":["severity","fix_released"],"where":[{"field":"product","values":["mine"]},`+
			`{"field":"dismissed","values":[false]}],`+
			`"every":{"column":"as_of","unit":"day","since":"`+since+`"}}`)
		rows := daily.cells()
		if len(rows) != 4*4*2 || daily.Columns[0].Name != "as_of" || daily.Columns[0].Kind != "date" ||
			rows[24] != today+" critical true 0" || rows[26] != today+" high true 1" || rows[31] != today+" low false 1" {
			t.Errorf("the backlog by severity and fix over four days answered %v under %+v", rows, daily.Columns)
		}
		if n := daily.Notes; n.Limit != nil || n.DayZero != since || daily.Projection != nil {
			t.Errorf("a daily backlog's notes are %+v, projection %+v, want day 0 as asked and no projection",
				n, daily.Projection)
		}
		projected := askOver(t, r, "private", `{"text":"SELECT as_of, COUNT(*) AS open, `+
			`COUNT(*) FILTER (WHERE fix_released = FALSE) AS no_fix_yet FROM backlog WHERE product = 'mine' `+
			`AND dismissed = FALSE EVERY as_of DAY SINCE DATE '`+since+`' PROJECT open TOWARD no_fix_yet, 0"}`)
		p := projected.Projection
		if p == nil || p.Measure != "open" || p.Name != "projected" || p.Label != "Projected" ||
			p.Start == nil || *p.Start != 2 || len(p.Targets) != 2 ||
			p.Targets[0].Measure != "no_fix_yet" || p.Targets[0].Count != 1 || p.Targets[0].Start == nil ||
			*p.Targets[0].Start != 1 || p.Targets[1].Measure != "" || p.Targets[1].Count != 0 ||
			p.Pace.Days != 4 {
			t.Errorf("a projected backlog answered %+v, want two in and one with no fix at its start, "+
				"the pace over four days toward one and toward zero", p)
		}
		if got := projected.cells(); len(got) != 4 || got[3] != today+" 2 1" {
			t.Errorf("open and no fix yet answered %v, want two and one today", got)
		}

		weekly := askOver(t, r, "private", `{"from":"backlog","measures":["issues_at_components"],`+
			`"every":{"column":"as_of","unit":"week","last":2}}`)
		// The first week starts before the issues opened and ends after: its
		// last snapshot holds both, never a week's sum and never its first day.
		if len(weekly.Rows) != 2 || weekly.Rows[1][0] != today || weekly.Rows[0][1] != float64(2) ||
			weekly.lastOf(t, "issues_at_components") != 2 ||
			weekly.Projection != nil {
			t.Errorf("a weekly backlog answered %v with %+v, want two weeks ending today and no pace", weekly.Rows, weekly.Notes)
		}

		noFix := askOver(t, r, "private", `{"from":"backlog","measures":["issues_at_components"],`+
			`"where":[{"field":"fix_released","values":[false]}],"every":{"column":"as_of","unit":"day","last":1}}`)
		if noFix.lastOf(t, "issues_at_components") != 1 || noFix.Projection != nil {
			t.Errorf("the backlog with no fix released answered %v with %+v", noFix.Rows, noFix.Notes)
		}

		high := askOver(t, r, "private", `{"from":"backlog","measures":["issues_at_components"],`+
			`"where":[{"field":"severity","values":["critical","high"]}],"every":{"column":"as_of","unit":"day"}}`)
		if high.lastOf(t, "issues_at_components") != 1 {
			t.Errorf("high and worse answered %v", high.Rows)
		}

		moves := askOver(t, r, "private", `{"from":"moves","measures":["moves"],"by":["move"],`+
			`"every":{"column":"moved_at","unit":"week","last":2}}`)
		arrived := 0
		for _, row := range moves.Rows {
			if row[1] == "new" || row[1] == "baseline" {
				arrived += int(row[2].(float64))
			}
		}
		if len(moves.Rows) != 2*7 || moves.Columns[0].Name != "moved_at" || arrived != 2 {
			t.Errorf("two weeks of moves by move answered %v, want both issues arriving in them", moves.Rows)
		}

		chose := askOver(t, r, "private", `{"from":"backlog","measures":["issues_at_components"],`+
			`"where":[{"field":"product","values":["mine"]},{"field":"purl","values":["pkg:deb/debian/"]}],`+
			`"every":{"column":"as_of","unit":"day"}}`)
		if len(chose.Notes.Chosen) != 1 || chose.Notes.Chosen[0].Package != "pkg:deb/debian/linux-image" ||
			chose.Notes.Chosen[0].Ecosystem != "deb" {
			t.Errorf("chose %+v, want the kernel's package in deb", chose.Notes.Chosen)
		}
		ecosystem := askOver(t, r, "private", `{"from":"backlog","measures":["issues_at_components"],`+
			`"where":[{"field":"ecosystem","values":["deb"]}],"every":{"column":"as_of","unit":"day","last":1}}`)
		other := askOver(t, r, "private", `{"from":"backlog","measures":["issues_at_components"],`+
			`"where":[{"field":"ecosystem","values":["pypi"]}],"every":{"column":"as_of","unit":"day","last":1}}`)
		if ecosystem.lastOf(t, "issues_at_components") != 2 || other.lastOf(t, "issues_at_components") > 0 {
			t.Errorf("deb answered %v and pypi %v, want both issues in deb", ecosystem.Rows, other.Rows)
		}
		segment := askOver(t, r, "private", `{"from":"backlog","measures":["issues_at_components"],`+
			`"where":[{"field":"product","values":["mine"]},{"field":"purl","values":["pkg:deb/debian/linux"]}],`+
			`"every":{"column":"as_of","unit":"day"}}`)
		if left := segment.lastOf(t, "issues_at_components"); left > 0 {
			t.Errorf("a prefix ending inside a name chose %d, want none: it matches whole segments", left)
		}
	})
}

func TestAQueryOverTimeWrittenAsTextAnswersAsItsJSON(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		openedTenDaysBack(t, r)
		for text, body := range map[string]string{
			"SELECT as_of, severity, COUNT(*) FROM backlog WHERE product = 'mine' EVERY as_of DAY LAST 3 DAYS GROUP BY severity": `{"from":"backlog","measures":["issues_at_components"],"by":["severity"],` +
				`"where":[{"field":"product","values":["mine"]}],"every":{"column":"as_of","unit":"day","last":3}}`,
			"SELECT COUNT(*) FROM moves WHERE move IN ('new', 'baseline') EVERY moved_at WEEK LAST 2 WEEKS": `{"from":"moves","measures":["moves"],` +
				`"where":[{"field":"move","values":["new","baseline"]}],"every":{"column":"moved_at","unit":"week","last":2}}`,
		} {
			asText := askOver(t, r, "private", `{"text":`+strconv.Quote(text)+`}`)
			asJSON := askOver(t, r, "private", body)
			if !slices.Equal(asText.cells(), asJSON.cells()) || len(asJSON.Rows) == 0 {
				t.Errorf("%s answered %v, and its JSON %v", text, asText.cells(), asJSON.cells())
			}
			file := exportedText(t, r, "private", "csv", text)
			if file.Code != http.StatusOK || !strings.Contains(file.Body.String(), `""every"":{""column"":`) {
				t.Errorf("the file of %s does not state its every:\n%s", text, file.Body.String())
			}
		}
	})
}

func TestAQueryOverTimeFileStatesWhatItsNotesSay(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		openedTenDaysBack(t, r)
		const burn = `{"from":"backlog","measures":["issues_at_components",` +
			`{"measure":"issues_at_components","where":[{"field":"fix_released","values":[false]}],"as":"no_fix_yet"}],` +
			`"where":[{"field":"product","values":["mine"]},{"field":"dismissed","values":[false]}],` +
			`"every":{"column":"as_of","unit":"day"%s},` +
			`"project":{"measure":"issues_at_components","toward":[{"measure":"no_fix_yet"},{"count":0}],"as":"at_this_pace"}}`
		for _, c := range []struct {
			every string
			says  []string
		}{
			{"", []string{", the day the earliest finding opened", `at_this_pace toward,"no_fix_yet, 1,`,
				`at_this_pace toward,"0,`, "at_this_pace pace,"}},
			{`,"since":"2020-01-01"`, []string{", moved from 2020-01-01"}},
			{`,"since":"` + time.Now().UTC().AddDate(0, 0, -3).Format(time.DateOnly) + `"`,
				[]string{"issues_at_components at day 0's start,2", "no_fix_yet at day 0's start,1"}},
		} {
			got := exported(t, r, "private", "csv", fmt.Sprintf(burn, c.every))
			for _, says := range c.says {
				if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), says) {
					t.Errorf("the file of %s does not say %q:\n%s", c.every, says, got.Body.String())
				}
			}
		}
		undisclosed(t, r, "CVE-2026-1000")
		got := exported(t, r, "reader", "csv", fmt.Sprintf(burn, ""))
		if !strings.Contains(got.Body.String(), `at_this_pace toward,"no_fix_yet, 0,`) {
			t.Errorf("the floor counts what the reader cannot see:\n%s", got.Body.String())
		}
	})
}

func TestAQueryOverTimeIsRefusedWhatItsTableCannotCompute(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		const day = `"every":{"column":"as_of","unit":"day"}`
		const backlog = `{"from":"backlog","measures":["issues_at_components"],`
		mine := `{"field":"product","values":["mine"]}`
		for body, says := range map[string]string{
			`{"from":"weather","measures":["open"]}`:                                                                                                          "no table is called",
			`{"from":"backlog","measures":["issues_at_components"]}`:                                                                                          "backlog is read only over time",
			`{"measures":["findings"],` + day + `}`:                                                                                                           `"as_of\" is none: send opened_at`,
			backlog + `"every":{"column":"moved_at","unit":"day"}}`:                                                                                           "is none: send as_of",
			backlog + `"every":{"column":"as_of","unit":"release"}}`:                                                                                          "as_of is divided by day, week or month",
			backlog + `"every":{"column":"as_of","unit":"year"}}`:                                                                                             "as_of is divided by day, week or month",
			backlog + `"every":{"column":"as_of","unit":"day","last":731}}`:                                                                                   "from 1 to 730 periods of a day",
			backlog + `"every":{"column":"as_of","unit":"week","last":0}}`:                                                                                    "from 1 to 104 periods of a week",
			backlog + `"every":{"column":"as_of","unit":"day","last":3,"since":"2026-01-01"}}`:                                                                "SINCE and LAST both bound",
			backlog + `"every":{"column":"as_of","unit":"day","since":"2999-01-01"}}`:                                                                         "today or earlier",
			backlog + `"every":{"column":"as_of","unit":"day","since":"2026-02-30"}}`:                                                                         "SINCE takes a date",
			`{"from":"backlog","measures":["moves"],` + day + `}`:                                                                                             "on backlog: send one of issues_at_components",
			`{"from":"backlog","measures":[],` + day + `}`:                                                                                                    "names no measure",
			backlog + `"by":["product"],` + day + `}`:                                                                                                         "breaks down by severity, fix_released, dismissed alone",
			backlog + `"by":["as_of"],` + day + `}`:                                                                                                           "as_of is a time column",
			`{"from":"moves","measures":["moves"],"by":["product"],"every":{"column":"moved_at","unit":"day"}}`:                                               "moves breaks down by move, severity alone",
			backlog + `"by":["dismissed"],"every":{"column":"built_at","unit":"day"}}`:                                                                        "dismissed over built_at is not offered",
			backlog + `"where":[{"field":"fix_released","values":[true]}],"every":{"column":"built_at","unit":"day"}}`:                                        "fix_released over built_at is not offered",
			`{"from":"moves","measures":["moves"],"by":["severity"],"every":{"column":"built_at","unit":"week"}}`:                                             "severity over built_at is not offered",
			`{"text":"SELECT built_at, COUNT(*) FILTER (WHERE move = 'left_not_done') FROM moves EVERY built_at WEEK"}`:                                       "left_not_done over built_at is not offered",
			`{"from":"moves","measures":["moves"],"where":[{"field":"move","values":["fixed","left_not_done"]}],"every":{"column":"built_at","unit":"week"}}`: "left_not_done over built_at is not offered",
			`{"measures":["findings"],"every":{"column":"opened_at","unit":"day"},"limit":3}`:                                                                 "leave the limit out",
			`{"measures":["findings"],"every":{"column":"opened_at","unit":"day"},"sort":{"by":"findings"}}`:                                                  "leave the sort out",
			`{"measures":["findings"],"by":["opened_at"],"every":{"column":"opened_at","unit":"day"}}`:                                                        "opened_at is a time column",
			`{"measures":["findings"],"where":[{"field":"opened_at","values":["2026-01-01"]}]}`:                                                               "opened_at is bounded by EVERY's SINCE or LAST",
			backlog + `"where":[{"field":"product","values":["a","b"]}],` + day + `}`:                                                                         "exactly one value",
			backlog + `"where":[{"field":"variant","values":["x"]}],` + day + `}`:                                                                             "needs exactly one product",
			backlog + `"where":[` + mine + `,{"field":"beneath_version","values":["1"]}],` + day + `}`:                                                        "add a condition on beneath",
			backlog + `"where":[{"field":"severity","values":["high"]}],` + day + `}`:                                                                         "critical, high",
			backlog + `"where":[{"field":"severity","values":["urgent"]}],` + day + `}`:                                                                       "is not a value of severity",
			backlog + `"where":[{"field":"purl","values":["sonic-swss"]}],` + day + `}`:                                                                       "package identifier prefix",
			backlog + `"where":[{"field":"fix_released","values":["no"]}],` + day + `}`:                                                                       "takes true or false",
			backlog + `"where":[{"field":"as_of","values":["2026-01-01"]}],` + day + `}`:                                                                      "bounded by EVERY's SINCE or LAST",
			backlog + `"where":[{"field":"exploited","values":[true]}],` + day + `}`:                                                                          "backlog takes no filter called",
			backlog + `"sort":{"by":"issues_at_components"},` + day + `}`:                                                                                     "leave the sort out",
			backlog + `"limit":3,` + day + `}`:                                                                                                                "leave the limit out",
		} {
			asked := httpapitest.AsPerson(t, r, "triager", http.MethodPost, "/v1/query", body)
			file := exported(t, r, "triager", "csv", body)
			for how, got := range map[string]*httptest.ResponseRecorder{"asked": asked, "as a file": file} {
				if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), says) {
					t.Errorf("%s %s answered %d, want 422 saying %q: %s", body, how, got.Code, says, got.Body.String())
				}
			}
		}
		for text, says := range map[string]string{
			"SELECT COUNT(DISTINCT issue) FROM backlog EVERY as_of DAY": "COUNT(DISTINCT …) is not offered on backlog",
			"SELECT COUNT(*) FROM backlog EVERY as_of RELEASE":          "expected DAY, WEEK or MONTH, found RELEASE",
			"SELECT COUNT(*) FROM open_findings EVERY as_of DAY":        `is none: send opened_at`,
			"SELECT COUNT(*) FROM backlog":                              "backlog is read only over time: add EVERY as_of DAY",
		} {
			got := httpapitest.AsPerson(t, r, "triager", http.MethodPost, "/v1/query", `{"text":`+strconv.Quote(text)+`}`)
			if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), says) {
				t.Errorf("%s answered %d, want 422 saying %q: %s", text, got.Code, says, got.Body.String())
			}
		}
		// A subtree is one build's walk, refused after the scope is read.
		got := httpapitest.AsPerson(t, r, "triager", http.MethodPost, "/v1/query",
			backlog+`"where":[{"field":"beneath","values":["libswsscommon"]}],`+day+`}`)
		if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), "needs a product") {
			t.Errorf("a subtree across products answered %d: %s", got.Code, got.Body.String())
		}
	})
}

func TestTheQueryCatalogListsEveryTableOverTime(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		var body struct {
			Label    string `json:"label"`
			Summary  string `json:"summary"`
			OverTime string `json:"over_time"`
			Units    []struct {
				Name    string `json:"name"`
				Label   string `json:"label"`
				Periods string `json:"periods"`
				Most    int    `json:"most"`
				Window  int    `json:"window"`
			} `json:"units"`
			Time []struct {
				Name  string   `json:"name"`
				Kind  string   `json:"kind"`
				Units []string `json:"units"`
			} `json:"time"`
			Tables []struct {
				Name    string `json:"name"`
				Label   string `json:"label"`
				Summary string `json:"summary"`
				Time    []struct {
					Name  string   `json:"name"`
					Kind  string   `json:"kind"`
					Units []string `json:"units"`
					Lacks []string `json:"lacks"`
				} `json:"time"`
				Measures []struct {
					Name       string   `json:"name"`
					Breakdowns []string `json:"breakdowns"`
				} `json:"measures"`
				OneBreakdown bool `json:"one_breakdown"`
				Windowed     bool `json:"windowed"`
				Now          bool `json:"now"`
			} `json:"tables"`
		}
		httpapitest.Read(t, r, "reader", "/v1/query/catalog", &body)
		var listed []string
		for _, table := range body.Tables {
			for _, c := range table.Time {
				listed = append(listed, table.Name+"."+c.Name+" "+c.Kind+" "+strings.Join(c.Units, ","))
			}
		}
		for _, c := range body.Time {
			listed = append(listed, "open_findings."+c.Name+" "+c.Kind+" "+strings.Join(c.Units, ","))
		}
		if !slices.Equal(listed, []string{
			"backlog.as_of snapshot day,week,month", "backlog.built_at snapshot day,week,month",
			"moves.moved_at event day,week,month", "moves.built_at event day,week,month", "code_findings.as_of snapshot day,week,month",
			"code_moves.moved_at event day,week,month",
			"open_findings.opened_at event day,week,month",
		}) {
			t.Errorf("the catalog lists the time columns %v", listed)
		}
		// A client offers what each table takes: the code finding tables over
		// time are split one way and read over a window, the backlog and moves
		// are neither, and code_releases is read now.
		var shapes []string
		for _, table := range body.Tables {
			shapes = append(shapes, fmt.Sprintf("%s one=%t windowed=%t now=%t", table.Name, table.OneBreakdown,
				table.Windowed, table.Now))
		}
		if !slices.Equal(shapes, []string{
			"backlog one=false windowed=false now=false", "moves one=false windowed=false now=false",
			"code_findings one=true windowed=true now=false", "code_moves one=true windowed=true now=false",
			"code_releases one=false windowed=false now=true",
		}) {
			t.Errorf("the catalog states the tables' shapes as %v", shapes)
		}
		// A client offers over each time column only the fields it has.
		var lacking []string
		for _, table := range body.Tables {
			for _, c := range table.Time {
				lacking = append(lacking, table.Name+"."+c.Name+" lacks "+strings.Join(c.Lacks, ","))
			}
		}
		if !slices.Equal(lacking, []string{
			"backlog.as_of lacks ", "backlog.built_at lacks fix_released,dismissed",
			"moves.moved_at lacks ", "moves.built_at lacks severity", "code_findings.as_of lacks ",
			"code_moves.moved_at lacks ",
		}) {
			t.Errorf("the catalog lists the fields each column lacks as %v", lacking)
		}
		// A client names open_findings and each unit, and bounds LAST, as the
		// checker does.
		if body.Label != "Open findings" {
			t.Errorf("the catalog names open_findings %q", body.Label)
		}
		var units []string
		for _, unit := range body.Units {
			units = append(units, fmt.Sprintf("%s %s %s %d %d", unit.Name, unit.Label, unit.Periods, unit.Most, unit.Window))
		}
		if !slices.Equal(units, []string{"day Every day Days 730 30", "week Every week Weeks 104 12", "month Every month Months 24 12"}) {
			t.Errorf("the catalog lists the units %v", units)
		}
		// A client says what each table answers beside its label, and finds
		// the table counting open findings over time.
		if body.Summary == "" {
			t.Error("the catalog says nothing of what open_findings answers")
		}
		for _, table := range body.Tables {
			if table.Label == "" || table.Summary == "" {
				t.Errorf("the catalog names %s %q and says %q of it", table.Name, table.Label, table.Summary)
			}
		}
		if body.OverTime != "backlog" {
			t.Errorf("the catalog counts open findings over time on %q", body.OverTime)
		}
		if m := body.Tables[0].Measures; len(m) != 1 || m[0].Name != "issues_at_components" ||
			!slices.Equal(m[0].Breakdowns, []string{"severity", "fix_released", "dismissed"}) {
			t.Errorf("the backlog's measures are listed as %+v", m)
		}
	})
}
