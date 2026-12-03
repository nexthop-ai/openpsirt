// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
)

// codeTrend is code findings over time as these tests read them.
type codeTrend = httpapitest.CodeTrend

// readTrend reads the seeded product's code findings over time, narrowed as
// query says.
func readTrend(t *testing.T, r *httpapitest.Reach, who, query string) codeTrend {
	t.Helper()
	return httpapitest.ReadCodeTrend(t, r, who, "mine", query)
}

// noResults is a run with every result taken out: what the analyzer sends
// once the code it reported is gone.
func noResults(doc string) string {
	return doc[:strings.Index(doc, `"results":[`)] + `"results":[]}]}`
}

// trendSeeded is the hub's three code findings opened ten days ago, then this
// week: clang-tidy at a new version, then again not seeing its code finding,
// which is closed as fixed; cppcheck with a rule added, then again comparably not
// seeing its code finding; semgrep short of its units; and a first run of
// CodeQL opening a memory safety code finding on the library.
func trendSeeded(t *testing.T, r *httpapitest.Reach) {
	t.Helper()
	httpapitest.HubCodeFindings(t, r)
	if _, err := r.DB.DB.NewUpdate().TableExpr(`"finding"`).
		Set(`"opened_at" = ?`, time.Now().UTC().Add(-10*24*time.Hour)).
		Where(`"kind" = ?`, kind.Analysis).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	leak := hubQueueOf(t, r, "security-testing-reader", "?series=clang-tidy/default").Items[0].Occurrence

	hour := time.Now().UTC().Add(-time.Hour)
	upgraded := strings.Replace(httpapitest.CodeFindingRun(true),
		`"name":"clang-tidy"`, `"name":"clang-tidy","version":"19.1"`, 1)
	// The second at the new version is comparable to the one that last saw
	// the leak, so its absence is evidence the fix can rest on.
	httpapitest.ApplyRunIn(t, r, "clang-tidy/default", hour, upgraded)
	httpapitest.ApplyRunIn(t, r, "clang-tidy/default", hour.Add(30*time.Minute), noResults(upgraded))
	cppcheck := strings.Replace(httpapitest.RunInRepository("cppcheck", "https://github.com/acme/zlib", "inflate.cpp", 40),
		`{"id":"unfired"}`, `{"id":"unfired"},{"id":"another"}`, 1)
	httpapitest.ApplyRunIn(t, r, "cppcheck/default", hour, cppcheck)
	httpapitest.ApplyRunIn(t, r, "cppcheck/default", hour.Add(30*time.Minute), noResults(cppcheck))
	httpapitest.ApplyRunIn(t, r, "semgrep/default", hour, strings.Replace(
		httpapitest.RunInRepository("semgrep", "https://github.com/acme/elsewhere", "main.go", 7),
		`"openpsirt/unitsAnalyzed":1`, `"openpsirt/unitsAnalyzed":0`, 1))
	httpapitest.ApplyRunIn(t, r, "codeql/default", hour, httpapitest.OtherToolRun("codeql", "overflow", "787", "src/x.c", 5))

	at := hubBuild + "/code-findings/" + leak
	body := httpapitest.FixedBody(t, r, at, "the leak is closed")
	if w := httpapitest.AsPerson(t, r, "security-testing-triager", http.MethodPost, at+"/fixed", body); w.Code != http.StatusOK {
		t.Fatalf("closing as fixed answered %d: %s", w.Code, w.Body.String())
	}
}

func TestATrendCountsWhatIsNotFixedBySplitAndMarksWhatChanged(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		trendSeeded(t, r)
		got := readTrend(t, r, "security-testing-reader", "?weeks=2")
		if len(got.Points) != 2 {
			t.Fatalf("two weeks are %d points", len(got.Points))
		}
		before, now := got.Points[0], got.Points[1]
		if before.NotFixed != 3 || before.ByTier["other"] != 3 || before.ByTier["memory-safety"] != 0 ||
			before.ByMethod["sast"] != 3 || before.BySeries["clang-tidy/default"] != 1 || before.BySeries["codeql/default"] != 0 {
			t.Errorf("a week ago is %+v; want the hub's three, rated other, one in clang-tidy and none in CodeQL", before)
		}
		// Fixed leaves; no longer detected stays, because absence closes
		// nothing; the new one arrives.
		if now.NotFixed != 3 || now.Opened != 1 || now.Fixed != 1 {
			t.Errorf("this week is %+v; want three not fixed, one opened and one fixed", now)
		}
		if now.ByTier["memory-safety"] != 1 || now.ByTier["other"] != 2 || now.BySeries["clang-tidy/default"] != 0 ||
			now.BySeries["codeql/default"] != 1 || now.BySeries["cppcheck/default"] != 1 {
			t.Errorf("this week splits as %+v; want CodeQL's in memory safety and clang-tidy's gone", now)
		}
		if got.NoLongerDetected != 1 {
			t.Errorf("%d are no longer detected; want cppcheck's one", got.NoLongerDetected)
		}

		marked := map[string]string{}
		for _, m := range got.Markers {
			marked[m.Series+" "+m.Change] = m.Reason + "|" + m.From + "|" + m.To
			if m.Builds != 1 || m.At != now.At {
				t.Errorf("marker %+v; want one build, today", m)
			}
		}
		want := map[string]string{
			"clang-tidy/default tool-version": "||19.1",
			"cppcheck/default rules":          "|2|3",
			"semgrep/default not-comparable":  "units-short||",
		}
		if len(marked) != len(want) {
			t.Errorf("markers are %v; want %v", marked, want)
		}
		for key, said := range want {
			if marked[key] != said {
				t.Errorf("marker %s says %q; want %q (all: %v)", key, marked[key], said, marked)
			}
		}
	})
}

func TestATrendInDaysCountsEachDay(t *testing.T) {
	// Two hundred daily steps, each read from the spans its code findings
	// are not fixed over.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		// The server dates each step by its own clock. A run crossing UTC
		// midnight between seeding and reading moves today's events across
		// the last two steps, and the arrival back by one.
		seeding := time.Now().UTC().Format(time.DateOnly)
		trendSeeded(t, r)
		got := readTrend(t, r, "security-testing-reader", "?days=200")
		read := time.Now().UTC().Format(time.DateOnly)
		crossed := seeding != read
		if len(got.Points) != 200 {
			t.Fatalf("two hundred days are %d points", len(got.Points))
		}
		today := got.Points[199]
		if (today.At != seeding && today.At != read) || today.NotFixed != 3 {
			t.Errorf("today is %+v; want it dated %s with three not fixed", today, read)
		}
		opened, fixed := today.Opened, today.Fixed
		if crossed {
			opened, fixed = opened+got.Points[198].Opened, fixed+got.Points[198].Fixed
		}
		if opened != 1 || fixed != 1 {
			t.Errorf("today is %+v; want one opened and one fixed", today)
		}
		arrival := 189
		if crossed && got.Points[arrival].Opened != 3 {
			arrival--
		}
		if arrived := got.Points[arrival]; arrived.Opened != 3 || got.Points[arrival-1].NotFixed != 0 {
			t.Errorf("ten days ago is %+v after %+v; want the hub's three arriving that day", arrived, got.Points[arrival-1])
		}
	})
}

func TestACodeFindingTrendReachesBackAtMostTheWidestWindow(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		trendSeeded(t, r)
		for _, table := range []string{"code_findings", "code_moves"} {
			column := map[string]string{"code_findings": "as_of", "code_moves": "moved_at"}[table]
			body := `{"from":"` + table + `","measures":["` + table + `"],` +
				`"where":[{"field":"product","values":["mine"]}],` +
				`"every":{"column":"` + column + `","unit":"day","since":"2020-01-01"}}`
			got := httpapitest.AsPerson(t, r, "security-testing-reader", http.MethodPost, "/v1/query", body)
			var answer struct {
				Rows [][]any `json:"rows"`
			}
			if got.Code != http.StatusOK {
				t.Fatalf("%s from 2020 answered %d: %s", table, got.Code, got.Body.String())
			}
			if err := json.Unmarshal(got.Body.Bytes(), &answer); err != nil {
				t.Fatal(err)
			}
			if len(answer.Rows) != finding.MostBurndownDays {
				t.Errorf("%s from 2020 is %d days, want %d", table, len(answer.Rows), finding.MostBurndownDays)
			}
		}
	})
}

func TestACodeFindingTrendInMonthsIsItsDaysByCalendarMonth(t *testing.T) {
	// The same window read by day and by month: a month's moves are its
	// days' moves summed, and what is not fixed is its last day's.
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		trendSeeded(t, r)
		now := time.Now().UTC()
		since := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -1, 0).Format(time.DateOnly)
		ask := func(table, unit string) [][]any {
			t.Helper()
			column := map[string]string{"code_findings": "as_of", "code_moves": "moved_at"}[table]
			body := `{"from":"` + table + `","measures":["` + table + `"],` +
				`"every":{"column":"` + column + `","unit":"` + unit + `","since":"` + since + `"}}`
			got := httpapitest.AsPerson(t, r, "security-testing-reader", http.MethodPost, "/v1/query", body)
			if got.Code != http.StatusOK {
				t.Fatalf("%s answered %d: %s", body, got.Code, got.Body.String())
			}
			var answer struct {
				Rows [][]any `json:"rows"`
			}
			if err := json.Unmarshal(got.Body.Bytes(), &answer); err != nil {
				t.Fatal(err)
			}
			return answer.Rows
		}
		for _, table := range []string{"code_findings", "code_moves"} {
			days, months := ask(table, "day"), ask(table, "month")
			// The first day has no day before it, so what moved in it, and in
			// the month holding it, is unknown.
			if table == "code_moves" && (days[0][1] != nil || months[0][1] != nil) {
				t.Errorf("code_moves answered %v on its first day and %v in its first month, want null in both",
					days[0][1], months[0][1])
			}
			want := map[string]any{}
			var order []string
			for _, row := range days {
				day := row[0].(string)
				month := day[:7]
				if _, held := want[month]; !held {
					order = append(order, month)
					want[month] = float64(0)
				}
				switch {
				case table != "code_moves":
					want[month] = row[1]
				case row[1] == nil || want[month] == nil:
					want[month] = nil
				default:
					want[month] = want[month].(float64) + row[1].(float64)
				}
			}
			if len(months) != 2 || len(order) != 2 {
				t.Fatalf("%s since %s is %d months over %d calendar months: %v", table, since, len(months), len(order), months)
			}
			for i, row := range months {
				if month := row[0].(string)[:7]; month != order[i] || row[1] != want[month] {
					t.Errorf("%s answered %v for a month, want %s holding %v", table, row, order[i], want[order[i]])
				}
			}
		}
	})
}

func TestATrendNarrowsAsTheQueueDoes(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		trendSeeded(t, r)
		for _, c := range []struct {
			query       string
			before, now int
			markers     int
		}{
			{"?weeks=2&series=CPPCHECK/default", 1, 1, 1},
			{"?weeks=2&method=sast", 3, 3, 3},
			{"?weeks=2&component=zlib1g", 1, 1, 3},
			{"?weeks=2&branch_or_tag=master&variant=broadcom&beneath=libmine1", 2, 2, 3},
			{"?weeks=2&branch_or_tag=master&variant=broadcom&beneath=sonic-image", 3, 3, 3},
			{"?weeks=2&series=nosuch", 0, 0, 0},
		} {
			got := readTrend(t, r, "security-testing-reader", c.query)
			if len(got.Points) != 2 || got.Points[0].NotFixed != c.before || got.Points[1].NotFixed != c.now ||
				len(got.Markers) != c.markers {
				t.Errorf("%s is %+v; want %d then %d not fixed and %d markers", c.query, got, c.before, c.now, c.markers)
			}
		}
	})
}

// A run late on a week's last day opens a code finding and is not
// comparable: its marker and its opening are in the same week, because a week
// ends at the midnight its markers' days end at.
func TestAMarkerIsInTheWeekItsRunOpenedIn(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		httpapitest.HubCodeFindings(t, r)
		ctx := t.Context()
		now := time.Now().UTC()
		if _, err := r.DB.DB.NewUpdate().TableExpr(`"finding"`).
			Set(`"opened_at" = ?`, now.Add(-30*24*time.Hour)).
			Where(`"kind" = ?`, kind.Analysis).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		short := strings.Replace(httpapitest.OtherToolRun("codeql", "overflow", "787", "src/x.c", 5),
			`"openpsirt/unitsAnalyzed":1`, `"openpsirt/unitsAnalyzed":0`, 1)
		httpapitest.ApplyRunIn(t, r, "codeql/default", now.Add(-time.Hour), short)
		// The last second of the day a week ago, the last day of the week
		// before this one.
		weekAgo := now.Truncate(24 * time.Hour).Add(-7 * 24 * time.Hour)
		late := weekAgo.Add(24*time.Hour - time.Second)
		recent := now.Add(-24 * time.Hour)
		if _, err := r.DB.DB.NewUpdate().TableExpr(`"finding"`).Set(`"opened_at" = ?`, late).
			Where(`"opened_at" > ?`, recent).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := r.DB.DB.NewUpdate().TableExpr(`"series_run"`).Set(`"applied_at" = ?`, late).
			Where(`"applied_at" > ?`, recent).Exec(ctx); err != nil {
			t.Fatal(err)
		}

		got := readTrend(t, r, "security-testing-reader", "?weeks=3")
		var marked string
		for _, m := range got.Markers {
			if m.Series == "codeql/default" {
				marked = m.At
			}
		}
		if want := late.Format(time.DateOnly); marked != want {
			t.Fatalf("CodeQL is marked on %q; want %s (all: %+v)", marked, want, got.Markers)
		}
		for _, p := range got.Points {
			if p.Opened != 0 && p.At != marked {
				t.Errorf("the week ending %s opened %d, and the marker is in the week ending %s", p.At, p.Opened, marked)
			}
			if p.At == marked && p.Opened != 1 {
				t.Errorf("the week ending %s holds the marker and opened %d; want CodeQL's one (all: %+v)", p.At, p.Opened, got.Points)
			}
		}
	})
}

// unitsShort is semgrep's run analyzing none of the units it expected, so its
// absences are no evidence.
func unitsShort() string {
	return strings.Replace(httpapitest.RunInRepository("semgrep", "https://github.com/acme/elsewhere", "main.go", 7),
		`"openpsirt/unitsAnalyzed":1`, `"openpsirt/unitsAnalyzed":0`, 1)
}

// shippedFor ships a build of the seeded product with nothing but its root,
// declaring its branch or variant where it is new, so a run has a build to
// place its results in.
func shippedFor(t *testing.T, r *httpapitest.Reach, b httpapitest.Build) {
	t.Helper()
	names := catalog.NewStore(r.DB.DB)
	mine, err := names.ProductByName(t.Context(), b.Product)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := names.VariantByName(t.Context(), mine.ID, b.Variant); err != nil {
		if _, err := names.DeclareVariant(t.Context(), mine.ID, b.Variant, true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := names.BranchOrTagByName(t.Context(), mine.ID, b.BranchOrTag); err != nil {
		if _, err := names.DeclareBranchOrTag(t.Context(), mine.ID, b.BranchOrTag, catalog.Branch, nil); err != nil {
			t.Fatal(err)
		}
	}
	root := graph.Described{Purl: "pkg:generic/mine-" + b.BranchOrTag + "-" + b.Variant + "@1.0",
		Name: "mine-" + b.BranchOrTag + "-" + b.Variant, Version: "1.0"}
	_, scan := r.Shipped(t, b, "markers-"+b.BranchOrTag+"-"+b.Variant, graph.Snapshot{Root: root})
	if err := ingest.NewStore(r.DB.DB).Made(t.Context(), scan, 1, 1, root.Name); err != nil {
		t.Fatal(err)
	}
}

// semgrep short of its units on two more builds, one on another variant and
// one on another branch, twice on the second: a marker counts each build once,
// and narrows by branch, variant and the build beneath names.
func TestATrendsMarkersNarrowToTheBuildsAsked(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		trendSeeded(t, r)
		otherVariant := httpapitest.Build{Product: "mine", BranchOrTag: "master", Variant: "mellanox"}
		otherBranch := httpapitest.Build{Product: "mine", BranchOrTag: "v1", Variant: "broadcom"}
		shippedFor(t, r, otherVariant)
		shippedFor(t, r, otherBranch)
		hour := time.Now().UTC().Add(-time.Hour)
		httpapitest.ApplyRunAt(t, r, otherVariant, "semgrep/default", hour, unitsShort())
		httpapitest.ApplyRunAt(t, r, otherBranch, "semgrep/default", hour, unitsShort())
		httpapitest.ApplyRunAt(t, r, otherBranch, "semgrep/default", hour.Add(10*time.Minute), unitsShort())
		for _, c := range []struct {
			query  string
			builds int
		}{
			{"?weeks=1", 3},
			{"?weeks=1&variant=broadcom", 2},
			{"?weeks=1&branch_or_tag=master", 2},
			{"?weeks=1&branch_or_tag=master&variant=broadcom&beneath=sonic-image", 1},
		} {
			got := readTrend(t, r, "security-testing-reader", c.query)
			builds := 0
			for _, m := range got.Markers {
				if m.Series == "semgrep/default" && m.Change == "not-comparable" {
					builds += m.Builds
				}
			}
			if builds != c.builds {
				t.Errorf("%s marks semgrep short of its units on %d builds (%+v); want %d", c.query, builds, got.Markers, c.builds)
			}
		}
	})
}

// Code findings over time in a chart query are at security testing
// visibility: refused, with a status saying why, to a reader of the product
// holding none, before any other name is resolved, and never answered as a
// product with no code findings. A product the asker cannot see answers as one
// nobody declared. Counted in the data layer over what the reader reads.
func TestWhoMayReadCodeFindingsOverTime(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		trendSeeded(t, r)
		ask := func(table, product, narrowing string) string {
			return httpapitest.CodeTrendQuery(t, table, product, "", "?weeks=2"+narrowing)
		}
		undeclared := httpapitest.AsPerson(t, r, "outsider", http.MethodPost, "/v1/query",
			ask("code_findings", "nobody-declared-this", ""))
		if undeclared.Code != http.StatusOK || !strings.Contains(undeclared.Body.String(), `"rows":[]`) {
			t.Fatalf("a product nobody declared answered %d: %s", undeclared.Code, undeclared.Body.String())
		}
		const (
			beneath = "&branch_or_tag=master&variant=broadcom&beneath=libmine1"
			absent  = "&branch_or_tag=master&variant=broadcom&beneath=nosuch"
		)
		week, today := time.Now().UTC().AddDate(0, 0, -7).Format(time.DateOnly), time.Now().UTC().Format(time.DateOnly)
		for _, c := range []struct {
			who       string
			table     string
			product   string
			narrowing string
			want      int
			rows      string
		}{
			{"", "code_findings", "mine", "", http.StatusUnauthorized, ""},
			{"security-testing-reader", "code_findings", "mine", "", http.StatusOK,
				`"rows":[["` + week + `",3],["` + today + `",3]]`},
			{"security-testing-triager", "code_findings", "mine", "", http.StatusOK, ""},
			{"code-finding-handler", "code_findings", "mine", "", http.StatusOK, ""},
			{"reader", "code_findings", "mine", "", http.StatusForbidden, "security testing material"},
			{"private", "code_findings", "mine", "", http.StatusForbidden, "security testing material"},
			{"triager", "code_findings", "mine", "", http.StatusForbidden, "security testing material"},
			// Refused before the branch is resolved: a made-up one is refused
			// as a real one is.
			{"reader", "code_findings", "mine", "&branch_or_tag=master", http.StatusForbidden, "security testing material"},
			{"reader", "code_findings", "mine", "&branch_or_tag=made-up", http.StatusForbidden, "security testing material"},
			{"approver", "code_findings", "mine", "", http.StatusOK, `"rows":[]`},
			{"outsider", "code_findings", "mine", "", http.StatusOK, `"rows":[]`},
			{"security-testing-reader", "code_findings", "theirs", "", http.StatusOK, `"rows":[]`},

			// The first week holds the first day, which has no day before it
			// to compare, so its moves are unknown.
			{"security-testing-reader", "code_moves", "mine", "", http.StatusOK,
				`"rows":[["` + week + `",null],["` + today + `",2]]`},
			{"reader", "code_moves", "mine", "", http.StatusForbidden, "security testing material"},
			{"approver", "code_moves", "mine", "", http.StatusOK, `"rows":[]`},

			// Every product whose security testing material the asker reads,
			// which for a reader of none is nothing counted.
			{"security-testing-reader", "code_findings", "", "", http.StatusOK,
				`"rows":[["` + week + `",3],["` + today + `",3]]`},
			{"reader", "code_findings", "", "", http.StatusOK, `"rows":[["` + week + `",0],["` + today + `",0]]`},
			{"security-testing-reader", "code_findings", "", "&beneath=libmine1", http.StatusUnprocessableEntity, "one build"},

			{"security-testing-reader", "code_findings", "mine", beneath, http.StatusOK, ""},
			{"security-testing-reader", "code_findings", "mine", absent, http.StatusNotFound, ""},
			// Authorized before the name is resolved: a name held and a name
			// not held are refused alike.
			{"reader", "code_findings", "mine", beneath, http.StatusForbidden, "security testing material"},
			{"reader", "code_findings", "mine", absent, http.StatusForbidden, "security testing material"},
			{"outsider", "code_findings", "mine", absent, http.StatusOK, `"rows":[]`},
		} {
			query := ask(c.table, c.product, c.narrowing)
			for how, got := range map[string]*httptest.ResponseRecorder{
				"asked":     httpapitest.AsPerson(t, r, c.who, http.MethodPost, "/v1/query", query),
				"as a file": httpapitest.AsPerson(t, r, c.who, http.MethodGet, "/v1/query.csv?query="+url.QueryEscape(query), ""),
			} {
				if got.Code != c.want {
					t.Errorf("%q %s %s answered %d, want %d: %s", c.who, how, query, got.Code, c.want, got.Body.String())
					continue
				}
				if how == "asked" && !strings.Contains(got.Body.String(), c.rows) {
					t.Errorf("%q %s %s answered %s, want it to hold %s", c.who, how, query, got.Body.String(), c.rows)
				}
			}
		}
		tiers := httpapitest.AsPerson(t, r, "security-testing-reader", http.MethodPost, "/v1/query",
			`{"text":"SELECT tier, COUNT(*) FROM code_findings WHERE product = 'mine' AND series = 'codeql/default' `+
				`EVERY as_of DAY LAST 1 DAY GROUP BY tier"}`)
		if tiers.Code != http.StatusOK || !strings.Contains(tiers.Body.String(), `"memory-safety",1]`) {
			t.Errorf("CodeQL's today by tier answered %d: %s", tiers.Code, tiers.Body.String())
		}

		// semgrep's code finding disclosed: counted for somebody reading
		// disclosed work beside security testing material, and not for
		// somebody reading security testing material alone.
		if _, err := r.DB.DB.NewUpdate().TableExpr(`"finding"`).
			Set(`"visibility" = ?`, access.Public).
			Where(`"kind" = ?`, kind.Analysis).
			Where(`"vulnerability_id" IN (SELECT "id" FROM "vulnerability" WHERE "identifier" LIKE ?)`, "semgrep/%").
			Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			who      string
			notFixed int
		}{
			{"security-testing-reader", 2},
			{"code-finding-handler", 3},
		} {
			got := readTrend(t, r, c.who, "?weeks=1")
			if got.Points[0].NotFixed != c.notFixed || got.Points[0].BySeries["semgrep/default"] != c.notFixed-2 {
				t.Errorf("%s reads %+v; want %d not fixed", c.who, got.Points[0], c.notFixed)
			}
		}
		file := "/v1/query.csv?query=" + url.QueryEscape(httpapitest.CodeTrendQuery(t, "code_findings", "mine", "series", "?weeks=1"))
		w := httpapitest.AsPerson(t, r, "security-testing-reader", http.MethodGet, file, "")
		if strings.Contains(w.Body.String(), ",semgrep/default,") ||
			!strings.Contains(w.Body.String(), "cppcheck/default,1") ||
			!strings.Contains(w.Body.String(), "clang-tidy/default tool-version from not stated to 19.1") {
			t.Errorf("the file reads %q; want semgrep's disclosed code finding left out and the version change said", w.Body.String())
		}
	})
}

// A projection of code findings reads its pace from the days the trend can
// compare: day 0 has no day before it, so its moves are out of the pace.
func TestAProjectionOfCodeFindingsReadsDaysItCanCompare(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		trendSeeded(t, r)
		w := httpapitest.AsPerson(t, r, "security-testing-reader", http.MethodPost, "/v1/query",
			`{"text":"SELECT as_of, COUNT(*) AS not_fixed FROM code_findings WHERE product = 'mine' `+
				`EVERY as_of DAY LAST 7 DAYS PROJECT not_fixed TOWARD 0 PACE LAST 7 DAYS"}`)
		var got struct {
			Rows       [][]any `json:"rows"`
			Projection struct {
				Pace struct {
					Days int `json:"days"`
				} `json:"pace"`
			} `json:"projection"`
		}
		if w.Code != http.StatusOK {
			t.Fatalf("answered %d: %s", w.Code, w.Body.String())
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Rows) != 7 || got.Projection.Pace.Days != 6 {
			t.Errorf("%d days answered and the pace read over %d; want 7 days and a pace over the 6 after day 0",
				len(got.Rows), got.Projection.Pace.Days)
		}
	})
}

// A code finding trend and its moves over one window, asked together, read
// the code findings once and answer as each asked alone.
func TestCodeFindingsAndTheirMovesAskedTogetherShareOneTrend(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		trendSeeded(t, r)
		counted := &findingReads{}
		hooked := *r.DB
		hooked.DB = r.DB.WithQueryHook(counted)
		over := r.Over(&hooked)
		ask := func(path, body string) (int64, []byte) {
			counted.count.Store(0)
			counted.on.Store(true)
			got := httpapitest.AsPerson(t, over, "security-testing-reader", http.MethodPost, path, body)
			counted.on.Store(false)
			if got.Code != http.StatusOK {
				t.Fatalf("%s answered %d: %s", body, got.Code, got.Body.String())
			}
			return counted.count.Load(), got.Body.Bytes()
		}
		trend := `{"text":"SELECT as_of, COUNT(*) AS not_fixed FROM code_findings WHERE product = 'mine' EVERY as_of DAY LAST 7 DAYS"}`
		moves := `{"text":"SELECT moved_at, move, COUNT(*) FROM code_moves WHERE product = 'mine' EVERY moved_at DAY LAST 7 DAYS GROUP BY move"}`
		alone, trendAlone := ask("/v1/query", trend)
		_, movesAlone := ask("/v1/query", moves)
		both, together := ask("/v1/queries", `{"queries":[`+trend+`,`+moves+`]}`)
		if alone == 0 || both != alone {
			t.Errorf("the code findings were read in %d statements for the trend alone and %d asked with its moves, want the same",
				alone, both)
		}
		var answers struct {
			Answers []struct {
				Status int             `json:"status"`
				Answer json.RawMessage `json:"answer"`
			} `json:"answers"`
		}
		if err := json.Unmarshal(together, &answers); err != nil {
			t.Fatal(err)
		}
		if len(answers.Answers) != 2 {
			t.Fatalf("two queries were answered with %d answers", len(answers.Answers))
		}
		for i, alone := range [][]byte{trendAlone, movesAlone} {
			if answers.Answers[i].Status != http.StatusOK || !sameAnswer(t, answers.Answers[i].Answer, alone) {
				t.Errorf("query %d answered differently together:\n%s\nand alone:\n%s", i, answers.Answers[i].Answer, alone)
			}
		}
	})
}

// sameAnswer is whether two answers hold the same values, beside the schema a
// response body names itself by.
func sameAnswer(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y map[string]any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	delete(x, "$schema")
	delete(y, "$schema")
	ax, _ := json.Marshal(x)
	by, _ := json.Marshal(y)
	return string(ax) == string(by)
}
