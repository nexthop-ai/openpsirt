// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// codeCountedQueries is queries of each code finding table a count opens a
// list of: the trend's over the last two weeks, and the release line's.
var codeCountedQueries = []string{
	"SELECT as_of, COUNT(*) FROM code_findings WHERE product = 'mine' EVERY as_of DAY LAST 14 DAYS",
	"SELECT as_of, tier, COUNT(*) FROM code_findings WHERE product = 'mine' EVERY as_of WEEK LAST 2 WEEKS GROUP BY tier",
	"SELECT as_of, series, COUNT(*) FROM code_findings EVERY as_of DAY LAST 14 DAYS GROUP BY series",
	"SELECT as_of, method, COUNT(*) FROM code_findings WHERE product = 'mine' EVERY as_of WEEK LAST 2 WEEKS GROUP BY method",
	"SELECT moved_at, move, COUNT(*) FROM code_moves WHERE product = 'mine' EVERY moved_at DAY LAST 14 DAYS GROUP BY move",
	"SELECT moved_at, COUNT(*) FILTER (WHERE move = 'fixed') AS fixed FROM code_moves EVERY moved_at WEEK LAST 2 WEEKS",
	"SELECT release, released_on, COUNT(*) AS not_fixed, COUNT(*) FILTER (WHERE state = 'open') AS open, " +
		"COUNT(*) FILTER (WHERE state = 'no-longer-detected') AS gone, COUNT(*) FILTER (WHERE tier = 'memory-safety') " +
		"AS memory_safety FROM code_releases WHERE product = 'mine' GROUP BY release, released_on",
	"SELECT release, tier, COUNT(*) FROM code_releases WHERE product = 'mine' GROUP BY release, tier",
}

// codeCountedSeeded is the trend's scene, with three releases each holding
// CodeQL's code findings: two on v1.0, no longer detected there, one on v1.1
// and none on v1.2.
func codeCountedSeeded(t *testing.T, r *httpapitest.Reach) {
	t.Helper()
	trendSeeded(t, r)
	day := func(s string) time.Time {
		at, err := time.Parse(time.DateOnly, s)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	one := httpapitest.OtherToolRun("codeql", "overflow", "787", "src/x.c", 5)
	two := httpapitest.OtherToolRun("codeql", "overflow", "787", "src/x.c", 5, 9)
	tagged(t, r, "v1.0", day("2026-01-01"), two)
	tagged(t, r, "v1.1", day("2026-03-01"), one)
	tagged(t, r, "v1.2", day("2026-05-01"), noResults(one))
	httpapitest.ApplyRunAt(t, r, httpapitest.Build{Product: "mine", BranchOrTag: "v1.0", Variant: "broadcom"},
		"codeql/default", time.Now().UTC().Add(-30*time.Minute), noResults(two))
}

func TestEveryCountOfACodeFindingTableOpensAListOfExactlyWhatItCounted(t *testing.T) {
	// For every cell of every query, and each series of one broken down
	// twice, the list behind the count holds the count: a code finding not
	// fixed at a snapshot, one that opened or was fixed, or one a release
	// counts, under the query's narrowing and the count's own conditions.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		codeCountedSeeded(t, r)
		if httpapitest.EachCountHolds(t, r, "security-testing-reader", codeCountedQueries) == 0 {
			t.Fatal("no count was opened, so this checked nothing")
		}
		today := time.Now().UTC().Format(time.DateOnly)
		moved := httpapitest.OpenedCount(t, r, "security-testing-reader", httpapitest.CountedLink("",
			"SELECT moved_at, move, COUNT(*) FROM code_moves WHERE product = 'mine' EVERY moved_at DAY LAST 14 DAYS "+
				"GROUP BY move", "", today, "", nil))
		var said []string
		for _, row := range moved.Rows {
			said = append(said, row.Move+" "+row.Issue+" "+row.Series+" "+row.Tier)
			if row.Finding == nil || row.Occurrence == "" || row.BranchOrTag == "" {
				t.Errorf("today's %s names no code finding on a build: %+v", row.Move, row)
			}
		}
		if !slices.Contains(said, "opened codeql/overflow codeql/default memory-safety") ||
			!slices.Contains(said, "fixed clang-tidy/leak clang-tidy/default other") {
			t.Errorf("today's code moves list %v, want CodeQL's opened and clang-tidy's fixed", said)
		}
		// A change of code moves holds today's every move, both ways.
		changed := httpapitest.OpenedCount(t, r, "security-testing-reader", httpapitest.ChangeLink(
			"SELECT moved_at, COUNT(*) FROM code_moves WHERE product = 'mine' EVERY moved_at DAY LAST 14 DAYS",
			today, today, nil))
		byMove := map[string]int{}
		for _, m := range changed.Moved {
			byMove[fmt.Sprint(m.Move, " ", m.Out)] = m.Count
		}
		if changed.Count != moved.Count || byMove["opened false"] == 0 || byMove["fixed true"] == 0 ||
			byMove["opened false"]+byMove["fixed true"] != changed.Count {
			t.Errorf("today's change of code moves holds %d by kind %v, and today's moves are %d", changed.Count,
				changed.Moved, moved.Count)
		}
		release := httpapitest.OpenedCount(t, r, "security-testing-reader", httpapitest.CountedLink("",
			"SELECT release, COUNT(*) FILTER (WHERE state = 'no-longer-detected') AS gone FROM code_releases "+
				"WHERE product = 'mine' GROUP BY release", "gone", "", "", map[string]string{"release": "v1.0"}))
		if release.Count != 2 || release.Rows[0].Release != "v1.0" ||
			!slices.Contains(release.Rows[0].States, "no-longer-detected") {
			t.Errorf("v1.0's code findings no longer detected list %+v, want its two", release.Rows)
		}
		file := httpapitest.AsPerson(t, r, "security-testing-reader", http.MethodGet, httpapitest.CountedLink("csv",
			"SELECT release, COUNT(*) FROM code_releases WHERE product = 'mine' GROUP BY release", "", "", "",
			map[string]string{"release": "v1.0"}), "")
		if file.Code != http.StatusOK || strings.Count(file.Body.String(), "codeql/overflow") != 2 {
			t.Errorf("v1.0's file answered %d:\n%s", file.Code, file.Body.String())
		}
	})
}

func TestACountOfACodeFindingTableOpensOnlyWhatTheReaderMaySee(t *testing.T) {
	// A count of a code finding table is security testing material: refused
	// with 403 to a reader of the product without it, before any other name
	// is resolved, and a product the reader cannot see lists nothing, as one
	// never declared. A disclosed code finding is listed to whoever counts it.
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		codeCountedSeeded(t, r)
		today := time.Now().UTC().Format(time.DateOnly)
		// Not fixed today: the hub's two left, CodeQL's on the library, and
		// the releases' two.
		findings := "SELECT as_of, COUNT(*) FROM code_findings WHERE product = '%s' EVERY as_of DAY LAST 3 DAYS"
		moves := "SELECT moved_at, COUNT(*) FROM code_moves WHERE product = '%s' EVERY moved_at DAY LAST 3 DAYS"
		releases := "SELECT release, COUNT(*) FROM code_releases WHERE product = '%s' GROUP BY release"
		for _, c := range []struct {
			who, text, product, from string
			values                   map[string]string
			code, count              int
		}{
			{"security-testing-reader", findings, "mine", today, nil, http.StatusOK, 4},
			{"code-finding-handler", findings, "mine", today, nil, http.StatusOK, 4},
			{"reader", findings, "mine", today, nil, http.StatusForbidden, 0},
			{"private", findings, "mine", today, nil, http.StatusForbidden, 0},
			{"triager", moves, "mine", today, nil, http.StatusForbidden, 0},
			{"reader", releases, "mine", "", map[string]string{"release": "v1.0"}, http.StatusForbidden, 0},
			{"security-testing-reader", releases, "mine", "", map[string]string{"release": "v1.0"}, http.StatusOK, 2},
			{"approver", findings, "mine", today, nil, http.StatusOK, 0},
			{"outsider", findings, "mine", today, nil, http.StatusOK, 0},
			{"outsider", findings, "never-declared", today, nil, http.StatusOK, 0},
			{"outsider", releases, "mine", "", map[string]string{"release": "v1.0"}, http.StatusOK, 0},
			{"", findings, "mine", today, nil, http.StatusUnauthorized, 0},
		} {
			text := strings.Replace(c.text, "%s", c.product, 1)
			for _, format := range []string{"", "csv"} {
				got := httpapitest.AsPerson(t, r, c.who, http.MethodGet,
					httpapitest.CountedLink(format, text, "", c.from, "", c.values), "")
				if got.Code != c.code {
					t.Errorf("%q opened %s %s and got %d, want %d: %s", c.who, format, text, got.Code, c.code,
						got.Body.String())
				}
			}
			if c.code != http.StatusOK {
				continue
			}
			got := httpapitest.OpenedCount(t, r, c.who, httpapitest.CountedLink("", text, "", c.from, "", c.values))
			if got.Count != c.count || len(got.Rows) != c.count {
				t.Errorf("%q opened %s and it lists %d of %d, want %d", c.who, text, len(got.Rows), got.Count, c.count)
			}
		}
		// Refused before the branch is resolved: a made-up one is refused as
		// a real one is.
		for _, branch := range []string{"master", "made-up"} {
			got := httpapitest.AsPerson(t, r, "reader", http.MethodGet, httpapitest.CountedLink("",
				"SELECT as_of, COUNT(*) FROM code_findings WHERE product = 'mine' AND branch_or_tag = '"+branch+
					"' EVERY as_of DAY LAST 3 DAYS", "", today, "", nil), "")
			if got.Code != http.StatusForbidden {
				t.Errorf("a reader opening branch %s got %d", branch, got.Code)
			}
		}
		// A range of a snapshot is refused, as on the backlog, pointing at
		// code_moves, never at a change this table refuses.
		ranged := httpapitest.AsPerson(t, r, "security-testing-reader", http.MethodGet, httpapitest.CountedLink("",
			strings.Replace(findings, "%s", "mine", 1), "", time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly),
			today, nil), "")
		if ranged.Code != http.StatusUnprocessableEntity ||
			!strings.Contains(ranged.Body.String(), "one snapshot: send from alone, or count code_moves over the range") ||
			strings.Contains(ranged.Body.String(), "change=true") {
			t.Errorf("a range of code_findings answered %d: %s", ranged.Code, ranged.Body.String())
		}
	})
}
