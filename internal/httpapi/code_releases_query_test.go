// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

type answerColumn struct {
	Name   string            `json:"name"`
	Label  string            `json:"label"`
	Labels map[string]string `json:"labels"`
}

type releasesAnswer struct {
	Columns   []answerColumn `json:"columns"`
	Rows      [][]any        `json:"rows"`
	Truncated bool           `json:"truncated"`
}

func askReleases(t *testing.T, r *httpapitest.Reach, text string) releasesAnswer {
	t.Helper()
	body, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		t.Fatal(err)
	}
	w := httpapitest.AsPerson(t, r, "security-testing-reader", http.MethodPost, "/v1/query", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("%s answered %d: %s", text, w.Code, w.Body.String())
	}
	var got releasesAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// A query over code_releases answers what the release line answers: the
// same releases in the same order, each count the line's own.
func TestCodeReleasesAnswerWhatTheReleaseLineAnswers(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		day := func(s string) time.Time {
			at, err := time.Parse(time.DateOnly, s)
			if err != nil {
				t.Fatal(err)
			}
			return at
		}
		two := httpapitest.OtherToolRun("codeql", "overflow", "787", "src/x.c", 5, 9)
		one := httpapitest.OtherToolRun("codeql", "overflow", "787", "src/x.c", 5)
		tagged(t, r, "v1.1", day("2026-03-01"), one)
		tagged(t, r, "v1.0", day("2026-01-01"), two)
		tagged(t, r, "v1.2", day("2026-05-01"), noResults(one))
		tagged(t, r, "v0.9", day("2025-10-01"), "")
		httpapitest.ApplyRunAt(t, r, httpapitest.Build{Product: "mine", BranchOrTag: "v1.0", Variant: "broadcom"},
			"codeql/default", time.Now().UTC().Add(-30*time.Minute), noResults(two))

		var line releasesRead
		httpapitest.Read(t, r, "security-testing-reader", releasesOf, &line)
		got := askReleases(t, r, "SELECT release, released_on, COUNT(*) AS not_fixed, COUNT(*) FILTER (WHERE state = 'open') AS open, "+
			"COUNT(*) FILTER (WHERE state = 'no-longer-detected') AS no_longer_detected, "+
			"COUNT(*) FILTER (WHERE tier = 'memory-safety') AS memory_safety FROM code_releases "+
			"WHERE product = 'mine' GROUP BY release, released_on ORDER BY release")
		var want, said []string
		for _, each := range line.Releases {
			want = append(want, strings.Join([]string{each.BranchOrTag, each.Cut,
				itoa(each.NotFixed), itoa(each.Open), itoa(each.NoLongerDetected), itoa(each.ByTier["memory-safety"])}, " "))
		}
		for _, row := range got.Rows {
			var cells []string
			for _, cell := range row {
				switch v := cell.(type) {
				case float64:
					cells = append(cells, itoa(int(v)))
				default:
					cells = append(cells, v.(string))
				}
			}
			said = append(said, strings.Join(cells, " "))
		}
		if len(want) != 3 || strings.Join(said, "; ") != strings.Join(want, "; ") {
			t.Fatalf("code_releases answers %q; the release line answers %q", said, want)
		}
		if names := []string{got.Columns[2].Label, got.Columns[3].Label}; names[0] != "Not fixed" || names[1] != "Open" {
			t.Errorf("the counts are headed %v; want each name made readable", names)
		}

		newest := askReleases(t, r, "SELECT release, COUNT(*) FROM code_releases WHERE product = 'mine' "+
			"GROUP BY release ORDER BY release DESC LIMIT 2")
		if len(newest.Rows) != 2 || newest.Rows[0][0] != "v1.2" || newest.Rows[1][0] != "v1.1" {
			t.Errorf("the newest two, newest first, are %v; want v1.2 then v1.1", newest.Rows)
		}
		tiers := askReleases(t, r, "SELECT release, tier, COUNT(*) FROM code_releases WHERE product = 'mine' GROUP BY release, tier")
		if len(tiers.Rows) != 3*4 || tiers.Rows[0][1] != "memory-safety" || tiers.Rows[0][2] != float64(2) {
			t.Errorf("by tier the rows are %v; want four tiers a release, v1.0's memory safety at 2", tiers.Rows)
		}
	})
}

// LIMIT counts releases, after the order asked, out of the most a plot
// holds; without it the newest a chart plots are answered. Either way the
// answer says when releases were left out.
func TestCodeReleasesLimitTheReleasesAfterOrdering(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		two := httpapitest.OtherToolRun("codeql", "overflow", "787", "src/x.c", 5, 9)
		one := httpapitest.OtherToolRun("codeql", "overflow", "787", "src/x.c", 5)
		start := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		for i := range 14 {
			doc := one
			if i == 0 {
				doc = two
			}
			tagged(t, r, fmt.Sprintf("v%02d", i), start.AddDate(0, i, 0), doc)
		}
		const ask = "SELECT release, COUNT(*) AS n FROM code_releases WHERE product = 'mine' GROUP BY release"
		names := func(got releasesAnswer) []string {
			var out []string
			for _, row := range got.Rows {
				out = append(out, row[0].(string))
			}
			return out
		}
		plotted := askReleases(t, r, ask)
		if got := names(plotted); len(got) != 12 || got[0] != "v02" || !plotted.Truncated {
			t.Errorf("with no LIMIT the releases are %v, truncated %v; want the newest 12 from v02, truncated",
				got, plotted.Truncated)
		}
		every := askReleases(t, r, ask+" LIMIT 40")
		if got := names(every); len(got) != 14 || every.Truncated {
			t.Errorf("LIMIT 40 answers %v, truncated %v; want all 14, whole", got, every.Truncated)
		}
		top := askReleases(t, r, ask+" ORDER BY n DESC LIMIT 1")
		if got := names(top); len(got) != 1 || got[0] != "v00" || !top.Truncated {
			t.Errorf("the release with the most is %v, truncated %v; want v00, truncated", got, top.Truncated)
		}
		newest := askReleases(t, r, ask+" ORDER BY release LIMIT 2")
		if got := names(newest); len(got) != 2 || got[0] != "v12" || got[1] != "v13" || !newest.Truncated {
			t.Errorf("LIMIT 2 in release order answers %v, truncated %v; want v12 and v13, truncated",
				got, newest.Truncated)
		}
		tiers := askReleases(t, r, "SELECT release, tier, COUNT(*) FROM code_releases WHERE product = 'mine' "+
			"GROUP BY release, tier ORDER BY release DESC LIMIT 1")
		if len(tiers.Rows) != 4 || tiers.Rows[0][0] != "v13" {
			t.Errorf("LIMIT 1 by tier answers %v; want the newest release's four tiers", tiers.Rows)
		}
		body, err := json.Marshal(map[string]string{"text": ask + " LIMIT 51"})
		if err != nil {
			t.Fatal(err)
		}
		w := httpapitest.AsPerson(t, r, "security-testing-reader", http.MethodPost, "/v1/query", string(body))
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "from 1 to 50 releases") {
			t.Errorf("LIMIT 51 answered %d %s; want a refusal naming 50", w.Code, w.Body.String())
		}
	})
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// Each refusal says what to send instead.
func TestCodeReleasesAreRefusedWhatTheyCannotAnswer(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		for _, c := range []struct{ text, says string }{
			{"SELECT release, COUNT(*) FROM code_releases GROUP BY release", "add a condition on product"},
			{"SELECT COUNT(*) FROM code_releases WHERE product = 'mine'", "GROUP BY release first"},
			{"SELECT tier, release, COUNT(*) FROM code_releases WHERE product = 'mine' GROUP BY tier, release",
				"GROUP BY release first"},
			{"SELECT release, COUNT(*) FROM code_releases WHERE product = 'mine' EVERY released_on DAY LAST 3 DAYS GROUP BY release",
				"leave EVERY out"},
			{"SELECT release, COUNT(*) FILTER (WHERE state IN ('open', 'dismissed')) FROM code_releases WHERE product = 'mine' " +
				"GROUP BY release", "a count names one state"},
			{"SELECT release, tier, COUNT(*) FILTER (WHERE state = 'open') FROM code_releases WHERE product = 'mine' GROUP BY release, tier",
				"never both"},
		} {
			body, err := json.Marshal(map[string]string{"text": c.text})
			if err != nil {
				t.Fatal(err)
			}
			w := httpapitest.AsPerson(t, r, "security-testing-reader", http.MethodPost, "/v1/query", string(body))
			if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), c.says) {
				t.Errorf("%s answered %d %s; want a refusal saying %q", c.text, w.Code, w.Body.String(), c.says)
			}
		}
	})
}

// findingReads counts the statements reading findings that a handler sends
// while counting is on.
type findingReads struct {
	on    atomic.Bool
	count atomic.Int64
}

func (*findingReads) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context { return ctx }

func (s *findingReads) AfterQuery(_ context.Context, e *bun.QueryEvent) {
	if s.on.Load() && strings.Contains(e.Query, `"finding"`) {
		s.count.Add(1)
	}
}

// Two queries over the releases of one product, asked together, read each
// release's code findings once.
func TestQueriesOverOneReleaseLineReadItOnce(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		tagged(t, r, "v1.0", time.Now().UTC().AddDate(0, -1, 0),
			httpapitest.OtherToolRun("codeql", "overflow", "787", "src/x.c", 5, 9))
		counted := &findingReads{}
		hooked := *r.DB
		hooked.DB = r.DB.WithQueryHook(counted)
		over := r.Over(&hooked)
		reading := func(path, body string) int64 {
			counted.count.Store(0)
			counted.on.Store(true)
			got := httpapitest.AsPerson(t, over, "security-testing-reader", http.MethodPost, path, body)
			counted.on.Store(false)
			if got.Code != http.StatusOK || strings.Contains(got.Body.String(), `"status":4`) {
				t.Fatalf("%s answered %d: %s", body, got.Code, got.Body.String())
			}
			return counted.count.Load()
		}
		counts := `{"text":"SELECT release, COUNT(*) FROM code_releases WHERE product = 'mine' GROUP BY release"}`
		tiers := `{"text":"SELECT release, tier, COUNT(*) FROM code_releases WHERE product = 'mine' GROUP BY release, tier"}`
		alone := reading("/v1/query", counts)
		both := reading("/v1/queries", `{"queries":[`+counts+`,`+tiers+`]}`)
		if alone == 0 || both != alone {
			t.Errorf("the release line was read in %d statements alone and %d asked with its tiers, want the same",
				alone, both)
		}
	})
}
