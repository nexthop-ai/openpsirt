// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

type releasesAnswer struct {
	Columns []struct {
		Name   string            `json:"name"`
		Label  string            `json:"label"`
		Labels map[string]string `json:"labels"`
	} `json:"columns"`
	Rows [][]any `json:"rows"`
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
		got := askReleases(t, r, "SELECT release, released_on, COUNT(*) AS not_fixed, COUNT(*) WHERE state = 'open' AS open, "+
			"COUNT(*) WHERE state = 'no_longer_detected' AS no_longer_detected, "+
			"COUNT(*) WHERE tier = 'memory-safety' AS memory_safety FROM code_releases "+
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
			{"SELECT release, COUNT(*) WHERE state IN ('open', 'dismissed') FROM code_releases WHERE product = 'mine' " +
				"GROUP BY release", "a count names one state"},
			{"SELECT release, tier, COUNT(*) WHERE state = 'open' FROM code_releases WHERE product = 'mine' GROUP BY release, tier",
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
