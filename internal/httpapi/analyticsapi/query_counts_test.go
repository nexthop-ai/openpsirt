// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

func TestACountsOwnWhereCountsWhatTheSameWhereOfAQueryCounts(t *testing.T) {
	// CVE-2026-9999 is high, CVE-2026-1000 low.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		together := ask(t, r, "private", `{"text":"SELECT fix_state, COUNT(DISTINCT issue) AS every_issue, `+
			`COUNT(DISTINCT issue) FILTER (WHERE severity = 'high') AS high, COUNT(*) FILTER (WHERE severity IN ('low')) AS low_findings `+
			`FROM open_findings GROUP BY fix_state ORDER BY fix_state"}`)
		apart := func(where string) map[string]string {
			body := `{"measures":["issues","findings"],"by":["fix_state"]` + where + `}`
			out := map[string]string{}
			for _, row := range ask(t, r, "private", body).rowsAsText() {
				words := strings.Fields(row)
				out[words[0]] = strings.Join(words[1:], " ")
			}
			return out
		}
		all, low := apart(``), apart(`,"where":[{"field":"severity","values":["low"]}]`)
		// A severity filter on the query keeps a band and every worse one,
		// so high alone is all less low.
		var named []string
		for _, row := range together.rowsAsText() {
			words := strings.Fields(row)
			state := words[0]
			named = append(named, state)
			lowIssues, lowFindings := "0", "0"
			if l, held := low[state]; held {
				lowIssues, lowFindings = strings.Fields(l)[0], strings.Fields(l)[1]
			}
			every := strings.Fields(all[state])[0]
			high := "0"
			if every != lowIssues {
				high = "1"
			}
			if words[1] != every || words[2] != high || words[3] != lowFindings {
				t.Errorf("%s counted %v, want every issue %s, high %s and low findings %s", state, words[1:], every, high, lowFindings)
			}
		}
		if len(named) == 0 {
			t.Fatal("no fix state was counted, so this checked nothing")
		}
		var columns struct {
			Columns []struct {
				Name  string `json:"name"`
				Label string `json:"label"`
			} `json:"columns"`
		}
		got := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query",
			`{"measures":["issues",{"measure":"findings","where":[{"field":"severity","values":["low"]}],"as":"low_findings"}]}`)
		if err := json.Unmarshal(got.Body.Bytes(), &columns); err != nil {
			t.Fatal(err)
		}
		var heads []string
		for _, c := range columns.Columns {
			heads = append(heads, c.Name+"="+c.Label)
		}
		if want := []string{"issues=Issues", "low_findings=Low findings"}; !slices.Equal(heads, want) {
			t.Errorf("the columns are %v, want %v", heads, want)
		}
	})
}
