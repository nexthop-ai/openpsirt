// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// A breakdown by release answers each tag by its name, and labels it with the
// spelling it is shown by where that differs, so a chart names a release as
// every other screen does.
func TestAReleaseBreakdownLabelsEachTagAsItIsShown(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTag(t, "Release-1", "3.7.0")
		r.ScannedTag(t, "v2", "3.8.0")
		ask := func(text string) releasesAnswer {
			body, err := json.Marshal(map[string]string{"text": text})
			if err != nil {
				t.Fatal(err)
			}
			w := httpapitest.AsPerson(t, r, "reader", http.MethodPost, "/v1/query", string(body))
			if w.Code != http.StatusOK {
				t.Fatalf("%s answered %d: %s", text, w.Code, w.Body.String())
			}
			var got releasesAnswer
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			return got
		}
		got := ask("SELECT release, COUNT(*) AS open_issues FROM open_findings WHERE product = 'mine' " +
			"GROUP BY release ORDER BY release")
		if len(got.Rows) != 2 {
			t.Fatalf("answered %v, want both releases", got.Rows)
		}
		labels := got.Columns[0].Labels
		if len(labels) != 1 || labels["release-1"] != "Release-1" {
			t.Errorf("labels %v, want release-1 shown as Release-1 and v2 as itself", labels)
		}
		opened := ask("SELECT opened_at, release, COUNT(*) AS open_issues FROM open_findings WHERE product = 'mine' " +
			"EVERY opened_at WEEK LAST 4 WEEKS GROUP BY release")
		if at := slices.IndexFunc(opened.Columns, func(c answerColumn) bool { return c.Name == "release" }); at < 0 ||
			opened.Columns[at].Labels["release-1"] != "Release-1" {
			t.Errorf("over opened_at the columns are %+v; want release-1 shown as Release-1", opened.Columns)
		}
	})
}
