// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// The releases list counts what is open in each build, and a product
// somebody may not read answers exactly as a product nobody declared: one
// that is hidden, and one that is seen and holds nothing they may read.
func TestTheReleasesListAnswersAnUnreadableProductAsUndeclared(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.Scanned(t)
		var releases struct {
			Items []struct {
				BranchOrTag string `json:"branch_or_tag"`
				Variant     string `json:"variant"`
				Open        int    `json:"open"`
			} `json:"items"`
		}
		httpapitest.Read(t, r, "private-triage", "/v1/products/mine/releases", &releases)
		found := false
		for _, one := range releases.Items {
			if one.BranchOrTag == "master" && one.Variant == "broadcom" {
				found = true
				if one.Open == 0 {
					t.Errorf("the scanned build counts nothing open: %+v", one)
				}
			}
		}
		if !found {
			t.Fatalf("the releases list holds no row for the scanned build: %+v", releases.Items)
		}

		undeclared := httpapitest.AsPerson(t, r, "private-triage", http.MethodGet,
			"/v1/products/nobody-declared-this/releases", "")
		if undeclared.Code != http.StatusNotFound {
			t.Fatalf("a product nobody declared answered %d: %s", undeclared.Code, undeclared.Body.String())
		}
		// The outsider sees no product. The administrator sees every product
		// and is granted no reading in any.
		for _, who := range []string{"outsider", "admin"} {
			got := httpapitest.AsPerson(t, r, who, http.MethodGet, "/v1/products/mine/releases", "")
			if got.Code != undeclared.Code || got.Body.String() != undeclared.Body.String() {
				t.Errorf("%s reading the releases answered %d %s, want what an undeclared product answers: %s",
					who, got.Code, got.Body.String(), undeclared.Body.String())
			}
		}
	})
}

// A query by release counts what is open against each tagged release of one
// product, in the order the releases went out, and nothing on a branch.
func TestAQueryByReleaseCountsTagsInTheOrderTheyWentOut(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.Scanned(t)
		// Named so their alphabetical order is the reverse of the order they
		// went out in.
		r.ScannedTag(t, "v10.0", "3.7.0")
		r.ScannedTag(t, "v9.0", "3.7.0")
		for name, day := range map[string]string{"v9.0": "2026-01-05", "v10.0": "2026-02-05"} {
			if _, err := r.DB.DB.NewUpdate().Table("branch_or_tag").Set(`"released_on" = ?`, day).
				Where(`"name" = ?`, name).Exec(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		for query, want := range map[string]string{
			`{"measures":["findings"],"by":["release"],"where":[{"field":"product","values":["mine"]}]}`:     `[["v9.0",1],["v10.0",1]]`,
			`{"text":"SELECT release, COUNT(*) FROM open_findings WHERE product = 'mine' GROUP BY release"}`: `[["v9.0",1],["v10.0",1]]`,
			`{"measures":["findings"],"by":["release"],"where":[{"field":"product","values":["mine"]}],` +
				`"sort":{"by":"release","descending":true},"limit":1}`: `[["v10.0",1]]`,
			`{"measures":["findings"],"where":[{"field":"product","values":["mine"]},` +
				`{"field":"release","values":["v9.0","master"]}]}`: `[[1]]`,
		} {
			got := httpapitest.AsPerson(t, r, "triager", http.MethodPost, "/v1/query", query)
			if got.Code != http.StatusOK {
				t.Fatalf("%s answered %d: %s", query, got.Code, got.Body.String())
			}
			var answer struct {
				Rows json.RawMessage `json:"rows"`
			}
			if err := json.Unmarshal(got.Body.Bytes(), &answer); err != nil {
				t.Fatal(err)
			}
			if string(answer.Rows) != want {
				t.Errorf("%s answered %s, want %s", query, answer.Rows, want)
			}
		}
		// Two products' tags interleave by date and mean nothing side by
		// side.
		got := httpapitest.AsPerson(t, r, "triager", http.MethodPost, "/v1/query",
			`{"measures":["findings"],"by":["release"]}`)
		if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), "needs exactly one product") {
			t.Errorf("a query by release naming no product answered %d: %s", got.Code, got.Body.String())
		}
	})
}

// A trend over open findings, by release or by the day each opened, counts a
// package at two versions in one release as one issue at a component, by its
// identifying name; what is open now counts each component row.
func TestATrendCountsAComponentAtTwoVersionsOnce(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTag(t, "v1.0", "3.7.0")
		r.ScannedTagAlso(t, "v1.0", "arm", "3.8.0")
		// The older version opened ten days back, a week before the newer.
		if _, err := r.DB.DB.NewUpdate().Table("finding").
			Set(`"opened_at" = ?`, time.Now().UTC().AddDate(0, 0, -10)).
			Where(`"component_id" IN (SELECT "id" FROM "component" WHERE "version" = '3.7.0')`).
			Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		day := func(back int) string { return time.Now().UTC().AddDate(0, 0, -back).Format(time.DateOnly) }
		mine := `{"field":"product","values":["mine"]}`
		opened := func(last int) string {
			return `{"measures":["issues_at_components"],"every":{"column":"opened_at","unit":"week","last":` +
				strconv.Itoa(last) + `},"where":[` + mine + `]}`
		}
		for query, want := range map[string]string{
			`{"measures":["issues_at_components","components"],"by":["release"],"where":[` + mine + `]}`: `[["v1.0",1,1]]`,
			`{"measures":["issues_at_components"],"by":["release","ecosystem"],"where":[` + mine + `]}`:  `[["v1.0","deb",1]]`,
			// The ecosystem is read with the name, so a filter on it keeps
			// the release or drops it.
			`{"measures":["issues_at_components"],"by":["release"],"where":[` + mine +
				`,{"field":"ecosystem","values":["deb"]}]}`: `[["v1.0",1]]`,
			`{"measures":["issues_at_components"],"by":["release"],"where":[` + mine +
				`,{"field":"ecosystem","values":["pypi"]}]}`: `[]`,
			// Opened once, in the week of the older version; the newer
			// version opening later is no new issue at a component, and a
			// window starting after the first opening holds none.
			opened(2): `[["` + day(7) + `",1],["` + day(0) + `",0]]`,
			opened(1): `[["` + day(0) + `",0]]`,
			`{"measures":["issues_at_components","components"],"where":[` + mine + `]}`: `[[2,2]]`,
		} {
			got := httpapitest.AsPerson(t, r, "triager", http.MethodPost, "/v1/query", query)
			if got.Code != http.StatusOK {
				t.Fatalf("%s answered %d: %s", query, got.Code, got.Body.String())
			}
			var answer struct {
				Rows json.RawMessage `json:"rows"`
			}
			if err := json.Unmarshal(got.Body.Bytes(), &answer); err != nil {
				t.Fatal(err)
			}
			if string(answer.Rows) != want {
				t.Errorf("%s answered %s, want %s", query, answer.Rows, want)
			}
		}
	})
}

// TestReleaseNotesLeadWithWhatTheLaterBuildWasMeasuredWith pins the lead
// line's provenance: the scanner, its version, the vulnerability data and the
// day of the last finished run against the later build.
func TestReleaseNotesLeadWithWhatTheLaterBuildWasMeasuredWith(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.Scanned(t)
		// The run left unfinished, as one still going.
		if _, err := r.DB.DB.NewUpdate().Table("scan_run").Set(`"finished_at" = NULL`).
			Where(`"build_id" = ?`, r.BuildOf(t, httpapitest.SeededBuild)).Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		const notes = "/v1/products/mine/comparison/notes" +
			"?from=master&from_variant=broadcom&to=master&to_variant=broadcom"
		unfinished := httpapitest.AsPerson(t, r, "triager", http.MethodGet, notes, "")
		if unfinished.Code != http.StatusOK {
			t.Fatalf("release notes answered %d: %s", unfinished.Code, unfinished.Body.String())
		}
		if strings.Contains(unfinished.Body.String(), "measured") {
			t.Errorf("notes over a build no run finished name what measured it:\n%s", unfinished.Body.String())
		}

		finished := time.Date(2026, 9, 14, 8, 30, 0, 0, time.UTC)
		if _, err := r.DB.DB.NewUpdate().Table("scan_run").Set(`"finished_at" = ?`, finished).
			Where(`"build_id" = ?`, r.BuildOf(t, httpapitest.SeededBuild)).Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		got := httpapitest.AsPerson(t, r, "triager", http.MethodGet, notes, "")
		if got.Code != http.StatusOK {
			t.Fatalf("release notes answered %d: %s", got.Code, got.Body.String())
		}
		const want = "Last measured 2026-09-14, measured with grype 0.112.0 against vulnerability data of 2026-08-28"
		if !strings.Contains(got.Body.String(), want) {
			t.Errorf("the notes do not say %q:\n%s", want, got.Body.String())
		}
	})
}

// Release comparison's chart, open findings by release, variant and severity,
// counts each tagged build as the releases list does, tags in the order they
// went out.
func TestReleaseComparisonsChartCountsEachTagAsTheReleasesListDoes(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTag(t, "v10.0", "3.7.0")
		r.ScannedTagAlso(t, "v10.0", "arm", "3.8.0")
		r.ScannedTag(t, "v9.0", "3.6.0")
		// A tag scanned holding nothing open: the releases list holds it at
		// zero, and a count has no group for it.
		names := catalog.NewStore(r.DB.DB)
		mine, err := names.ProductByName(t.Context(), "mine")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := names.DeclareBranchOrTag(t.Context(), mine.ID, "v11.0", catalog.Tag, nil); err != nil {
			t.Fatal(err)
		}
		r.ScanAt(t, httpapitest.Build{Product: "mine", BranchOrTag: "v11.0", Variant: "broadcom"}, "tag-v11.0-clean",
			graph.Snapshot{Root: httpapitest.SeededRoot}, nil)
		for name, day := range map[string]string{"v9.0": "2026-01-05", "v10.0": "2026-02-05", "v11.0": "2026-03-05"} {
			if _, err := r.DB.DB.NewUpdate().Table("branch_or_tag").Set(`"released_on" = ?`, day).
				Where(`"name" = ?`, name).Exec(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		var listed struct {
			Items []struct {
				BranchOrTag string         `json:"branch_or_tag"`
				Open        int            `json:"open"`
				Variant     string         `json:"variant"`
				BySeverity  map[string]int `json:"by_severity"`
			} `json:"items"`
		}
		httpapitest.Read(t, r, "triager", "/v1/products/mine/releases", &listed)
		var want [][]any
		for _, tag := range []string{"v9.0", "v10.0"} {
			for _, item := range listed.Items {
				if item.BranchOrTag != tag {
					continue
				}
				for band, n := range item.BySeverity {
					want = append(want, []any{tag, item.Variant, band, float64(n)})
				}
			}
		}
		got := httpapitest.AsPerson(t, r, "triager", http.MethodPost, "/v1/query",
			`{"text":"SELECT release, variant, severity, COUNT(DISTINCT product, issue, component) AS open_issues `+
				`FROM open_findings WHERE product = 'mine' GROUP BY release, variant, severity ORDER BY release"}`)
		if got.Code != http.StatusOK {
			t.Fatalf("answered %d: %s", got.Code, got.Body.String())
		}
		var answer struct {
			Rows [][]any `json:"rows"`
		}
		if err := json.Unmarshal(got.Body.Bytes(), &answer); err != nil {
			t.Fatal(err)
		}
		if len(want) != 3 {
			t.Fatalf("the releases list holds %v, want three tagged builds holding something", want)
		}
		clean := false
		for _, item := range listed.Items {
			clean = clean || (item.BranchOrTag == "v11.0" && item.Open == 0)
		}
		if !clean {
			t.Fatalf("the releases list holds %+v, want v11.0 at zero", listed.Items)
		}
		gotJSON, _ := json.Marshal(answer.Rows)
		wantJSON, _ := json.Marshal(want)
		if string(gotJSON) != string(wantJSON) {
			t.Errorf("the chart's query answered %s, want the releases list's %s", gotJSON, wantJSON)
		}
	})
}
