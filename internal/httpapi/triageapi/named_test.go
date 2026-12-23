// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triageapi_test

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// A finding says which other names it was matched under, and a correction by
// name proposed from it answers what is matched under that name alone, reads
// back with what it names, exports as its rule, and publishes as not affected
// once agreed to.
func TestACorrectionByNameIsProposedAndReadBack(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		curl := graph.Described{Purl: "pkg:generic/curl@8.0.0", Name: "curl", Version: "8.0.0"}
		r.Scan(t, "under-names",
			graph.Snapshot{
				Root: httpapitest.SeededRoot, Components: []graph.Described{curl},
				Dependencies: []graph.Dependency{{Parent: httpapitest.SeededRoot, Child: curl}},
			},
			[]finding.Reported{
				{Issue: finding.Named{Identifier: "CVE-2023-38039", Severity: "high"},
					Component: curl, MatchedNames: "haxx:libcurl"},
				{Issue: finding.Named{Identifier: "CVE-2023-38545", Severity: "high"}, Component: curl},
				{Issue: finding.Named{Identifier: "CVE-2023-38546", Severity: "high"},
					Component: curl, MatchedNames: "curl:libcurl\nhaxx:libcurl"},
			})
		const build = "/v1/products/mine/branches-and-tags/master/variants/broadcom"
		for issue, want := range map[string][]string{
			"CVE-2023-38039": {"haxx:libcurl"}, "CVE-2023-38545": nil,
			"CVE-2023-38546": {"curl:libcurl", "haxx:libcurl"},
		} {
			var evidence struct {
				MatchedNames []string `json:"matched_names"`
			}
			httpapitest.Read(t, r, "triager", build+"/findings/"+issue+"/components/curl", &evidence)
			if !slices.Equal(evidence.MatchedNames, want) {
				t.Errorf("%s reads as matched under %v, want %v", issue, evidence.MatchedNames, want)
			}
		}

		const at = "/v1/products/mine/name-corrections"
		const argued = `"justification":"vulnerable_code_not_present","reasoning":"Only the tool is here."}`
		if got := httpapitest.AsPerson(t, r, "triager", http.MethodPost, at,
			`{"component":"curl","name":"nobody:else",`+argued); got.Code != http.StatusUnprocessableEntity ||
			!strings.Contains(got.Body.String(), "matched_names") {
			t.Errorf("a name nothing is matched under answered %d: %s", got.Code, got.Body.String())
		}
		got := httpapitest.AsPerson(t, r, "triager", http.MethodPost, at,
			`{"component":"Curl","name":"haxx:libcurl",`+argued)
		if got.Code != http.StatusCreated {
			t.Fatalf("proposing answered %d: %s", got.Code, got.Body.String())
		}
		var made struct {
			DecisionID int64 `json:"decision_id"`
			Answered   int   `json:"answered"`
		}
		if err := json.Unmarshal(got.Body.Bytes(), &made); err != nil {
			t.Fatal(err)
		}
		if made.Answered != 1 {
			t.Errorf("the correction answers %d occurrences, want one", made.Answered)
		}

		var detail struct {
			Decision struct {
				Kind string `json:"kind"`
			} `json:"decision"`
			Source *struct {
				Package string   `json:"package"`
				Source  string   `json:"source"`
				Paths   []string `json:"paths"`
			} `json:"source"`
		}
		httpapitest.Read(t, r, "triager", fmt.Sprintf("/v1/decisions/%d", made.DecisionID), &detail)
		if detail.Decision.Kind != "name" || detail.Source == nil || detail.Source.Package != "curl" ||
			detail.Source.Source != "haxx:libcurl" || detail.Source.Paths == nil || len(detail.Source.Paths) != 0 {
			t.Errorf("the decision reads back as %+v naming %+v", detail.Decision, detail.Source)
		}
		for who, list := range map[string]string{"reviewer": "/v1/review-queue", "triager": "/v1/my-decisions"} {
			var rows struct {
				Items []struct {
					Source *struct {
						Source string `json:"source"`
					} `json:"source"`
				} `json:"items"`
			}
			httpapitest.Read(t, r, who, list, &rows)
			if len(rows.Items) != 1 || rows.Items[0].Source == nil || rows.Items[0].Source.Source != "haxx:libcurl" {
				t.Errorf("%s reads as %+v, want the one rule", list, rows.Items)
			}
			file := httpapitest.AsPerson(t, r, who, http.MethodGet, list+".csv", "")
			read, err := csv.NewReader(strings.NewReader(file.Body.String())).ReadAll()
			if err != nil {
				t.Fatalf("%s.csv is not a spreadsheet: %v", list, err)
			}
			cells := httpapitest.RowsUnder(read)
			if len(cells) != 2 {
				t.Fatalf("%s.csv holds %d rows, want the correction alone", list, len(cells)-1)
			}
			for column, want := range map[string]string{
				"source": "curl matched as haxx:libcurl", "issue": "", "component": "",
			} {
				if i := httpapitest.IndexOf(cells[0], column); i < 0 || cells[1][i] != want {
					t.Errorf("%s.csv does not hold %q under %q: %v", list, want, column, cells)
				}
			}
		}

		r.Agreed(t, made.DecisionID)
		var published struct {
			Statements []struct {
				Vulnerability struct {
					Name string `json:"name"`
				} `json:"vulnerability"`
				Status        string `json:"status"`
				Justification string `json:"justification"`
			} `json:"statements"`
		}
		httpapitest.Read(t, r, "triager", build+"/vex", &published)
		if len(published.Statements) != 1 || published.Statements[0].Vulnerability.Name != "CVE-2023-38039" ||
			published.Statements[0].Status != "not_affected" ||
			published.Statements[0].Justification != "vulnerable_code_not_present" {
			t.Errorf("the agreed correction publishes %+v, want the one issue not affected", published.Statements)
		}
	})
}

// A finding shows a component whose name holds its own version with the version
// in it, and the form proposes with what the finding shows. The rule reads back
// with a star where the version stood.
func TestACorrectionIsProposedWithTheComponentAFindingShows(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		headers := graph.Described{Purl: "pkg:github/sonic-net/sonic-linux-kernel@4f3c2b1a",
			Name: "linux-headers-6.12.41-common-sonic", Version: "6.12.41-1"}
		r.Scan(t, "versioned-name",
			graph.Snapshot{
				Root: httpapitest.SeededRoot, Components: []graph.Described{headers},
				Dependencies: []graph.Dependency{{Parent: httpapitest.SeededRoot, Child: headers}},
			},
			[]finding.Reported{
				{Issue: finding.Named{Identifier: "CVE-2023-38039", Severity: "high"},
					Component: headers, MatchedNames: "kernel:linux_kernel"},
				{Issue: finding.Named{Identifier: "CVE-2024-26600", Severity: "high"},
					Component: headers, MatchedThrough: "linux",
					RecordRead: true, RecordFiles: []string{"fs/jfs/jfs_dtree.c"}},
			})
		const argued = `"justification":"vulnerable_code_not_present","reasoning":"Only headers are here."}`
		rules := map[int64]string{}
		for _, c := range []struct{ issue, at, body, column string }{
			{"CVE-2023-38039", "name-corrections", `{"component":%q,"name":"kernel:linux_kernel",`,
				"linux-headers-*-common-sonic matched as kernel:linux_kernel"},
			{"CVE-2024-26600", "source-corrections", `{"package":%q,"source":"linux","paths":["include"],`,
				"linux-headers-*-common-sonic through linux: include"},
		} {
			var shown struct {
				Component string `json:"component"`
			}
			httpapitest.Read(t, r, "triager", "/v1/products/mine/branches-and-tags/master/variants/broadcom/findings/"+
				c.issue+"/components/"+headers.Name, &shown)
			got := httpapitest.AsPerson(t, r, "triager", http.MethodPost, "/v1/products/mine/"+c.at,
				fmt.Sprintf(c.body, shown.Component)+argued)
			if got.Code != http.StatusCreated {
				t.Fatalf("%s with %q answered %d: %s", c.at, shown.Component, got.Code, got.Body.String())
			}
			var made struct {
				DecisionID int64 `json:"decision_id"`
			}
			if err := json.Unmarshal(got.Body.Bytes(), &made); err != nil {
				t.Fatal(err)
			}
			rules[made.DecisionID] = c.column
			var detail struct {
				Source struct {
					Package string `json:"package"`
				} `json:"source"`
			}
			httpapitest.Read(t, r, "triager", fmt.Sprintf("/v1/decisions/%d", made.DecisionID), &detail)
			if detail.Source.Package != "linux-headers-*-common-sonic" {
				t.Errorf("%s reads back naming %q", c.at, detail.Source.Package)
			}
		}
		file := httpapitest.AsPerson(t, r, "triager", http.MethodGet, "/v1/my-decisions.csv", "")
		read, err := csv.NewReader(strings.NewReader(file.Body.String())).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		cells := httpapitest.RowsUnder(read)
		if len(cells) != 1+len(rules) {
			t.Fatalf("the file holds %d rows, want one for each rule", len(cells)-1)
		}
		id, source := httpapitest.IndexOf(cells[0], "decision"), httpapitest.IndexOf(cells[0], "source")
		if id < 0 || source < 0 {
			t.Fatalf("the file has no decision or source column: %v", cells[0])
		}
		for _, row := range cells[1:] {
			decision, err := strconv.ParseInt(row[id], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			if row[source] != rules[decision] {
				t.Errorf("the file names decision %d as %q, want %q", decision, row[source], rules[decision])
			}
		}
	})
}

// curlIn is a build shipping curl under its root.
var curlIn = graph.Snapshot{
	Root: httpapitest.SeededRoot, Components: []graph.Described{curl8},
	Dependencies: []graph.Dependency{{Parent: httpapitest.SeededRoot, Child: curl8}},
}

var curl8 = graph.Described{Purl: "pkg:generic/curl@8.0.0", Name: "curl", Version: "8.0.0"}

// A CVE a person recorded against curl in a shipped release, which a scan of
// another build then matches only under another name, is not published as not
// affected for that release once the correction by that name is agreed to.
func TestACorrectionByNamePublishesNothingAboutAFlawRecordedElsewhere(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTag(t, "202611", "9.9")
		r.ScanAt(t, httpapitest.Build{Product: "mine", BranchOrTag: "202611", Variant: "broadcom"}, "shipped", curlIn, nil)
		got := httpapitest.AsPerson(t, r, "private-triage", http.MethodPost, "/v1/products/mine/findings",
			`{"builds":[{"branch_or_tag":"202611","variant":"broadcom"}],"component":"curl",`+
				`"summary":"The transfer reads past its buffer.","severity":"high","disclosed":true,"found_here":true}`)
		if got.Code != http.StatusCreated {
			t.Fatalf("recording answered %d: %s", got.Code, got.Body.String())
		}
		var flaw struct {
			Identifier string `json:"identifier"`
		}
		if err := json.Unmarshal(got.Body.Bytes(), &flaw); err != nil {
			t.Fatal(err)
		}
		if code := r.Alias(t, http.MethodPut, flaw.Identifier, "CVE-2023-38039"); code != http.StatusNoContent {
			t.Fatalf("naming it answered %d", code)
		}
		r.Scan(t, "under-names", curlIn, []finding.Reported{
			{Issue: finding.Named{Identifier: "CVE-2023-38039", Severity: "high"},
				Component: curl8, MatchedNames: "haxx:libcurl"},
			{Issue: finding.Named{Identifier: "CVE-2023-38545", Severity: "high"},
				Component: curl8, MatchedNames: "haxx:libcurl"},
		})
		got = httpapitest.AsPerson(t, r, "triager", http.MethodPost, "/v1/products/mine/name-corrections",
			`{"component":"curl","name":"haxx:libcurl","justification":"vulnerable_code_not_present",`+
				`"reasoning":"Only the tool is here."}`)
		var made struct {
			DecisionID int64 `json:"decision_id"`
			Answered   int   `json:"answered"`
		}
		if err := json.Unmarshal(got.Body.Bytes(), &made); err != nil || got.Code != http.StatusCreated {
			t.Fatalf("proposing answered %d: %s", got.Code, got.Body.String())
		}
		if made.Answered != 1 {
			t.Errorf("the correction answers %d occurrences, want the one issue nobody recorded", made.Answered)
		}
		r.Agreed(t, made.DecisionID)
		for build, want := range map[string][]string{"202611": nil, "master": {"CVE-2023-38545"}} {
			var published struct {
				Statements []struct {
					Vulnerability struct {
						Name string `json:"name"`
					} `json:"vulnerability"`
				} `json:"statements"`
			}
			httpapitest.Read(t, r, "triager",
				"/v1/products/mine/branches-and-tags/"+build+"/variants/broadcom/vex", &published)
			var stated []string
			for _, one := range published.Statements {
				stated = append(stated, one.Vulnerability.Name)
			}
			if !slices.Equal(stated, want) {
				t.Errorf("%s publishes about %v, want %v", build, stated, want)
			}
		}
	})
}
