// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triageapi_test

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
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
