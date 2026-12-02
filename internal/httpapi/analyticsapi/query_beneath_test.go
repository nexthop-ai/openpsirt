// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// oneBuild is the selection a subtree is askable over: a product, a branch and
// a variant naming exactly one build.
const oneBuild = `{"field":"product","values":["mine"]},{"field":"branch_or_tag","values":["master"]},` +
	`{"field":"variant","values":["broadcom"]}`

// beneathAsked is each way a query over time is asked beneath a component:
// each table and time column, and a file. Each resolves the component the
// same way and refuses the same way.
var beneathAsked = []struct {
	name string
	ask  func(t *testing.T, r *httpapitest.Reach, who, where string) *httpTestResponse
}{
	{"backlog as of", over(`"from":"backlog","measures":["issues_at_components"],`+
		`"every":{"column":"as_of","unit":"day","last":1}`, false)},
	{"backlog built at", over(`"from":"backlog","measures":["issues_at_components"],`+
		`"every":{"column":"built_at","unit":"day","last":1}`, false)},
	{"moves", over(`"from":"moves","measures":["moves"],"every":{"column":"moved_at","unit":"day","last":1}`, false)},
	{"backlog file", over(`"from":"backlog","measures":["issues_at_components"],`+
		`"every":{"column":"as_of","unit":"day","last":1}`, true)},
}

// httpTestResponse is what a request answered: its status and body.
type httpTestResponse struct {
	Code int
	Body string
}

// over asks a query over time with its filters given as where, through the
// body or through a file's link.
func over(query string, file bool) func(t *testing.T, r *httpapitest.Reach, who, where string) *httpTestResponse {
	return func(t *testing.T, r *httpapitest.Reach, who, where string) *httpTestResponse {
		t.Helper()
		body := `{` + query + `,"where":[` + where + `]}`
		got := httpapitest.AsPerson(t, r, who, http.MethodPost, "/v1/query", body)
		if file {
			got = httpapitest.AsPerson(t, r, who, http.MethodGet, "/v1/query.csv?query="+url.QueryEscape(body), "")
		}
		return &httpTestResponse{Code: got.Code, Body: got.Body.String()}
	}
}

// beneathOf is the filters naming a start beneath which a query counts.
func beneathOf(pairs ...string) string {
	var out []string
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, `{"field":"`+pairs[i]+`","values":["`+pairs[i+1]+`"]}`)
	}
	return strings.Join(out, ",")
}

func TestAQueryBeneathAComponentIsAskedOfOneBuild(t *testing.T) {
	// One package shipped under two namespaces. Every subtest asks beneath a
	// component and none writes.
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ShipsUnderTwoNamespaces(t, httpapitest.SeededLib)
		t.Run("AQueryBeneathAComponentTheBuildDoesNotHoldIsNotFound", func(t *testing.T) {
			for _, asked := range beneathAsked {
				for _, beneath := range []string{
					beneathOf("beneath", "nothing-here"),
					// A namespace the build does not carry, which is what a stale
					// link to a component names.
					beneathOf("beneath", "libnl-3-200", "beneath_version", "3.7.0", "beneath_ecosystem", "deb",
						"beneath_namespace", "ubuntu"),
				} {
					got := asked.ask(t, r, "triager", oneBuild+","+beneath)
					if got.Code != http.StatusNotFound || !strings.Contains(got.Body, "does not hold a component") {
						t.Errorf("%s beneath %s answered %d, want 404 saying what is missing: %s",
							asked.name, beneath, got.Code, got.Body)
					}
				}
			}
		})
		t.Run("AQueryBeneathAComponentTheBuildHoldsIsAnswered", func(t *testing.T) {
			for _, asked := range beneathAsked {
				for _, beneath := range []string{
					beneathOf("beneath", "libswsscommon"),
					beneathOf("beneath", "libnl-3-200", "beneath_version", "3.7.0", "beneath_ecosystem", "deb",
						"beneath_namespace", "sonic"),
				} {
					if got := asked.ask(t, r, "triager", oneBuild+","+beneath); got.Code != http.StatusOK {
						t.Errorf("%s beneath %s answered %d: %s", asked.name, beneath, got.Code, got.Body)
					}
				}
			}
		})
		t.Run("AQueryBeneathANameMeaningSeveralComponentsOffersTheChoices", func(t *testing.T) {
			for _, asked := range beneathAsked {
				got := asked.ask(t, r, "triager", oneBuild+","+beneathOf("beneath", "libnl-3-200", "beneath_version", "3.7.0"))
				if got.Code != http.StatusConflict || !strings.Contains(got.Body, `"namespace":"sonic"`) {
					t.Errorf("%s beneath a name held twice answered %d, want 409 offering both: %s",
						asked.name, got.Code, got.Body)
				}
			}
		})
		// The outsider reads another product and not this one. Whether the build
		// holds the name is a fact about this product, so the answer is the one
		// a product nobody declared gets, but for the query it states.
		t.Run("AQueryBeneathAComponentAnswersAnUnreadableProductAlikeWhateverItHolds", func(t *testing.T) {
			for _, asked := range beneathAsked {
				undeclared := asked.ask(t, r, "outsider", strings.Replace(oneBuild, `["mine"]`, `["nobody-declared-this"]`, 1)+
					","+beneathOf("beneath", "libswsscommon"))
				if undeclared.Code != http.StatusOK {
					t.Fatalf("%s over a product nobody declared answered %d: %s", asked.name, undeclared.Code, undeclared.Body)
				}
				for _, beneath := range []string{"libswsscommon", "nothing-here", "libnl-3-200"} {
					got := asked.ask(t, r, "outsider", oneBuild+","+beneathOf("beneath", beneath))
					// A file names the product it was asked of, so only the
					// rows are compared there.
					if got.Code != undeclared.Code || (!strings.Contains(asked.name, "file") && unasked(t, got.Body) != unasked(t, undeclared.Body)) {
						t.Errorf("%s beneath %s answered %d %s, where a product nobody declared answers %d %s",
							asked.name, beneath, got.Code, got.Body, undeclared.Code, undeclared.Body)
					}
				}
			}
		})
		// Across every product the builds counted include ones the caller may not
		// read, so the name is never looked up there.
		t.Run("AQueryBeneathAComponentNamingNoProductIsRefusedWhateverTheName", func(t *testing.T) {
			for _, asked := range beneathAsked {
				for _, who := range []string{"triager", "outsider"} {
					for _, beneath := range []string{"libswsscommon", "nothing-here"} {
						got := asked.ask(t, r, who, beneathOf("beneath", beneath))
						if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body, "needs a product") {
							t.Errorf("%s beneath %s as %s answered %d, want 422 asking for a product: %s",
								asked.name, beneath, who, got.Code, got.Body)
						}
					}
				}
			}
		})
	})
}
