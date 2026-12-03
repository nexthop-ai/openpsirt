// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/nexthop-ai/openpsirt/internal/analysis"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/query"
)

// AnalyzerChange is what an analyzer change on a code finding table says
// moved.
type AnalyzerChange string

// Schema offers every change an analyzer change says.
func (AnalyzerChange) Schema(huma.Registry) *huma.Schema {
	offered := make([]any, 0, len(analysis.Changes()))
	for _, each := range analysis.Changes() {
		offered = append(offered, string(each))
	}
	return &huma.Schema{Type: huma.TypeString, Enum: offered}
}

// QueryAnalyzerChangeBody is runs of one series on one day that changed what
// a code finding table compares.
type QueryAnalyzerChangeBody struct {
	At      string         `json:"at" format:"date" doc:"The day the runs were applied"`
	Product string         `json:"product" doc:"The product the series is in, by the name that addresses it"`
	Series  string         `json:"series" doc:"The analyzer series whose runs made the change, by name"`
	Change  AnalyzerChange `json:"change" doc:"What changed from the run applied before on the same build: the tool, its version or its rules; or not-comparable, a run whose absences are no evidence for another reason"`
	Reason  core.RunReason `json:"reason,omitempty" doc:"Why the runs were not comparable. Only on not-comparable"`
	From    string         `json:"from,omitempty" doc:"The tool, the version or the number of rules before. Left out on a tool, version or rules change where the run before stated none"`
	To      string         `json:"to,omitempty" doc:"The tool, the version or the number of rules after. Left out on a tool, version or rules change where the run stated none"`
	Builds  int            `json:"builds" doc:"How many builds the change was made on that day"`
}

// codeFindings answers a query over code_findings or code_moves. A product
// named is resolved and its security testing material checked before any
// other name is; none named is every product in use the asker reads
// security testing material in.
func (a *queryAsked) codeFindings(ctx context.Context, in core.Deps, n query.Narrowing,
	series, method string) (query.Table, error) {
	scope, found, err := a.codeScope(ctx, in, n, series, method)
	if err != nil || !found {
		return query.Nothing(a.checked), err
	}
	table, err := query.NewStore(in.DB.DB).RunCodeFindings(ctx, a.subject, a.checked, scope)
	if err != nil {
		return query.Table{}, core.Refused(in.Log(), err, "the query could not be answered")
	}
	return table, nil
}

// codeReleases answers a query over code_releases, its product resolved and
// its security testing material checked as codeFindings does.
func (a *queryAsked) codeReleases(ctx context.Context, in core.Deps, n query.Narrowing,
	series, method string) (query.Table, error) {
	scope, found, err := a.codeScope(ctx, in, n, series, method)
	if err != nil || !found {
		return query.Nothing(a.checked), err
	}
	table, err := query.NewStore(in.DB.DB).RunCodeReleases(ctx, a.subject, a.checked, scope)
	if err != nil {
		return query.Table{}, core.Refused(in.Log(), err, "the query could not be answered")
	}
	return table, nil
}

// codeScope resolves a code finding query's selection, and whether its
// names matched anything: a product named is resolved and its security
// testing material checked before any other name is.
func (a *queryAsked) codeScope(ctx context.Context, in core.Deps, n query.Narrowing,
	series, method string) (analysis.Scope, bool, error) {
	scope := analysis.Scope{Series: series, Method: analysis.Method(method)}
	if n.Product == "" {
		if n.Beneath != "" {
			return analysis.Scope{}, false, huma.Error422UnprocessableEntity(
				"beneath is a walk over one build's edges: add conditions on product, branch_or_tag and variant")
		}
		products, err := catalog.NewStore(in.DB.DB).Products(ctx, a.subject)
		if err != nil {
			return analysis.Scope{}, false, core.WentWrong(in.Log(), "the products could not be read", err)
		}
		scope.Across = []int64{}
		for _, product := range products {
			if analysis.MayCount(a.subject, product.ID, "read code findings over time") == nil {
				scope.Across = append(scope.Across, product.ID)
			}
		}
	} else {
		// The product alone is resolved before the asker is authorized, so a
		// branch or variant name is never told apart from a made-up one by
		// somebody refused.
		resolve := func(q core.ScopeQuery) (finding.Scope, bool, error) {
			resolved, err := core.Scoped(ctx, in, a.subject, q)
			if err != nil {
				var status huma.StatusError
				if errors.As(err, &status) && status.GetStatus() == http.StatusNotFound {
					return resolved, false, nil
				}
				return resolved, false, err
			}
			return resolved, true, nil
		}
		product, found, err := resolve(core.ScopeQuery{Product: n.Product})
		if err != nil || !found {
			return analysis.Scope{}, false, err
		}
		// Refused with a status, never answered with no rows: a product the
		// asker reads and holds no security testing material in is no
		// product with no code findings.
		if err := analysis.MayCount(a.subject, *product.ProductID, "read code findings over time"); err != nil {
			return analysis.Scope{}, false, huma.Error403Forbidden(
				"code findings are read only by a reader of security testing material in the product")
		}
		resolved, found, err := resolve(core.ScopeQuery{
			Product: n.Product, BranchOrTag: n.BranchOrTag, Variant: n.Variant,
		})
		if err != nil || !found {
			return analysis.Scope{}, false, err
		}
		scope.ProductID, scope.BranchOrTagID, scope.VariantID =
			*resolved.ProductID, resolved.BranchOrTagID, resolved.VariantID
		build, beneath, err := core.BeneathAt(ctx, in, resolved, n.Beneath, graph.Choice{
			Version: n.BeneathVersion, Ecosystem: n.BeneathEcosystem, Namespace: n.BeneathNamespace,
		})
		if err != nil {
			return analysis.Scope{}, false, err
		}
		scope.BuildID, scope.Beneath = build, beneath
	}
	if scope.Component = n.Component; scope.Component != "" {
		scope.ComponentVersion = n.ComponentVersion
	}
	return scope, true, nil
}

// analyzerChangesBody is a code finding table's analyzer changes as the API
// sends them.
func analyzerChangesBody(changes []analysis.Marker) []QueryAnalyzerChangeBody {
	out := make([]QueryAnalyzerChangeBody, 0, len(changes))
	for _, m := range changes {
		out = append(out, QueryAnalyzerChangeBody{
			At: m.At.UTC().Format(time.DateOnly), Product: m.Product, Series: m.Series,
			Change: AnalyzerChange(m.Change), Reason: core.RunReason(m.Reason), From: m.From, To: m.To,
			Builds: m.Builds,
		})
	}
	return out
}

// codeNotesStated is what a file of a code finding table states beside its
// query: how many are no longer detected now, and each analyzer change.
func codeNotesStated(notes query.Notes) []core.Stated {
	if notes.NoLongerDetected == nil {
		return nil
	}
	out := []core.Stated{{Label: "no longer detected now", Value: strconv.Itoa(*notes.NoLongerDetected)}}
	if len(notes.AnalyzerChanges) > 0 {
		said := make([]string, 0, len(notes.AnalyzerChanges))
		for _, m := range notes.AnalyzerChanges {
			said = append(said, changeWords(m))
		}
		out = append(out, core.Stated{Label: "analyzer changes", Value: strings.Join(said, "; ")})
	}
	return out
}

// changeWords is an analyzer change as a file states it.
func changeWords(m analysis.Marker) string {
	said := m.Product + " " + m.Series + " " + string(m.Change)
	if m.Change == analysis.NotComparable {
		said += " (" + string(m.Reason) + ")"
	}
	if m.Change != analysis.NotComparable && (m.From != "" || m.To != "") {
		said += " from " + stated(m.From) + " to " + stated(m.To)
	}
	builds := "builds"
	if m.Builds == 1 {
		builds = "build"
	}
	return said + fmt.Sprintf(" on %s, %d %s", m.At.UTC().Format(time.DateOnly), m.Builds, builds)
}

// stated is a tool, version or rule count a run may leave unstated, as words.
func stated(value string) string {
	if value == "" {
		return "not stated"
	}
	return value
}
