// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

// registerMyDecisionsExport writes out what became of the caller's own
// decisions.
//
// The review queue's Mine tab lists every decision its reader proposed, whatever
// happened to it. The queue's own file with mine set holds only what is still
// waiting, so a file taken from that tab needs a list of its own.
func registerMyDecisionsExport(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "export-my-decisions", Method: http.MethodGet,
		Path:    "/v1/my-decisions.{format}",
		Summary: "Export the outcomes of your own decisions",
		Description: "What `GET /v1/my-decisions` lists, as a file: every decision you proposed, " +
			"newest first, with what became of each and who did it, rather than one page.\n\n" +
			"Narrowed to what you may still read.\n\n" + core.ExportsBusy,
		Tags: []string{"Triage"},
	}, core.AnyPerson, "Exports only what you may see."), func(ctx context.Context, input *struct {
		Format string `path:"format" enum:"csv,json"`
	}) (*huma.StreamResponse, error) {
		in := core.Of(ctx, in)
		subject, err := core.Reading(ctx)
		if err != nil {
			return nil, err
		}
		return core.Export(in, input.Format, "my-decisions", core.Exporting{
			What: "your decisions",
			Header: []string{
				"decision", "proposed", "outcome", "became", "when", "by", "by name",
				"issue", "source", "product", "product name", core.BranchOrTagColumn, "branch or tag name",
				"variant", "variant name", "component",
				"rows", "issues", "occurrences", "reasoning",
			},
			Rows: func(ctx context.Context, db bun.IDB, moment time.Time, limit, offset int) ([][]string, error) {
				store := triage.NewStore(db).At(moment)
				mine, _, err := store.Became(ctx, subject, limit, offset)
				if err != nil || len(mine) == 0 {
					return nil, err
				}
				// Described in one pass, the way the list describes them, so
				// the file and the tab name the same occurrence for the same decision.
				occurrences := make([]triage.DecisionOccurrence, 0, len(mine))
				actors := make([]int64, 0, len(mine))
				for _, row := range mine {
					occurrences = append(occurrences, row.DecisionOccurrence)
					if row.By != 0 {
						actors = append(actors, row.By)
					}
				}
				named, err := core.DescribeDecisionOccurrences(ctx, db, store, occurrences, nil)
				if err != nil {
					return nil, err
				}
				who, err := core.WhoSigned(ctx, db, actors)
				if err != nil {
					return nil, err
				}
				rows := make([][]string, 0, len(mine))
				for i, row := range mine {
					when, by, byName := "", "", ""
					if row.When != nil {
						when = core.Stamp(*row.When)
					}
					if row.By != 0 {
						by, byName = who.Identity(row.By), who.Label(row.By)
					}
					// The build as well as the product, as the tab names it: two
					// decisions on one component in two builds are otherwise told
					// apart by number alone.
					var product, productName, branchOrTag, branchOrTagName, variant, variantName, component string
					if where := named[i].Finding; where != nil {
						product, productName = where.Product, where.ProductName
						branchOrTag, branchOrTagName = where.BranchOrTag, where.BranchOrTagName
						variant, variantName = where.Variant, where.VariantName
						component = where.Component + " " + where.Version
					}
					issue := named[i].Occurrence.Vulnerability
					rule, err := sourceColumn(ctx, store, row.Decision)
					if err != nil {
						return nil, err
					}
					if rule != "" {
						issue, branchOrTag, branchOrTagName, variant, variantName, component = "", "", "", "", "", ""
					}
					rows = append(rows, []string{
						strconv.FormatInt(row.Decision.ID, 10),
						core.Stamp(row.DecisionOccurrence.ProposedAt),
						string(row.Decision.Outcome), string(row.Happened), when, by, byName,
						issue, rule, product, productName,
						branchOrTag, branchOrTagName, variant, variantName, component,
						strconv.Itoa(row.Rows), strconv.Itoa(row.Issues), strconv.Itoa(row.Occurrences),
						row.Reasoning,
					})
				}
				return rows, nil
			},
		})
	})
}

// sourceColumn names the rule a standing correction is, as "linux-perf through
// linux: tools/lib, tools/perf" for one by source paths and "openssh-client
// matched as vendor:server" for one by name, and is empty for any
// other decision. A row naming such a rule leaves the issue, build and
// component blank: they are the one occurrence it is stored against, which is
// one of many issues it answers.
func sourceColumn(ctx context.Context, store *triage.Store, decision triage.Decision) (string, error) {
	if !decision.Kind.Standing() {
		return "", nil
	}
	rule, err := store.SourceOf(ctx, decision.ID)
	if err != nil || rule == nil {
		return "", err
	}
	if rule.Kind == triage.NameDecision {
		return rule.PackageShown() + " matched as " + rule.Source, nil
	}
	return rule.PackageShown() + " through " + rule.Source + ": " + strings.Join(rule.PathList(), ", "), nil
}
