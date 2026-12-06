// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analysis

import (
	"context"
	"fmt"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
)

// Named is one code finding as a list behind a count names it, by one of its
// findings: the rule, where the code sits, and the build it was found on.
type Named struct {
	ID          int64  `bun:"id"`
	Occurrence  string `bun:"occurrence_identity"`
	Product     string `bun:"product"`
	BranchOrTag string `bun:"branch_or_tag"`
	Variant     string `bun:"variant"`
	Rule        string `bun:"rule"`
	Path        string `bun:"path"`
	Line        *int   `bun:"start_line"`
	Component   string `bun:"component"`
	Version     string `bun:"component_version"`
	Placed      int    `bun:"on_build"`
}

// NameCodeFindings is the findings given, by identifier, as a list names
// them, of those the subject reads in the scope. Refused as the trend is, and
// a finding the subject does not read is left out, so naming a list is never
// wider than the count it opens.
func NameCodeFindings(ctx context.Context, db bun.IDB, subject access.Subject, scope Scope,
	ids []int64) (map[int64]Named, error) {
	// A release line reads every branch and tag of its product.
	scope.BranchOrTagID = nil
	scope, visible, err := scope.authorized(ctx, db, subject, "name the code findings")
	if err != nil {
		return nil, err
	}
	out := map[int64]Named{}
	if len(ids) == 0 {
		return out, nil
	}
	kinds, kindArgs := kind.SecurityTestingStatistics.Where(`"f"."kind"`)
	readable, readableArgs := scope.readable(subject, visible)
	products, productArgs := scope.productIn(`"bt"."product_id"`)
	var rows []Named
	if err := db.NewSelect().TableExpr(`"finding" AS "f"`).
		Join(`JOIN "build" AS "t" ON "t"."id" = "f"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "bt" ON "bt"."id" = "t"."branch_or_tag_id"`).
		Join(`JOIN "variant" AS "va" ON "va"."id" = "t"."variant_id"`).
		Join(`JOIN "product" AS "p" ON "p"."id" = "bt"."product_id"`).
		Join(`JOIN "vulnerability" AS "vu" ON "vu"."id" = "f"."vulnerability_id"`).
		Join(`JOIN "component" AS "co" ON "co"."id" = "f"."component_id"`).
		Join(`LEFT JOIN "analysis_result" AS "ar" ON "ar"."finding_id" = "f"."id"`).
		ColumnExpr(`"f"."id", "f"."occurrence_identity", "p"."name" AS "product"`).
		ColumnExpr(`"bt"."name" AS "branch_or_tag", "va"."name" AS "variant", "vu"."identifier" AS "rule"`).
		ColumnExpr(`COALESCE("ar"."path", '') AS "path", "ar"."start_line"`).
		ColumnExpr(placedOn, true).
		Where(kinds, kindArgs...).
		Where(readable, readableArgs...).
		Where(products, productArgs...).
		Where(`"f"."id" IN (?)`, bun.List(ids)).
		Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("name the code findings counted: %w", err)
	}
	for _, r := range rows {
		out[r.ID] = r
	}
	return out, nil
}
