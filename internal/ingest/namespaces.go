// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// PackageNamespace is one namespace of operating system packages a build
// holds, as the package identifier prefix naming it, and how many of the
// build's components sit in it.
type PackageNamespace struct {
	Prefix     string
	Components int
}

// PackageNamespaces is the namespaces of operating system packages in a
// product's most recent build: the build whose applied scan arrived last.
// None where no scan of the product was applied.
//
// Grouped from each component's package identifier, as the build stated it,
// rather than in the query: reading a type and a namespace out of an
// identifier is string work every engine spells differently. A package with no
// namespace has no prefix short of its own name, and is left out.
func (s *Store) PackageNamespaces(ctx context.Context, subject access.Subject,
	productID int64) ([]PackageNamespace, error) {

	// The build's shape, which a grant of single cases does not reach.
	if !subject.Sees(productID) {
		return nil, access.Denied(fmt.Sprintf("read the packages of product %d", productID))
	}
	var latest []int64
	if err := Applied(s.db.NewSelect().
		TableExpr(`"scan" AS "sc"`).
		Join(`JOIN "build" AS "b" ON "b"."id" = "sc"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "bt" ON "bt"."id" = "b"."branch_or_tag_id"`).
		ColumnExpr(`"sc"."build_id"`).
		Where(`"bt"."product_id" = ?`, productID), "sc").
		OrderExpr(`"sc"."received_at" DESC, "sc"."id" DESC`).
		Limit(1).
		Scan(ctx, &latest); err != nil {
		return nil, fmt.Errorf("read this product's most recent build: %w", err)
	}
	if len(latest) == 0 {
		return []PackageNamespace{}, nil
	}
	var purls []string
	if err := s.db.NewSelect().
		TableExpr(`"graph_node" AS "n"`).
		Join(`JOIN "component" AS "c" ON "c"."id" = "n"."component_id"`).
		ColumnExpr(`COALESCE("n"."purl", "c"."purl")`).
		Where(`"n"."build_id" = ?`, latest[0]).
		Where(`"n"."closed_scan_id" IS NULL`).
		Where(`"n"."is_root" = ?`, false).
		Where(`COALESCE("n"."purl", "c"."purl") IS NOT NULL`).
		Scan(ctx, &purls); err != nil {
		return nil, fmt.Errorf("read the packages of this product's most recent build: %w", err)
	}
	return namespacesOf(purls), nil
}

// namespacesOf groups package identifiers by the namespace of operating
// system packages each sits in, in the order of the prefixes.
func namespacesOf(purls []string) []PackageNamespace {
	counted := map[string]int{}
	for _, purl := range purls {
		parts := graph.PartsOfPurl(purl)
		kind := strings.ToLower(parts.Type)
		if !slices.Contains(finding.OSPackageTypes(), kind) || parts.Namespace == "" {
			continue
		}
		counted["pkg:"+kind+"/"+strings.ToLower(parts.Namespace)+"/"]++
	}
	out := make([]PackageNamespace, 0, len(counted))
	for prefix, n := range counted {
		out = append(out, PackageNamespace{Prefix: prefix, Components: n})
	}
	slices.SortFunc(out, func(a, b PackageNamespace) int { return cmp.Compare(a.Prefix, b.Prefix) })
	return out
}
