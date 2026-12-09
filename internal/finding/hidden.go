// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"fmt"
	"slices"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/rating"
)

// Hidden counts what the line keeps out of a list, so that the list can say so
// rather than showing a smaller number with nothing explaining it.
//
// Counted through the rest of the filter, because "hidden by the line" has to
// mean hidden from *this* list — a number counted against everything would say
// six thousand on a page showing fifty.
func (s *Store) Hidden(ctx context.Context, subject access.Subject, scope Scope,
	filter Filter) (int, error) {

	if !filter.MinimumSeverity.Hides() || filter.BelowMinimumSeverity {
		return 0, nil
	}
	// The same query, with the line inverted rather than removed.
	below := filter
	below.MinimumSeverity = MinimumSeverity{}
	productID, visible, buildIDs, err := s.inScope(ctx, subject, scope, &below)
	if err != nil {
		return 0, err
	}
	if len(buildIDs) == 0 {
		return 0, nil
	}
	if err := s.prepare(ctx, &below, []int64{productID}, false); err != nil {
		return 0, err
	}
	rows := rowsOn(s.db, buildIDs, visible, filter.OpenOn)
	if words := filter.MinimumSeverity.admits(); len(words) > 0 {
		// The line's own condition, negated: no exploitation signal at
		// all, and rated beneath the line. Both read the way
		// MinimumSeverity.narrow reads them, including the threshold that covers
		// both bands.
		rows = rows.Where(`"f"."urgency" < ?`, int64(exploiting)).
			Where(`"f"."vulnerability_id" IN (?)`,
				rows.NewSelect().TableExpr(`"vulnerability" AS "v"`).
					Join(rating.Here, productID).
					Column("v.id").
					Where(rating.BandExpr+" NOT IN (?)", bun.List(words)))
	}
	// Grouped the way the list groups, in the same two levels: the issue and
	// the component first, then the fold.
	n, err := s.countGroups(ctx,
		below.folded(s.db, rows, issueAndComponent).GroupExpr(GroupedOn))
	if err != nil {
		return 0, fmt.Errorf("count what the line keeps out: %w", err)
	}
	return n, nil
}

// AtPackage counts what a list leaves out as counted at the package that
// installed it (REQ-31), so that the list can say so beside what the line
// keeps out.
//
// Counted through the rest of the filter, as Hidden is. A list asking for the
// fix state by name leaves none of them out.
func (s *Store) AtPackage(ctx context.Context, subject access.Subject, scope Scope,
	filter Filter) (int, error) {

	if slices.Contains(filter.fixStates(), FixAtPackage) {
		return 0, nil
	}
	apart := filter
	apart.atPackageOnly = true
	productID, visible, buildIDs, err := s.inScope(ctx, subject, scope, &apart)
	if err != nil {
		return 0, err
	}
	if len(buildIDs) == 0 {
		return 0, nil
	}
	if err := s.prepare(ctx, &apart, []int64{productID}, false); err != nil {
		return 0, err
	}
	n, err := s.countGroups(ctx, apart.folded(s.db, rowsOn(s.db, buildIDs, visible, filter.OpenOn),
		issueAndComponent).GroupExpr(GroupedOn))
	if err != nil {
		return 0, fmt.Errorf("count what is counted at its package: %w", err)
	}
	return n, nil
}

// AtPackageAnywhere is AtPackage for the list across products: what it leaves
// out as counted at the package that installed it, counted through the rest
// of the filter as the list's own total is.
func (s *Store) AtPackageAnywhere(ctx context.Context, subject access.Subject, filter Filter) (int, error) {
	if slices.Contains(filter.fixStates(), FixAtPackage) {
		return 0, nil
	}
	filter.atPackageOnly = true
	_, n, err := s.Anywhere(ctx, subject, 1, 0, filter)
	return n, err
}
