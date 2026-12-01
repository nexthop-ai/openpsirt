// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

import (
	"context"

	"github.com/uptrace/bun"
)

// findingV0160 is v0.16.0's declaration of the finding table, and the indexes
// it makes.
//
// v0.14.0's, with the group index holding the deadline, last, so it holds
// every column deadline compliance groups a build's findings by, and
// PostgreSQL answers the rate from the index alone. On a production
// deployment of 8 million findings in 22 builds the table is 8.5 GB beside a
// 219 MB group index, and reading the table from disk is 28 s of the rate's
// 49.4 s (design-docs/analytics-measurements.md § Deadline compliance).
//
// Widened rather than made beside it, for the reason v0.14.0 widened it: a
// second index leading with the build is one the planners weigh for every
// read of a build.
func findingV0160(t *columnTypes) []string {
	return withIndex(findingV0140(t), "finding_group_idx",
		`CREATE INDEX "finding_group_idx" ON "finding" ("build_id", "closed_at", "visibility", "kind", "vulnerability_id", "component_id", "urgency", "urgency_exploited", "urgency_incident", "opened_at", "closed_because", "assigned_to", "opened_run_id", "due_at")`)
}

// findingIndexesV0160 makes the group index again, holding the deadline.
func findingIndexesV0160(ctx context.Context, tx bun.Tx) error {
	u, err := upgraderIn(ctx, tx)
	if err != nil {
		return err
	}
	return u.index(findingV0160(u.t), "finding", "finding_group_idx")
}
