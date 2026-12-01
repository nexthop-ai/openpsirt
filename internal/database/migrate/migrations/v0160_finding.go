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
// PostgreSQL answers the rate from the index alone: for 7.9 million findings
// in 22 builds, 66,445 buffers of the index against 263,188 of the table
// (design-docs/analytics-measurements.md § Deadline compliance).
//
// Widened rather than made beside it, for the reason v0.14.0 widened it: a
// second index leading with the build is one the planners weigh for every
// read of a build.
//
// It also makes an index on the occurrence identity, the issue and when the
// finding closed. A read from a decision's occurrences reaches the open
// findings at each by the three together: a kernel's occurrence identity holds
// every issue in every build, open and closed, and through the occurrence
// index each open finding is read beside every closed one of its issue and
// identity. 4.7 s against 0.89 s for the builds a decision of 4,500 occurrences
// covers, with 2,009,480 findings and 308 at each of its occurrences, on
// PostgreSQL (design-docs/findings-measurements.md § A kernel's history).
//
// Made beside the occurrence index rather than by widening it, because a
// statement naming the occurrence, the issue, the build, the kind and the row
// to follow reads one range of that index; with the closing time between the
// issue and the build, each term is the occurrence's whole history.
func findingV0160(t *columnTypes) []string {
	return append(withIndex(findingV0140(t), "finding_group_idx",
		`CREATE INDEX "finding_group_idx" ON "finding" ("build_id", "closed_at", "visibility", "kind", "vulnerability_id", "component_id", "urgency", "urgency_exploited", "urgency_incident", "opened_at", "closed_because", "assigned_to", "opened_run_id", "due_at")`),
		`CREATE INDEX "finding_open_occurrence_idx" ON "finding" ("occurrence_identity", "vulnerability_id", "closed_at")`)
}

// findingIndexesV0160 makes the group index again, holding the deadline.
func findingIndexesV0160(ctx context.Context, tx bun.Tx) error {
	u, err := upgraderIn(ctx, tx)
	if err != nil {
		return err
	}
	return u.index(findingV0160(u.t), "finding", "finding_group_idx")
}

// findingOpenOccurrenceV0160 makes the index on the occurrence identity, the
// issue and when the finding closed.
func findingOpenOccurrenceV0160(ctx context.Context, tx bun.Tx) error {
	u, err := upgraderIn(ctx, tx)
	if err != nil {
		return err
	}
	return u.index(findingV0160(u.t), "finding", "finding_open_occurrence_idx")
}
