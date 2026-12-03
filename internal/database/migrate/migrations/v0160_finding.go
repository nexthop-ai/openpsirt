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
// The baseline's, with the group index holding the deadline, so it holds
// every column deadline compliance groups a build's findings by, and
// PostgreSQL answers the rate from the index alone: for 7.9 million findings
// in 22 builds, 66,445 buffers of the index against 263,188 of the table
// (design-docs/analytics-measurements.md § Deadline compliance).
//
// The group index holds the fix state and the day a fix became available
// after the deadline, so the burndown and the open count read their moments
// from the index alone (design-docs/analytics-measurements.md § A
// twenty-two build estate).
//
// Widened rather than made beside it, for the reason the baseline widens it: a
// second index leading with the build is one the planners weigh for every
// read of a build.
//
// The occurrence index holds the visibility and the component after the row,
// so the effort report reads the findings at each decided occurrence from the
// index alone, and the columns after the row leave one build's rows after a
// given row a single range (design-docs/analytics-measurements.md § A twenty-two build estate).
//
// It also makes an index on the occurrence identity, the issue and when the
// finding closed. On PostgreSQL and SQLite a read from a decision's
// occurrences reaches the open findings at each by the three together: a
// kernel's occurrence identity holds every issue in every build, open and
// closed, and through the occurrence index each open finding is read beside
// every closed one of its issue and identity. 2.28 s against 0.78 s for the
// builds a decision of 4,500 occurrences covers, with 2,009,480 findings, on
// PostgreSQL (design-docs/findings-measurements.md § A kernel's history).
//
// Made beside the occurrence index rather than by widening it, because a
// statement naming the occurrence, the issue, the build, the kind and the row
// to follow reads one range of that index; with the closing time between the
// issue and the build, each term is the occurrence's whole history.
func findingV0160(t *columnTypes) []string {
	declared := withIndex(findingBaseline(t), "finding_group_idx",
		`CREATE INDEX "finding_group_idx" ON "finding" ("build_id", "closed_at", "visibility", "kind", "vulnerability_id", "component_id", "urgency", "urgency_exploited", "urgency_incident", "opened_at", "closed_because", "assigned_to", "opened_run_id", "due_at", "fix_state", "fixed_at")`)
	declared = withIndex(declared, "finding_occurrence_idx",
		`CREATE INDEX "finding_occurrence_idx" ON "finding" ("occurrence_identity", "vulnerability_id", "build_id", "kind", "id", "visibility", "component_id")`)
	return append(declared,
		`CREATE INDEX "finding_open_occurrence_idx" ON "finding" ("occurrence_identity", "vulnerability_id", "closed_at")`)
}

// findingIndexesV0160 makes the group index and the occurrence index again,
// each holding more columns.
func findingIndexesV0160(ctx context.Context, tx bun.Tx) error {
	u, err := upgraderIn(ctx, tx)
	if err != nil {
		return err
	}
	for _, name := range []string{"finding_group_idx", "finding_occurrence_idx"} {
		if err := u.index(findingV0160(u.t), "finding", name); err != nil {
			return err
		}
	}
	return nil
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
