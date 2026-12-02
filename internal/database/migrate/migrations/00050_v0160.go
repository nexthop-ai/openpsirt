// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/pressly/goose/v3"
	"github.com/uptrace/bun"
)

func init() {
	goose.AddMigrationNoTxContext(upV0160, nil)
}

// The v0.15.0 release's schema changed into v0.16.0's.
//
// Run in one transaction of its own, the way migration 49 is.
func upV0160(ctx context.Context, sqldb *sql.DB) error {
	return releaseUpgrade(ctx, sqldb, 50, upgradeV0160)
}

// upgradeV0160 changes the schema and rows v0.15.0 stored into v0.16.0's.
//
//   - A finding whose fix state is absent states unknown, a code finding
//     excepted.
//   - The finding group index holds the deadline, the fix state and the fix
//     date; the occurrence index holds the visibility and the component.
//   - Findings are indexed on their occurrence identity, issue and closing
//     time together.
//
// The v0160 files beside this one hold v0.16.0's declaration of every table
// this changes.
func upgradeV0160(ctx context.Context, tx bun.Tx) error {
	for _, step := range []func(context.Context, bun.Tx) error{
		fixStateStatedV0160,
		findingIndexesV0160,
		findingOpenOccurrenceV0160,
	} {
		if err := step(ctx, tx); err != nil {
			return err
		}
	}
	return nil
}

// fixStateStatedV0160 writes unknown where a finding holds no fix state. A
// flaw recorded here stored none, which no filter of the fix state matches. A
// code finding keeps none: what upstream did does not apply to it.
func fixStateStatedV0160(ctx context.Context, tx bun.Tx) error {
	if _, err := tx.NewUpdate().Table("finding").
		Set(`"fix_state" = ?`, "unknown").
		Where(`("fix_state" IS NULL OR "fix_state" = ?) AND "kind" <> ?`, "", "analysis").
		Exec(ctx); err != nil {
		return fmt.Errorf("state an absent fix state as unknown: %w", err)
	}
	return nil
}
