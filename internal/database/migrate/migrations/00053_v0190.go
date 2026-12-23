// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

import (
	"context"
	"database/sql"

	"github.com/pressly/goose/v3"
	"github.com/uptrace/bun"
)

func init() {
	goose.AddMigrationNoTxContext(upV0190, nil)
}

// The v0.18.x releases' schema changed into v0.19.0's.
//
// Run in one transaction of its own, the way migration 52 is.
func upV0190(ctx context.Context, sqldb *sql.DB) error {
	return releaseUpgrade(ctx, sqldb, 53, upgradeV0190)
}

// upgradeV0190 changes the schema v0.18.x built into v0.19.0's.
//
// The v0190 files beside this one hold v0.19.0's declaration of every table
// this changes.
//
//   - A finding names the other names of its component's product it was
//     matched under.
//   - A standing correction says whether it answers by source paths or by
//     name.
//   - A graph node holds who the build stated supplied the component and the
//     license it stated, and the component row no longer does.
func upgradeV0190(ctx context.Context, tx bun.Tx) error {
	for _, step := range []func(context.Context, bun.Tx) error{
		findingMatchedNamesV0190,
		correctionKindV0190,
		nodeLabelsV0190,
	} {
		if err := step(ctx, tx); err != nil {
			return err
		}
	}
	return nil
}
