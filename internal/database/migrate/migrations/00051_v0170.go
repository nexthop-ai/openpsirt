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
	goose.AddMigrationNoTxContext(upV0170, nil)
}

// The v0.16.x releases' schema changed into v0.17.0's.
//
// Run in one transaction of its own, the way migration 50 is.
func upV0170(ctx context.Context, sqldb *sql.DB) error {
	return releaseUpgrade(ctx, sqldb, 51, upgradeV0170)
}

// upgradeV0170 changes the schema v0.16.x built into v0.17.0's.
//
// The v0170 files beside this one hold v0.17.0's declaration of every table
// this changes.
//
//   - A scan run records the upload it was the first of its build to read,
//     and whether it recorded that.
func upgradeV0170(ctx context.Context, tx bun.Tx) error {
	for _, step := range []func(context.Context, bun.Tx) error{
		scanRunUploadV0170,
	} {
		if err := step(ctx, tx); err != nil {
			return err
		}
	}
	return nil
}
