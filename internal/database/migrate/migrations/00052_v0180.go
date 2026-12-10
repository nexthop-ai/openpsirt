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
	goose.AddMigrationNoTxContext(upV0180, nil)
}

// The v0.17.x releases' schema changed into v0.18.0's.
//
// Run in one transaction of its own, the way migration 51 is.
func upV0180(ctx context.Context, sqldb *sql.DB) error {
	return releaseUpgrade(ctx, sqldb, 52, upgradeV0180)
}

// upgradeV0180 changes the schema v0.17.x built into v0.18.0's.
//
// The v0180 files beside this one hold v0.18.0's declaration of every table
// this changes.
//
//   - A product names the package identifier prefixes of its own operating
//     system packages.
//   - A graph node holds the apt repository its build stated a Debian package
//     was installed from.
//   - A finding names the package whose newer version is its fix to take.
func upgradeV0180(ctx context.Context, tx bun.Tx) error {
	for _, step := range []func(context.Context, bun.Tx) error{
		productOwnPackagesV0180,
		graphNodeAptV0180,
		findingFixedPackageV0180,
	} {
		if err := step(ctx, tx); err != nil {
			return err
		}
	}
	return nil
}
