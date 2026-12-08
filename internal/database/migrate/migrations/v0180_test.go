// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations_test

import (
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/database/migrate/migrations"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
)

// v0180 is the migration v0.18.0 carries v0.17.x's data across with.
const v0180 = 52

// The v0.18.0 upgrade builds what v0.18.0 declares, over a database v0.17.x
// built and over one it has already run on.
func TestTheV0180UpgradeBuildsItsDeclarations(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0170)
		dbtest.MigrateTo(t, db, v0180)
		declarationsAreBuilt(t, ctx, db, migrations.StatementsV0180(db.Server.Engine))
		unrecordAt(t, db, v0180)
		dbtest.MigrateTo(t, db, v0180)
		declarationsAreBuilt(t, ctx, db, migrations.StatementsV0180(db.Server.Engine))
		leaveAtLatest(t, ctx, db)
	})
}

// A product v0.17.x stored names no package as its own: nothing it held said
// which packages were built here.
func TestTheV0180UpgradeNamesNoOwnPackageOnAnEarlierProduct(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0170)
		seedRowsV0150(t, db)
		dbtest.MigrateTo(t, db, v0180)
		var products []struct {
			OwnPackages *string `bun:"own_packages"`
		}
		if err := db.DB.NewRaw(`SELECT "own_packages" FROM "product"`).Scan(ctx, &products); err != nil {
			t.Fatal(err)
		}
		if len(products) != 1 || products[0].OwnPackages != nil {
			t.Errorf("a product v0.17.x stored reads as %+v, want one naming no own package", products)
		}
		leaveAtLatest(t, ctx, db)
	})
}
