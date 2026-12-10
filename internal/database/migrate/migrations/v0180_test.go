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
		seedRowsV0160(t, db)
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

// A start that stopped between the graph node's two columns, as MySQL and
// MariaDB leave one by committing each statement, finishes on the next.
func TestAV0180StartStoppedBetweenTheNodeColumnsFinishes(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0170)
		dbtest.MigrateTo(t, db, v0180)
		unrecordAt(t, db, v0180)
		if _, err := db.ExecContext(ctx, `ALTER TABLE "graph_node" DROP COLUMN "apt_suite"`); err != nil {
			t.Fatal(err)
		}
		dbtest.MigrateTo(t, db, v0180)
		declarationsAreBuilt(t, ctx, db, migrations.StatementsV0180(db.Server.Engine))
		leaveAtLatest(t, ctx, db)
	})
}

// A node v0.17.x stored states no apt repository: nothing it held said where a
// package came from.
func TestTheV0180UpgradeStatesNoAptRepositoryOnAnEarlierNode(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0170)
		s := seedRowsV0160(t, db)
		component := s.component("containerd.io", "1.7.27-1", "pkg:deb/docker/containerd.io@1.7.27-1")
		s.exec(`INSERT INTO "scan" ("build_id", "content_hash", "built_at", "received_at", "parser_version",
			"status") VALUES (?, ?, ?, ?, ?, ?)`, s.build, "0123", s.at, s.at, "1", "applied")
		scan := s.id(`SELECT MAX("id") FROM "scan"`)
		s.exec(`INSERT INTO "graph_node" ("build_id", "component_id", "is_root", "opened_scan_id")
			VALUES (?, ?, ?, ?)`, s.build, component, false, scan)
		dbtest.MigrateTo(t, db, v0180)
		var nodes []struct {
			Repository *string `bun:"apt_repository"`
			Suite      *string `bun:"apt_suite"`
		}
		if err := db.DB.NewRaw(`SELECT "apt_repository", "apt_suite" FROM "graph_node"`).Scan(ctx, &nodes); err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 1 || nodes[0].Repository != nil || nodes[0].Suite != nil {
			t.Errorf("a node v0.17.x stored reads as %+v, want one stating no apt repository", nodes)
		}
		leaveAtLatest(t, ctx, db)
	})
}

// A finding v0.17.x stored names no package to take: no fix it held was a
// package's.
func TestTheV0180UpgradeNamesNoPackageToTakeOnAnEarlierFinding(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0170)
		s := seedRowsV0160(t, db)
		s.finding(s.component("urllib3", "2.0.7", "pkg:pypi/urllib3@2.0.7"), "a")
		dbtest.MigrateTo(t, db, v0180)
		var findings []struct {
			Package *string `bun:"fixed_package"`
		}
		if err := db.DB.NewRaw(`SELECT "fixed_package" FROM "finding"`).Scan(ctx, &findings); err != nil {
			t.Fatal(err)
		}
		if len(findings) != 1 || findings[0].Package != nil {
			t.Errorf("a finding v0.17.x stored reads as %+v, want one naming no package", findings)
		}
		leaveAtLatest(t, ctx, db)
	})
}
