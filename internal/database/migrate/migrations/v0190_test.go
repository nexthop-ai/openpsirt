// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations_test

import (
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/database/migrate/migrations"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
)

// v0190 is the migration v0.19.0 carries v0.18.x's data across with.
const v0190 = 53

// The v0.19.0 upgrade builds what v0.19.0 declares, over a database v0.18.x
// built and over one it has already run on.
func TestTheV0190UpgradeBuildsItsDeclarations(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0180)
		dbtest.MigrateTo(t, db, v0190)
		declarationsAreBuilt(t, ctx, db, migrations.StatementsV0190(db.Server.Engine))
		unrecordAt(t, db, v0190)
		dbtest.MigrateTo(t, db, v0190)
		declarationsAreBuilt(t, ctx, db, migrations.StatementsV0190(db.Server.Engine))
		leaveAtLatest(t, ctx, db)
	})
}

// A start that stopped after the finding's column and before the correction's,
// as MySQL and MariaDB leave one by committing each statement, finishes on the
// next.
func TestAV0190StartStoppedBetweenTheTablesFinishes(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0180)
		dbtest.MigrateTo(t, db, v0190)
		unrecordAt(t, db, v0190)
		if _, err := db.ExecContext(ctx, `ALTER TABLE "source_correction" DROP COLUMN "kind"`); err != nil {
			t.Fatal(err)
		}
		dbtest.MigrateTo(t, db, v0190)
		declarationsAreBuilt(t, ctx, db, migrations.StatementsV0190(db.Server.Engine))
		leaveAtLatest(t, ctx, db)
	})
}

// A finding v0.18.x stored was matched under its component's own name, and a
// correction it stored is by source paths.
func TestTheV0190UpgradeKeepsWhatEarlierRowsMean(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0180)
		s := seedRowsV0160(t, db)
		s.finding(s.component("curl", "8.0.0", "pkg:generic/curl@8.0.0"), "a")
		person := s.id(`SELECT MAX("id") FROM "person"`)
		s.exec(`INSERT INTO "decision" ("kind", "proposed_by", "proposed_at", "outcome") VALUES (?, ?, ?, ?)`,
			"source", person, s.at, "mismatched")
		s.exec(`INSERT INTO "source_correction" ("decision_id", "product_id", "package_name", "source_name",
			"source_paths") SELECT MAX("d"."id"), MAX("p"."id"), ?, ?, ? FROM "decision" AS "d", "product" AS "p"`,
			"linux-perf", "linux", "tools/perf")
		dbtest.MigrateTo(t, db, v0190)
		var findings []struct {
			Names *string `bun:"matched_names"`
		}
		if err := db.DB.NewRaw(`SELECT "matched_names" FROM "finding"`).Scan(ctx, &findings); err != nil {
			t.Fatal(err)
		}
		if len(findings) != 1 || findings[0].Names != nil {
			t.Errorf("an earlier finding reads as %+v, want one naming no other name", findings)
		}
		var kinds []string
		if err := db.DB.NewRaw(`SELECT "kind" FROM "source_correction"`).Scan(ctx, &kinds); err != nil {
			t.Fatal(err)
		}
		if len(kinds) != 1 || kinds[0] != "source" {
			t.Errorf("an earlier correction is by %v, want source", kinds)
		}
		leaveAtLatest(t, ctx, db)
	})
}
