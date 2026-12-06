// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations_test

import (
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/database/migrate"
	"github.com/nexthop-ai/openpsirt/internal/database/migrate/migrations"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
)

// v0170 is the migration v0.17.0 carries v0.16.x's data across with.
const v0170 = 51

// The v0.17.0 upgrade builds what v0.17.0 declares, over a database v0.16.x
// built and over one it has already run on.
func TestTheV0170UpgradeBuildsItsDeclarations(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0160)
		dbtest.MigrateTo(t, db, v0170)
		declarationsAreBuilt(t, ctx, db, migrations.StatementsV0170(db.Server.Engine))
		unrecordAt(t, db, v0170)
		dbtest.MigrateTo(t, db, v0170)
		declarationsAreBuilt(t, ctx, db, migrations.StatementsV0170(db.Server.Engine))
		leaveAtLatest(t, ctx, db)
	})
}

// A run v0.16.x stored names no upload and reads as not having recorded one:
// nothing it held says which upload it read.
func TestTheV0170UpgradeNamesNoUploadOnAnEarlierRun(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0160)
		s := seedRowsV0140(t, db)
		s.exec(`INSERT INTO "scan_run" ("build_id", "scanner", "ran_here", "started_at") VALUES (?, ?, ?, ?)`,
			s.build, "grype", true, s.at)
		dbtest.MigrateTo(t, db, v0170)
		var runs []struct {
			ScanID   *int64 `bun:"scan_id"`
			Recorded bool   `bun:"upload_recorded"`
		}
		if err := db.DB.NewRaw(`SELECT "scan_id", "upload_recorded" FROM "scan_run"`).Scan(ctx, &runs); err != nil {
			t.Fatal(err)
		}
		if len(runs) != 1 || runs[0].ScanID != nil || runs[0].Recorded {
			t.Errorf("a run v0.16.x stored reads as %+v, want no upload and none recorded", runs)
		}
		leaveAtLatest(t, ctx, db)
	})
}

// A start of the v0.17.0 upgrade that fails part way leaves the schema and
// the record of the version applied as v0.16.x left them, on PostgreSQL and
// SQLite, which run the whole upgrade in one transaction. The failure is at
// its index, whose name another table already holds.
func TestAStoppedV0170StartLeavesTheV0160Schema(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		if db.Server.Engine == database.MySQL || db.Server.Engine == database.MariaDB {
			t.Skipf("%s commits each schema statement as it runs", db.Server.Engine)
		}
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0160)
		before := describe(t, ctx, db)
		if _, err := db.ExecContext(ctx, `CREATE INDEX "scan_run_scan_idx" ON "component" ("name")`); err != nil {
			t.Fatal(err)
		}
		if err := migrate.UpTo(ctx, db, quiet(), v0170, 0); err == nil {
			t.Fatal("the upgrade ran past an index in the way of its last step")
		}
		if _, err := db.ExecContext(ctx, `DROP INDEX "scan_run_scan_idx"`); err != nil {
			t.Fatal(err)
		}
		var version int64
		if err := db.DB.NewRaw(`SELECT MAX("version_id") FROM "`+migrate.VersionTable+`" WHERE "is_applied" = ?`,
			true).Scan(ctx, &version); err != nil {
			t.Fatal(err)
		}
		if version != v0160 {
			t.Errorf("the stopped start left the version at %d, want %d", version, v0160)
		}
		if diff := setDiff(before, describe(t, ctx, db)); diff != "" {
			t.Errorf("the stopped start left the schema changed from v0.16.x's:\n%s", diff)
		}
		leaveAtLatest(t, ctx, db)
	})
}
