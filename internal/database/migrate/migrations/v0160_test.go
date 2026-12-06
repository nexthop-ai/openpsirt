// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations_test

import (
	"slices"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/database/migrate"
	"github.com/nexthop-ai/openpsirt/internal/database/migrate/migrations"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
)

// v0160 is the migration v0.16.0 carries v0.15.0's data across with.
const v0160 = 50

// The v0.16.0 upgrade builds what v0.16.0 declares, over a database v0.15.0
// built and over one it has already run on.
func TestTheV0160UpgradeBuildsItsDeclarations(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0150)
		dbtest.MigrateTo(t, db, v0160)
		declarationsAreBuilt(t, ctx, db, migrations.StatementsV0160(db.Server.Engine))
		unrecordAt(t, db, v0160)
		dbtest.MigrateTo(t, db, v0160)
		declarationsAreBuilt(t, ctx, db, migrations.StatementsV0160(db.Server.Engine))
		leaveAtLatest(t, ctx, db)
	})
}

// A finding v0.15.0 stored with no fix state states unknown after the
// upgrade, one that stated a fix state keeps it, and a code finding, which no
// fix state applies to, keeps none.
func TestTheV0160UpgradeStatesEveryAbsentFixStateAsUnknown(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0150)
		s := seedRowsV0150(t, db)
		lib := s.component("libnl", "3.7", "pkg:deb/debian/libnl@3.7")
		absent := s.finding(lib, "absent")
		empty := s.finding(lib, "empty")
		fixed := s.finding(lib, "fixed")
		code := s.finding(lib, "code")
		s.exec(`UPDATE "finding" SET "kind" = ? WHERE "id" = ?`, "analysis", code)
		s.exec(`UPDATE "finding" SET "fix_state" = ? WHERE "id" = ?`, "", empty)
		s.exec(`UPDATE "finding" SET "fix_state" = ? WHERE "id" = ?`, "fixed", fixed)
		dbtest.MigrateTo(t, db, v0160)
		var states []string
		if err := db.DB.NewRaw(`SELECT COALESCE("fix_state", 'absent') FROM "finding" WHERE "id" IN (?, ?, ?, ?) ORDER BY "id"`,
			absent, empty, fixed, code).Scan(ctx, &states); err != nil {
			t.Fatal(err)
		}
		if want := []string{"unknown", "unknown", "fixed", "absent"}; !slices.Equal(states, want) {
			t.Errorf("after the upgrade the fix states read %v, want %v", states, want)
		}
		leaveAtLatest(t, ctx, db)
	})
}

// A start of the v0.16.0 upgrade that fails part way leaves the schema, the
// rows and the record of the version applied as v0.15.0 left them, on
// PostgreSQL and SQLite, which run the whole upgrade in one transaction. The
// failure is at its last step, after the fix states are written and the
// widened indexes made: the index it makes is named already, on another
// table, and both engines hold an index name once across the database. What
// the migration runner makes before any migration, its lease, is there before
// and after.
func TestAStoppedV0160StartLeavesTheV0150Schema(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		if db.Server.Engine == database.MySQL || db.Server.Engine == database.MariaDB {
			t.Skipf("%s commits each schema statement as it runs", db.Server.Engine)
		}
		ctx := t.Context()
		dbtest.Empty(t, db)
		dbtest.MigrateTo(t, db, v0150)
		s := seedRowsV0150(t, db)
		absent := s.finding(s.component("openssl", "3.0.11", "pkg:deb/debian/openssl@3.0.11"), "o1")
		before := describe(t, ctx, db)
		if _, err := db.ExecContext(ctx, `CREATE INDEX "finding_open_occurrence_idx" ON "component" ("name")`); err != nil {
			t.Fatal(err)
		}
		if err := migrate.UpTo(ctx, db, quiet(), v0160, 0); err == nil {
			t.Fatal("the upgrade ran past an index in the way of its last step")
		}
		if _, err := db.ExecContext(ctx, `DROP INDEX "finding_open_occurrence_idx"`); err != nil {
			t.Fatal(err)
		}
		var version int64
		if err := db.DB.NewRaw(`SELECT MAX("version_id") FROM "`+migrate.VersionTable+`" WHERE "is_applied" = ?`,
			true).Scan(ctx, &version); err != nil {
			t.Fatal(err)
		}
		if version != v0150 {
			t.Errorf("the stopped start left the version at %d, want %d", version, v0150)
		}
		var state string
		if err := db.DB.NewRaw(`SELECT COALESCE("fix_state", 'absent') FROM "finding" WHERE "id" = ?`, absent).
			Scan(ctx, &state); err != nil {
			t.Fatal(err)
		}
		if state != "absent" {
			t.Errorf("the stopped start left the fix state %q, want it absent as v0.15.0 stored it", state)
		}
		if diff := setDiff(before, describe(t, ctx, db)); diff != "" {
			t.Errorf("the stopped start left the schema changed from v0.15.0's:\n%s", diff)
		}
		leaveAtLatest(t, ctx, db)
	})
}
