// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations_test

import (
	"slices"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/database"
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
		s := seedRowsV0130(t, db)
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
