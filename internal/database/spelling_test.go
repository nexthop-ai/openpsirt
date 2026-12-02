// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package database_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect"

	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
)

func TestAColumnReferenceIsQuotedForWhicheverEngineIsAsked(t *testing.T) {
	// A placeholder cannot bind a column name, so a name reaching a statement
	// is the one thing here that is text rather than a value. The package that
	// owns engine-specific SQL owned no quoting at all, so every caller wrote
	// its identifiers bare and a reserved word or a name from somewhere else
	// would have gone straight through.
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		quoted := string(database.Column(db.DB, "f.opened_run_id"))
		if strings.Count(quoted, ".") != 1 {
			t.Fatalf("a qualified name came back as %q", quoted)
		}
		for _, part := range strings.Split(quoted, ".") {
			if len(part) < 3 || part[0] != part[len(part)-1] {
				t.Errorf("%q is not quoted at both ends", part)
			}
		}
		// And the statement it reaches runs, which is what makes the quoting
		// the engine's own rather than a guess about it.
		var n int
		if err := db.DB.NewSelect().TableExpr(`"finding" AS "f"`).
			ColumnExpr("COUNT(*)").
			Where(quoted+" IS NULL").Scan(t.Context(), &n); err != nil {
			t.Errorf("a quoted column reference did not run: %v", err)
		}

		// A name carrying this engine's own quote character is escaped rather
		// than closed. Which character that is, is the engine's answer: two
		// of the four name the backtick, and both take it beside the standard
		// quote the schema is written in.
		quote := quoted[:1]
		odd := string(database.Column(db.DB, "we"+quote+"ird"))
		if !strings.Contains(odd, quote+quote) {
			t.Errorf("a name holding %s came back as %s, which closes the identifier early",
				quote, odd)
		}
	})
}

func TestAPackageTypeIsTheTextBeforeTheFirstSlash(t *testing.T) {
	// Each engine cuts the text its own way, so each answers the same table.
	// Every arm is reached: a type, a type in capitals, an identifier with no
	// slash, an empty type, text that is no identifier, and none at all.
	cases := []struct{ purl, want string }{
		{"'pkg:deb/debian/curl@8.5.0'", "deb"},
		{"'pkg:golang/github.com/x/net@v0.1.0'", "golang"},
		{"'PKG:PyPI/requests@2.0'", "pypi"},
		{"'pkg:generic'", database.NoPackageType},
		{"'pkg:/curl'", database.NoPackageType},
		{"'curl'", database.NoPackageType},
		{"NULL", database.NoPackageType},
	}
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		for _, c := range cases {
			var got string
			if err := db.DB.NewSelect().
				ColumnExpr(database.PackageType(db.DB, database.Composed(c.purl))).
				Scan(t.Context(), &got); err != nil {
				t.Fatalf("%s: %v", c.purl, err)
			}
			if got != c.want {
				t.Errorf("%s is of type %q, want %q", c.purl, got, c.want)
			}
		}
	})
}

func TestADayNumberCountsWholeDaysSinceTheEpochInUTC(t *testing.T) {
	// Each engine cuts a moment to its day its own way, so each answers the
	// same table. The last moment of a day and the first of the next fall
	// on neighboring numbers.
	cases := []struct {
		moment string
		want   int64
	}{
		{"1970-01-01 00:00:00", 0},
		{"1970-01-02 00:00:00", 1},
		{"2026-03-04 23:59:59", 20516},
		{"2026-03-05 00:00:00", 20517},
	}
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		// PostgreSQL cuts a moment to its day in the session's zone, so it is
		// asked in a zone far from UTC, the moment stated in UTC: a day cut in
		// the session's zone lands on another.
		var on bun.IDB = db.DB
		suffix := ""
		if db.DB.Dialect().Name() == dialect.PG {
			tx, err := db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.ExecContext(t.Context(), `SET LOCAL TIME ZONE 'Pacific/Kiritimati'`); err != nil {
				t.Fatal(err)
			}
			on, suffix = tx, "+00"
		}
		for _, c := range cases {
			moment := database.Composed(database.AsTimestamp(db.DB, "'"+c.moment+suffix+"'"))
			var got int64
			if err := on.NewSelect().ColumnExpr(database.DayNumber(db.DB, moment)).
				Scan(t.Context(), &got); err != nil {
				t.Fatalf("%s: %v", c.moment, err)
			}
			if got != c.want {
				t.Errorf("%s is day %d, want %d", c.moment, got, c.want)
			}
		}
	})
}

func TestAMonthEndsOnTheLastDayOfItsCalendarMonth(t *testing.T) {
	// Each engine finds a month its own way, so each answers the same table:
	// the last and first day of a month, a leap February and a common one,
	// and December into January.
	cases := []struct{ day, want string }{
		{"1970-01-01", "1970-01-31"},
		{"2026-01-31", "2026-01-31"},
		{"2026-02-01", "2026-02-28"},
		{"2026-02-28", "2026-02-28"},
		{"2028-02-28", "2028-02-29"},
		{"2028-02-29", "2028-02-29"},
		{"2028-03-01", "2028-03-31"},
		{"2026-04-15", "2026-04-30"},
		{"2026-12-31", "2026-12-31"},
		{"2027-01-01", "2027-01-31"},
		{"2000-02-10", "2000-02-29"},
		{"2100-02-10", "2100-02-28"},
	}
	number := func(day string) int64 {
		at, err := time.Parse(time.DateOnly, day)
		if err != nil {
			t.Fatal(err)
		}
		return at.Unix() / (24 * 60 * 60)
	}
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		for _, c := range cases {
			var got int64
			day := database.Composed(fmt.Sprintf("(%d)", number(c.day)))
			if err := db.DB.NewSelect().ColumnExpr(database.MonthEnd(db.DB, day)).
				Scan(t.Context(), &got); err != nil {
				t.Fatalf("%s: %v", c.day, err)
			}
			if want := number(c.want); got != want {
				t.Errorf("%s ends its month on day %d, want %d (%s)", c.day, got, want, c.want)
			}
		}
	})
}

func TestAPeriodEndsOnTheLastDayOrAWholeNumberOfPeriodsBeforeIt(t *testing.T) {
	// Weeks ending on day 20 end on 20, 13, 6: day 14 is in the week ending
	// 20, day 13 ends its own, and a day of one is its own period.
	cases := []struct {
		day    int64
		length int
		want   int64
	}{
		{20, 7, 20},
		{14, 7, 20},
		{13, 7, 13},
		{7, 7, 13},
		{6, 7, 6},
		{17, 1, 17},
	}
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		for _, c := range cases {
			var got int64
			day := database.Composed(fmt.Sprintf("(%d)", c.day))
			if err := db.DB.NewSelect().ColumnExpr(database.PeriodEnd(day, 20, c.length)).
				Scan(t.Context(), &got); err != nil {
				t.Fatalf("day %d: %v", c.day, err)
			}
			if got != c.want {
				t.Errorf("day %d in periods of %d ends on %d, want %d", c.day, c.length, got, c.want)
			}
		}
	})
}
