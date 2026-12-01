// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package database_test

import (
	"strings"
	"testing"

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
