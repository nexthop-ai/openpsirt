// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// Package distrotest writes a scanner database holding a few distribution
// records, for tests in any package.
package distrotest

import (
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	_ "modernc.org/sqlite" // the scanner's database is a SQLite file
)

// Entry is one entry of a distribution's record: what it says of one package
// in one release, under one name of an issue.
type Entry struct {
	Issue string
	// Distribution, Major and Minor are the release as the database names it:
	// "debian", "13"; "ubuntu", "24", "4".
	Distribution, Major, Minor string
	// Ecosystem and Package are the package the entry is kept against: "deb"
	// and a source package's name.
	Ecosystem, Package string
	// Affected is whether the entry states the package affected; otherwise it
	// states it not affected.
	Affected bool
	// Ranges is the entry as the database encodes it.
	Ranges string
}

// Database is what a scanner database written for a test holds.
type Database struct {
	// Model is the schema the database states; zero writes the one read.
	Model int
	// Aliases names a distribution another's records answer for, such as
	// "rocky" for "rhel".
	Aliases map[string]string
	Entries []Entry
}

// statements is the part of the scanner's schema a distribution's record is
// read from.
var statements = []string{
	`CREATE TABLE "db_metadata" ("build_timestamp" TEXT, "model" INTEGER, "revision" INTEGER, "addition" INTEGER)`,
	`CREATE TABLE "vulnerability_handles" ("id" INTEGER PRIMARY KEY, "name" TEXT, "status" TEXT,
		"published_date" TEXT, "modified_date" TEXT, "withdrawn_date" TEXT, "provider_id" TEXT, "blob_id" INTEGER)`,
	`CREATE INDEX "idx_vuln_provider_id" ON "vulnerability_handles" ("name" COLLATE NOCASE, "provider_id" COLLATE NOCASE)`,
	`CREATE TABLE "operating_systems" ("id" INTEGER PRIMARY KEY, "name" TEXT, "release_id" TEXT,
		"major_version" TEXT, "minor_version" TEXT, "label_version" TEXT, "codename" TEXT, "channel" TEXT,
		"eol_date" TEXT, "eoas_date" TEXT)`,
	`CREATE TABLE "operating_system_specifier_overrides" ("alias" TEXT, "version" TEXT, "version_pattern" TEXT,
		"codename" TEXT, "channel" TEXT, "replacement" TEXT, "replacement_major_version" TEXT,
		"replacement_minor_version" TEXT, "replacement_label_version" TEXT, "replacement_channel" TEXT,
		"rolling" NUMERIC, "applicable_client_db_schemas" TEXT)`,
	`CREATE TABLE "packages" ("id" INTEGER PRIMARY KEY, "ecosystem" TEXT, "name" TEXT)`,
	`CREATE TABLE "blobs" ("id" INTEGER PRIMARY KEY, "value" TEXT)`,
	`CREATE TABLE "affected_package_handles" ("id" INTEGER PRIMARY KEY, "vulnerability_id" INTEGER,
		"operating_system_id" INTEGER, "package_id" INTEGER, "blob_id" INTEGER)`,
	`CREATE TABLE "unaffected_package_handles" ("id" INTEGER PRIMARY KEY, "vulnerability_id" INTEGER,
		"operating_system_id" INTEGER, "package_id" INTEGER, "blob_id" INTEGER)`,
}

// Write writes the database where a scanner keeping its data in dir keeps
// it, and returns dir.
func (d Database) Write(t testing.TB, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "6", "vulnerability.db")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path}).String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	// One transaction, so the file is synced once rather than per row.
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) int64 {
		t.Helper()
		result, err := tx.ExecContext(t.Context(), query, args...)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	for _, statement := range statements {
		exec(statement)
	}
	model := d.Model
	if model == 0 {
		model = 6
	}
	exec(`INSERT INTO "db_metadata" VALUES ('2026-12-08T00:00:00Z', ?, 1, 0)`, model)
	for alias, replacement := range d.Aliases {
		exec(`INSERT INTO "operating_system_specifier_overrides"
VALUES (?, '', '', '', '', ?, NULL, NULL, NULL, NULL, 0, '')`, alias, replacement)
	}
	ids := map[string]int64{}
	once := func(key string, insert func() int64) int64 {
		if id, ok := ids[key]; ok {
			return id
		}
		ids[key] = insert()
		return ids[key]
	}
	for i, e := range d.Entries {
		issue := once("v\x00"+e.Issue, func() int64 {
			return exec(`INSERT INTO "vulnerability_handles" ("name", "status", "provider_id")
VALUES (?, 'active', ?)`, e.Issue, e.Distribution)
		})
		system := once("o\x00"+e.Distribution+"\x00"+e.Major+"\x00"+e.Minor, func() int64 {
			return exec(`INSERT INTO "operating_systems"
("name", "release_id", "major_version", "minor_version", "label_version", "codename", "channel")
VALUES (?, ?, ?, ?, '', '', '')`, e.Distribution, e.Distribution, e.Major, e.Minor)
		})
		pkg := once("p\x00"+e.Ecosystem+"\x00"+e.Package, func() int64 {
			return exec(`INSERT INTO "packages" ("ecosystem", "name") VALUES (?, ?)`, e.Ecosystem, e.Package)
		})
		blob := exec(`INSERT INTO "blobs" ("value") VALUES (?)`, e.Ranges)
		table := `"unaffected_package_handles"`
		if e.Affected {
			table = `"affected_package_handles"`
		}
		exec(`INSERT INTO `+table+` ("id", "vulnerability_id", "operating_system_id", "package_id", "blob_id")
VALUES (?, ?, ?, ?, ?)`, strconv.Itoa(i+1), issue, system, pkg, blob)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return dir
}
