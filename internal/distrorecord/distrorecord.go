// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// Package distrorecord reads what a distribution's own record says about an
// issue at one of its packages: whether the version installed is fixed or
// unaffected (REQ-31).
//
// The record is read from the scanner's offline database, the one its match
// was made against (REQ-12). The database holds each distribution's record
// whole: the versions a fix arrived in, and the packages a distribution
// states are not affected at all, which the scanner's report never carries
// because neither is a match.
package distrorecord

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/nexthop-ai/openpsirt/internal/cverecord"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/vercmp"

	_ "modernc.org/sqlite" // the scanner's database is a SQLite file
)

// schema is the scanner database schema this reads. The scanner keeps each
// schema's database in a directory named for it, and states the schema in the
// database too.
const schema = 6

// Held is where the scanner keeps its database.
type Held struct {
	dir string
}

// NewHeld returns the database the scanner keeps in dir.
func NewHeld(dir string) *Held {
	return &Held{dir: dir}
}

// Path is the database file this reads.
func (h *Held) Path() string {
	return filepath.Join(h.dir, strconv.Itoa(schema), "vulnerability.db")
}

// Open opens the database as it stands now, read-only. A nil Held opens
// nothing, and reads as a database holding no records.
//
// Opened once per scan and closed after it: the scanner replaces its database
// by renaming a new one into place, and a file held open past that is the old
// one.
func (h *Held) Open(ctx context.Context) (*Data, error) {
	if h == nil {
		return nil, nil
	}
	path := h.Path()
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("the scanner's database of schema %d is not held at %s", schema, path)
		}
		return nil, fmt.Errorf("read the scanner's database at %s: %w", path, err)
	}
	address := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}).String()
	db, err := sql.Open("sqlite", address)
	if err != nil {
		return nil, fmt.Errorf("open the scanner's database at %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	var model int
	if err := db.QueryRowContext(ctx, `SELECT "model" FROM "db_metadata"`).Scan(&model); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("read the schema of the scanner's database at %s: %w", path, err)
	}
	if model != schema {
		_ = db.Close()
		return nil, fmt.Errorf("the scanner's database at %s is schema %d, and this reads schema %d",
			path, model, schema)
	}
	return &Data{db: db, systems: map[string][]int64{}, said: map[string]string{}}, nil
}

// Data is one opening of the scanner's database.
//
// What it answers is kept for as long as it is open, so a transaction retried
// with the same questions asks the database once.
type Data struct {
	db      *sql.DB
	systems map[string][]int64
	said    map[string]string
}

// Close closes the database. Closing a nil Data does nothing.
func (d *Data) Close() error {
	if d == nil {
		return nil
	}
	return d.db.Close()
}

// osTypes is the package identifier types a distribution's record is kept
// for, each the scanner database's name for its ecosystem.
var osTypes = []string{"deb", "rpm", "apk"}

// Excludes is the lines of the distribution's record saying the package, at
// the version installed, is fixed or unaffected by the issue under any of its
// names, encoded in the shape a CVE record's lines are kept in. It is empty
// where the record says neither, where a line of it could cover the version
// installed as affected, and where the package names no distribution release
// the database holds.
func (d *Data) Excludes(ctx context.Context, installer graph.Component, names []string) (string, error) {
	if d == nil || len(names) == 0 {
		return "", nil
	}
	parts := graph.PartsOfPurl(installer.Purl)
	if !slices.Contains(osTypes, parts.Type) || parts.Distro == "" {
		return "", nil
	}
	binary := parts.Name
	if binary == "" {
		binary = installer.Name
	}
	source, sourceVersion := sourceOf(parts.Type, installer)
	asked := slices.Clone(names)
	sort.Strings(asked)
	key := strings.Join(append([]string{parts.Type, parts.Distro, binary, installer.Version,
		source, sourceVersion}, asked...), "\x00")
	if said, ok := d.said[key]; ok {
		return said, nil
	}
	systems, err := d.systemsOf(ctx, parts.Distro)
	if err != nil {
		return "", err
	}
	said := ""
	if len(systems) > 0 {
		installed := map[string]string{binary: installer.Version, source: sourceVersion}
		said, err = d.decide(ctx, parts, systems, installed, asked)
		if err != nil {
			return "", err
		}
	}
	d.said[key] = said
	return said, nil
}

// sourceOf is the source package a distribution package was built from, and
// the version it was built at, as a distribution's record names them: its
// records are kept against the source package. The package's own name and
// version stand in where the identifier states none.
//
// The identifier's own qualifier is read first, since it names the source
// package as the distribution does; a producer's pedigree after it. An RPM
// package states its source as the source package's file name, which carries
// the version and release beside the name.
func sourceOf(packageType string, installer graph.Component) (name, version string) {
	parts := graph.PartsOfPurl(installer.Purl)
	stated := graph.Described{Name: parts.Name, Version: installer.Version,
		UpstreamName: installer.UpstreamName, UpstreamVersion: installer.UpstreamVersion}
	if qualified, at := graph.UpstreamFromPurl(installer.Purl); qualified != "" {
		stated.UpstreamName, stated.UpstreamVersion = qualified, at
	}
	name, version = stated.Source()
	if packageType == "rpm" && strings.HasSuffix(name, ".src.rpm") {
		stem := strings.TrimSuffix(name, ".src.rpm")
		release := strings.LastIndex(stem, "-")
		if release > 0 {
			if at := strings.LastIndex(stem[:release], "-"); at > 0 {
				return stem[:at], stem[at+1:]
			}
		}
	}
	return name, version
}

// systemsOf is the database's rows for a distribution release, spelled as a
// package identifier's distro qualifier spells it: "debian-13",
// "ubuntu-24.04", "alpine-3.21.2", "rocky-9.4".
//
// A name another distribution's records answer for, such as Rocky Linux for
// Red Hat Enterprise Linux, is read as that distribution, as the database's
// own table of aliases says. A release is matched by its major version and,
// where the database keeps releases apart by it, its minor version. A
// release named by a code name, a channel such as extended support, or a
// rolling distribution is matched by none.
func (d *Data) systemsOf(ctx context.Context, distro string) ([]int64, error) {
	if held, ok := d.systems[distro]; ok {
		return held, nil
	}
	at := strings.LastIndex(distro, "-")
	if at <= 0 {
		d.systems[distro] = nil
		return nil, nil
	}
	name, release := strings.ToLower(distro[:at]), distro[at+1:]
	major, minor, _ := strings.Cut(release, ".")
	minor, _, _ = strings.Cut(minor, ".")
	// The database writes Ubuntu's 24.04 as minor version 4.
	if minor != "" {
		if minor = strings.TrimLeft(minor, "0"); minor == "" {
			minor = "0"
		}
	}
	if major == "" || strings.Trim(major, "0123456789") != "" {
		d.systems[distro] = nil
		return nil, nil
	}

	var replacement sql.NullString
	err := d.db.QueryRowContext(ctx, `SELECT "replacement" FROM "operating_system_specifier_overrides"
WHERE "alias" = ? AND COALESCE("version", '') = '' AND COALESCE("version_pattern", '') = ''
AND COALESCE("codename", '') = '' AND COALESCE("channel", '') = ''
AND COALESCE("replacement", '') <> '' AND "replacement_major_version" IS NULL
AND "replacement_minor_version" IS NULL AND COALESCE("applicable_client_db_schemas", '') = ''`,
		name).Scan(&replacement)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, fmt.Errorf("read the scanner database's name for %s: %w", name, err)
	default:
		name = replacement.String
	}

	rows, err := d.db.QueryContext(ctx, `SELECT "id", COALESCE("minor_version", '') FROM "operating_systems"
WHERE ("name" = ? OR "release_id" = ?) AND "major_version" = ?
AND COALESCE("channel", '') = '' AND COALESCE("label_version", '') = ''`, name, name, major)
	if err != nil {
		return nil, fmt.Errorf("read the scanner database's releases of %s: %w", distro, err)
	}
	defer func() { _ = rows.Close() }()
	var exact, unsplit []int64
	for rows.Next() {
		var id int64
		var held string
		if err := rows.Scan(&id, &held); err != nil {
			return nil, fmt.Errorf("read the scanner database's releases of %s: %w", distro, err)
		}
		switch {
		case held == "":
			unsplit = append(unsplit, id)
		case minor != "" && held == minor:
			exact = append(exact, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the scanner database's releases of %s: %w", distro, err)
	}
	found := exact
	if len(found) == 0 {
		found = unsplit
	}
	d.systems[distro] = found
	return found, nil
}

// handle is one entry of a distribution's record: what it says of one
// package in one release.
type handle struct {
	Qualifiers map[string]any `json:"qualifiers"`
	Ranges     []struct {
		Version struct {
			Constraint string `json:"constraint"`
		} `json:"version"`
		Fix *struct {
			Version string `json:"version"`
			State   string `json:"state"`
		} `json:"fix"`
	} `json:"ranges"`
}

// qualified reports whether the entry holds for only some builds of the
// package, such as one module stream, which nothing here can tell apart.
func (h handle) qualified() bool {
	for _, value := range h.Qualifiers {
		switch v := value.(type) {
		case nil:
		case string:
			if v != "" {
				return true
			}
		case []any:
			if len(v) > 0 {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// decide reads the record's entries for the package in the release and says
// whether they exclude the version installed.
//
// An entry stating the package affected is one that could cover the version:
// where its range contains the version, where its range cannot be ordered,
// or where it holds for only some builds of the package, nothing is excluded.
// Otherwise the record excludes the version where an entry says a fix arrived
// at or before it, or that the package is not affected at it.
func (d *Data) decide(ctx context.Context, parts graph.Parts, systems []int64,
	installed map[string]string, names []string) (string, error) {

	scheme := vercmp.SchemeOf(parts.Type)
	packages := make([]string, 0, len(installed))
	for name := range installed {
		packages = append(packages, name)
	}
	sort.Strings(packages)
	query, args := entries(parts.Type, systems, packages, names)
	rows, err := d.db.QueryContext(ctx, query, args...)
	if err != nil {
		return "", fmt.Errorf("read the distribution's record of %s: %w", parts.Name, err)
	}
	defer func() { _ = rows.Close() }()
	var lines []cverecord.Stated
	for rows.Next() {
		var affected bool
		var name, value string
		if err := rows.Scan(&affected, &name, &value); err != nil {
			return "", fmt.Errorf("read the distribution's record of %s: %w", parts.Name, err)
		}
		var entry handle
		if err := json.Unmarshal([]byte(value), &entry); err != nil || entry.qualified() {
			if affected {
				return "", rows.Close()
			}
			continue
		}
		at := installed[name]
		said := parts.Distro + " " + name
		for _, r := range entry.Ranges {
			in, ordered := contains(scheme, r.Version.Constraint, at)
			switch {
			case affected && (in || !ordered):
				return "", rows.Close()
			case affected:
				if r.Fix != nil && r.Fix.State == "fixed" && vercmp.Reaches(scheme, at, r.Fix.Version) {
					lines = append(lines, cverecord.Stated{Entry: said, Line: cverecord.Line{
						Status: "unaffected", Version: r.Fix.Version, LessThanOrEqual: "*",
					}})
				}
			case in && ordered:
				lines = append(lines, cverecord.Stated{Entry: said, Line: unaffectedLine(r.Version.Constraint)})
			}
		}
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("read the distribution's record of %s: %w", parts.Name, err)
	}
	if len(lines) == 0 {
		return "", nil
	}
	sort.Slice(lines, func(i, j int) bool {
		a, b := lines[i], lines[j]
		if a.Entry != b.Entry {
			return a.Entry < b.Entry
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.LessThanOrEqual < b.LessThanOrEqual
	})
	lines = slices.Compact(lines)
	encoded, err := json.Marshal(lines)
	if err != nil {
		return "", fmt.Errorf("record what the distribution's record says of %s: %w", parts.Name, err)
	}
	return string(encoded), nil
}

// entries is the statement reading a record's entries for packages of one
// type in some releases, under any of an issue's names: whether each states
// the package affected, the package it names, and the entry itself.
//
// Read from the issue's names first, which is the index the database keeps
// beside the names: a package such as the kernel has entries for every issue
// it was ever matched with.
func entries(packageType string, systems []int64, packages, names []string) (string, []any) {
	var args []any
	part := func(table, affected string) string {
		args = append(args, packageType)
		for _, p := range packages {
			args = append(args, p)
		}
		for _, s := range systems {
			args = append(args, s)
		}
		for _, n := range names {
			args = append(args, n)
		}
		return `SELECT ` + affected + `, "p"."name", "b"."value" FROM "vulnerability_handles" AS "v"
JOIN ` + table + ` AS "h" ON "h"."vulnerability_id" = "v"."id"
JOIN "packages" AS "p" ON "p"."id" = "h"."package_id"
JOIN "blobs" AS "b" ON "b"."id" = "h"."blob_id"
WHERE "p"."ecosystem" = ? AND "p"."name" IN (` + marks(len(packages)) + `)
AND "h"."operating_system_id" IN (` + marks(len(systems)) + `)
AND "v"."name" COLLATE NOCASE IN (` + marks(len(names)) + `)`
	}
	query := part(`"affected_package_handles"`, "1") + "\nUNION ALL\n" +
		part(`"unaffected_package_handles"`, "0")
	return query, args
}

// marks is n placeholders, separated by commas.
func marks(n int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", n), ", ")
}

// unaffectedLine is an entry stating a package not affected over a range, as
// a CVE record's line: every version where it names none, from a version on
// where it names a floor.
func unaffectedLine(constraint string) cverecord.Line {
	constraint = strings.TrimSpace(constraint)
	switch {
	case constraint == "":
		return cverecord.Line{Status: "unaffected", Version: "0", LessThanOrEqual: "*"}
	case strings.HasPrefix(constraint, ">=") && !strings.ContainsAny(constraint, ",|"):
		return cverecord.Line{Status: "unaffected",
			Version: strings.TrimSpace(strings.TrimPrefix(constraint, ">=")), LessThanOrEqual: "*"}
	case strings.HasPrefix(constraint, "=") && !strings.ContainsAny(constraint, ",|<>"):
		return cverecord.Line{Status: "unaffected", Version: strings.TrimSpace(strings.TrimLeft(constraint, "="))}
	default:
		return cverecord.Line{Status: "unaffected", Version: constraint}
	}
}

// contains reports whether a version falls in a range as the database writes
// one, and whether the range could be read at all.
//
// A range is comparisons joined by commas, each of which must hold, in
// alternatives joined by "||", any of which may. An empty range is every
// version. A comparison whose version the ecosystem's ordering cannot place
// leaves the whole range unread.
func contains(scheme vercmp.Scheme, constraint, version string) (in, ordered bool) {
	constraint = strings.TrimSpace(constraint)
	if constraint == "" {
		return true, true
	}
	for _, alternative := range strings.Split(constraint, "||") {
		all := true
		for _, term := range strings.Split(alternative, ",") {
			holds, ok := compares(scheme, strings.TrimSpace(term), version)
			if !ok {
				return false, false
			}
			all = all && holds
		}
		in = in || all
	}
	return in, true
}

// operators is each comparison a range writes, longest first so that "<="
// is not read as "<".
var operators = []string{">=", "<=", "!=", "==", ">", "<", "="}

// compares reports whether a version satisfies one comparison, and whether
// the comparison could be read.
func compares(scheme vercmp.Scheme, term, version string) (holds, ok bool) {
	for _, op := range operators {
		bound, found := strings.CutPrefix(term, op)
		if !found {
			continue
		}
		order, ordered := vercmp.Order(scheme, version, strings.TrimSpace(bound))
		if !ordered {
			return false, false
		}
		switch op {
		case ">=":
			return order >= 0, true
		case "<=":
			return order <= 0, true
		case "!=":
			return order != 0, true
		case ">":
			return order > 0, true
		case "<":
			return order < 0, true
		default:
			return order == 0, true
		}
	}
	return false, false
}
