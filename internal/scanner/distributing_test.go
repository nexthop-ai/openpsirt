// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package scanner_test

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/distrorecord"
	"github.com/nexthop-ai/openpsirt/internal/distrorecord/distrotest"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/scanner"
)

// pythonUrllib3 is Debian 13's python3-urllib3 and the PyPI package it
// installs, which is judged through it.
var (
	pythonUrllib3 = graph.Described{
		Purl: "pkg:deb/debian/python3-urllib3@2.3.0-3?arch=all&distro=debian-13&upstream=python-urllib3",
		Name: "python3-urllib3", Version: "2.3.0-3",
	}
	pypiUrllib3 = graph.Described{Purl: "pkg:pypi/urllib3@2.3.0", Name: "urllib3", Version: "2.3.0"}
)

// urllib3Run is a run over a build shipping python3-urllib3 and what it
// installs, with a scanner reporting one issue on the PyPI package alone. The
// product names no package of its own, so every distribution package is built
// elsewhere.
func urllib3Run(t *testing.T, w *fixture.World) (*runFixture, *stub) {
	t.Helper()
	return urllib3RunOwning(t, w, []string{})
}

// urllib3RunOwning is urllib3Run for a product stating its own packages as
// own does, nil being a product that has said nothing.
func urllib3RunOwning(t *testing.T, w *fixture.World, own []string) (*runFixture, *stub) {
	t.Helper()
	f := newRunOf(t, w, graph.Snapshot{
		Root: root, Components: []graph.Described{pythonUrllib3, pypiUrllib3},
		Dependencies: []graph.Dependency{
			{Parent: root, Child: pythonUrllib3}, {Parent: pythonUrllib3, Child: pypiUrllib3},
		},
	})
	if own != nil {
		if err := catalog.NewStore(w.DB.DB).SetOwnPackages(t.Context(), w.Product.ID, own); err != nil {
			t.Fatal(err)
		}
	}
	f.waiting(t)
	return f, &stub{reported: []finding.Reported{{
		Issue:     finding.Named{Identifier: "GHSA-pq67-6m6q-mj2v", Aliases: []string{"CVE-2025-50181"}},
		Component: pypiUrllib3, FixState: finding.FixedUpstream, FixedIn: "2.5.0",
	}}}
}

func TestAScanClosesWhatTheDistributionsRecordSaysIsFixed(t *testing.T) {
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		f, s := urllib3Run(t, w)
		dir := distrotest.Database{Entries: []distrotest.Entry{{
			Issue: "CVE-2025-50181", Distribution: "debian", Major: "13", Ecosystem: "deb",
			Package: "python-urllib3", Affected: true,
			Ranges: `{"ranges":[{"version":{"type":"dpkg","constraint":"< 2.3.0-3"},"fix":{"version":"2.3.0-3","state":"fixed"}}]}`,
		}}}.Write(t, t.TempDir())
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		outcome, err := scanner.NewRunner(f.db, f.queue, s, quiet, "test").
			Distributing(distrorecord.NewHeld(dir)).Once(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if outcome.Applied.Unaffected != 1 || outcome.Applied.Opened != 0 {
			t.Errorf("unaffected %d and opened %d, want the one finding recorded unaffected",
				outcome.Applied.Unaffected, outcome.Applied.Opened)
		}
		var rows []finding.Finding
		if err := f.db.DB.NewSelect().Model(&rows).Scan(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].ClosedBecause != finding.Unaffected || rows[0].UnaffectedBy == "" {
			t.Errorf("recorded %+v, want one row closed as unaffected with the record's lines", rows)
		}
	})
}

func TestAScanWhoseScannerDatabaseCannotBeReadFails(t *testing.T) {
	// Read as holding no records, every finding a record had closed would
	// open again.
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		f, s := urllib3Run(t, w)
		missing := filepath.Join(t.TempDir(), "nothing here")
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		if _, err := scanner.NewRunner(f.db, f.queue, s, quiet, "test").
			Distributing(distrorecord.NewHeld(missing)).Once(t.Context()); err == nil {
			t.Fatal("a scan applied with its scanner's database missing")
		}
		var rows []finding.Finding
		if err := f.db.DB.NewSelect().Model(&rows).Scan(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(rows) != 0 {
			t.Errorf("a scan that could not read its scanner's database wrote %+v", rows)
		}
	})
}

func TestAScanAskingNoRecordNeverReadsTheScannersDatabase(t *testing.T) {
	// A product naming no packages of its own judges nothing through a
	// package, so nothing asks a distribution's record.
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		f, s := urllib3RunOwning(t, w, nil)
		missing := filepath.Join(t.TempDir(), "nothing here")
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		outcome, err := scanner.NewRunner(f.db, f.queue, s, quiet, "test").
			Distributing(distrorecord.NewHeld(missing)).Once(t.Context())
		if err != nil {
			t.Fatalf("a scan asking no record failed on its scanner's database: %v", err)
		}
		if outcome.Applied.Opened != 1 {
			t.Errorf("opened %d, want the one finding", outcome.Applied.Opened)
		}
	})
}

func TestTheScannersDatabaseIsWhereItsEnvironmentSays(t *testing.T) {
	for _, c := range []struct {
		env  []string
		want string
	}{
		{[]string{"HOME=/home/scan", "GRYPE_DB_CACHE_DIR=/var/cache/openpsirt/grype"}, "/var/cache/openpsirt/grype"},
		{[]string{"HOME=/home/scan", "GRYPE_DB_CACHE_DIR="}, "/home/scan/.cache/grype/db"},
		{[]string{"HOME=/home/scan", "XDG_CACHE_HOME=/elsewhere"}, "/home/scan/.cache/grype/db"},
	} {
		if got := scanner.GrypeData(c.env); got != c.want {
			t.Errorf("with %v the database is read at %s, want %s", c.env, got, c.want)
		}
	}
}
