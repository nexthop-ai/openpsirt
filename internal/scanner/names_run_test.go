// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package scanner_test

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/cverecord"
	"github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/queue"
	"github.com/nexthop-ai/openpsirt/internal/scanner"
)

var curlHere = graph.Described{Name: "curl", Version: "8.0.0", Purl: "pkg:generic/curl@8.0.0",
	CPE: "cpe:2.3:a:haxx:curl:8.0.0:*:*:*:*:*:*:*"}

func shipping(components ...graph.Described) graph.Snapshot {
	out := graph.Snapshot{Root: root, Components: components}
	for _, c := range components {
		out.Dependencies = append(out.Dependencies, graph.Dependency{Parent: root, Child: c})
	}
	return out
}

// underBoth is an issue the scanner matched curl for under its own name and
// under libcurl.
func underBoth(issue string) []finding.Reported {
	// The scanner's account of a component carries no CPE.
	account := curlHere
	account.CPE = ""
	own, renamed := reportAt(issue, account), reportAt(issue, account)
	renamed.MatchedNames = "haxx:libcurl"
	return []finding.Reported{own, renamed}
}

// excludingLibcurl is a snapshot whose one record states this version of
// libcurl is unaffected and names curl nowhere, so it bears on the match under
// libcurl alone.
func excludingLibcurl(t *testing.T, issue string) *cverecord.Held {
	t.Helper()
	dir := t.TempDir()
	var written bytes.Buffer
	if err := cverecord.Write(&written, time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC), "", []cverecord.Record{{
		ID: issue, Affected: []cverecord.Entry{{Vendor: "haxx", Product: "libcurl",
			CPEs: []string{"cpe:2.3:a:haxx:libcurl:*:*:*:*:*:*:*:*"},
			Versions: []cverecord.Line{
				{Version: "7.5.0", LessThan: "9.0.0", Status: "unaffected", VersionType: "semver"},
			}}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, cverecord.FileName), written.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return cverecord.NewHeld(dir)
}

// oneUnderItsOwnName is the build's one finding, which names no other name.
func (f *runFixture) oneUnderItsOwnName(t *testing.T) finding.Finding {
	t.Helper()
	var rows []finding.Finding
	if err := f.db.NewSelect().Model(&rows).Where(`"build_id" = ?`, f.build).Scan(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("%d findings, want one", len(rows))
	}
	var unnamed int
	if err := f.db.NewSelect().Table("finding").ColumnExpr("COUNT(*)").
		Where(`"build_id" = ?`, f.build).Where(`"matched_names" IS NULL`).Scan(t.Context(), &unnamed); err != nil {
		t.Fatal(err)
	}
	if unnamed != 1 {
		t.Errorf("the finding is stored as matched under %q, want no other name", rows[0].MatchedNames)
	}
	return rows[0]
}

func TestAScanStoresAnIssueUnderBothNamesOnceReadUnderBoth(t *testing.T) {
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		const issue = "CVE-2026-0007"
		f := newRunOf(t, w, shipping(curlHere))
		f.waiting(t)
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		if _, err := scanner.NewRunner(f.db, f.queue, &stub{reported: underBoth(issue)}, quiet, "test").
			Narrowing(excludingLibcurl(t, issue)).Once(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := f.oneUnderItsOwnName(t); got.ClosedBecause != finding.Unaffected {
			t.Errorf("closed because %q, want unaffected: the record was not read under libcurl", got.ClosedBecause)
		}
	})
}

func TestACheckStoresAnIssueUnderBothNamesUnderItsOwn(t *testing.T) {
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		const issue = "CVE-2026-0007"
		f := replacedInventoryOf(t, w, shipping(curlHere), shipping(swss))
		f.published(t, issue, f.arrived.Add(24*time.Hour))
		f.checkNarrowing(t, underBoth(issue), nil)
		f.oneUnderItsOwnName(t)
	})
}

func TestACheckReadsAnIssueUnderBothNames(t *testing.T) {
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		// Excluded under libcurl, nothing in the replaced inventory held it.
		const issue = "CVE-2026-0007"
		f := replacedInventoryOf(t, w, shipping(curlHere), shipping(swss))
		f.published(t, issue, f.arrived.Add(24*time.Hour))
		checking := f.checkNarrowing(t, underBoth(issue), excludingLibcurl(t, issue))
		if checking.Checked.Dated != 1 || checking.Checked.Recorded != 0 {
			t.Errorf("checked %+v, want one dated and none recorded: the record was not read under libcurl",
				checking.Checked)
		}
	})
}

// checkNarrowing runs the check of the first inventory, reading its records
// where any are given.
func (f *checkFixture) checkNarrowing(t *testing.T, reported []finding.Reported, records *cverecord.Held) *scanner.Checking {
	t.Helper()
	if _, err := f.queue.Add(t.Context(), queue.Check, strconv.FormatInt(f.old, 10)); err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	runner := scanner.NewRunner(f.db, f.queue, &dated{at: time.Now().UTC(), reported: reported}, quiet, "test")
	if records != nil {
		runner = runner.Narrowing(records)
	}
	checking, err := runner.Check(t.Context())
	if err != nil || checking == nil {
		t.Fatalf("checked %+v, %v", checking, err)
	}
	return checking
}

// processors is components sharing more names than one scan matches.
func processors() []graph.Described {
	var out []graph.Described
	for i := range 60 {
		name := fmt.Sprintf("processor-%02d", i)
		out = append(out, graph.Described{Name: name, Version: "1.0", Purl: "pkg:generic/" + name + "@1.0",
			CPE: "cpe:2.3:h:intel:core_i7:-:*:*:*:*:*:*:*"})
	}
	return out
}

const leftOut = "This inventory holds more names than one scan matches."

func TestARunSaysWhenNamesWereLeftOutBesideTheScannersWords(t *testing.T) {
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		f := newRunOf(t, w, shipping(processors()...))
		f.waiting(t)
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		outcome, err := scanner.NewRunner(f.db, f.queue, &stub{caution: "coarse"}, quiet, "test").Once(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var run finding.Run
		if err := f.db.NewSelect().Model(&run).Where(`"id" = ?`, outcome.RunID).Scan(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(run.Caution, leftOut) || !strings.HasSuffix(run.Caution, "coarse") {
			t.Errorf("the run says %q, want what was left out and then the scanner's own words", run.Caution)
		}
	})
}

func TestACheckSaysWhenNamesWereLeftOut(t *testing.T) {
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		f := replacedInventoryOf(t, w, shipping(processors()...), shipping(swss))
		f.checkNarrowing(t, nil, nil)
		receipts, _, err := ingest.NewStore(f.db.DB).Receipts(t.Context(),
			access.Everything("a test reading receipts"), f.build, 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		said := 0
		for _, r := range receipts {
			if r.Checked != nil {
				said++
				if r.Scan.ID != f.old || !strings.HasPrefix(r.Checked.Caution, leftOut) {
					t.Errorf("the check of upload %d says %q, want what was left out", r.Scan.ID, r.Checked.Caution)
				}
			}
		}
		if said != 1 {
			t.Errorf("%d uploads carry a check, want the replaced one", said)
		}
	})
}
