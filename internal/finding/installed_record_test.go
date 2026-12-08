// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// distribution is a distribution's record as a test states it: the lines it
// answers for an issue at a package, by the issue's name and the package's
// version, and every question it was asked.
type distribution struct {
	says  func(installer graph.Component, names []string) string
	fails error
	asked []asked
}

type asked struct {
	installer string
	names     []string
}

func (d *distribution) Excludes(_ context.Context, installer graph.Component, names []string) (string, error) {
	d.asked = append(d.asked, asked{installer.Name, slices.Clone(names)})
	if d.fails != nil {
		return "", d.fails
	}
	if d.says == nil {
		return "", nil
	}
	return d.says(installer, names), nil
}

// debianFixed is the lines Debian's record answers where it states the issue
// fixed in 2.3.0-3.
const debianFixed = `[{"entry":"debian-13 python-urllib3","version":"2.3.0-3","status":"unaffected","lessThanOrEqual":"*"}]`

// fixedFrom is a record stating an issue under name fixed in python3-urllib3
// from version on.
func fixedFrom(name, version string) func(graph.Component, []string) string {
	return func(installer graph.Component, names []string) string {
		if installer.Name == "python3-urllib3" && slices.Contains(names, name) && installer.Version >= version {
			return debianFixed
		}
		return ""
	}
}

// closedReasons is each finding of the build closed for a reason, with the lines
// it was closed by, by issue, component and consumer name.
func (f *fixture) closedReasons(t *testing.T) map[[3]string][2]string {
	t.Helper()
	var rows []struct {
		Issue     string `bun:"issue"`
		Component string `bun:"component"`
		Consumer  string `bun:"consumer"`
		Because   string `bun:"closed_because"`
		By        string `bun:"unaffected_by"`
	}
	if err := f.db.DB.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`).
		Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
		Join(`LEFT JOIN "component" AS "uc" ON "uc"."id" = "f"."consumer_id"`).
		ColumnExpr(`"v"."identifier" AS "issue", "c"."name" AS "component"`).
		ColumnExpr(`COALESCE("uc"."name", '') AS "consumer"`).
		ColumnExpr(`"f"."closed_because", COALESCE("f"."unaffected_by", '') AS "unaffected_by"`).
		Where(`"f"."build_id" = ?`, f.build).
		Where(`"f"."closed_at" IS NOT NULL`).
		Scan(t.Context(), &rows); err != nil {
		t.Fatal(err)
	}
	out := map[[3]string][2]string{}
	for _, row := range rows {
		out[[3]string{row.Issue, row.Component, row.Consumer}] = [2]string{row.Because, row.By}
	}
	return out
}

// childOnlyAliased is the image's scan with the issue urllib3 alone carries
// reported under a GitHub advisory's name, with the CVE as its alias.
func childOnlyAliased() []finding.Reported {
	reported := installedScan()
	for i := range reported {
		if reported[i].Issue.Identifier == onChildOnly {
			reported[i].Issue.Aliases = []string{"GHSA-aaaa-bbbb-cccc"}
		}
	}
	return reported
}

func TestAFindingItsPackageDoesNotCarryClosesOnTheDistributionsRecord(t *testing.T) {
	eachShape(t, func(t *testing.T, f *fixture) {
		record := &distribution{says: fixedFrom(onChildOnly, "2.3.0-3")}
		f.store.Distributing(record)
		applied := f.applied(t, childOnlyAliased()...)

		at := [3]string{onChildOnly, "urllib3", "python3-urllib3"}
		if _, open := f.judgedRows(t)[at]; open {
			t.Errorf("%v is open although Debian's record says the package installed is fixed", at)
		}
		if got := f.closedReasons(t)[at]; got != [2]string{string(finding.Unaffected), debianFixed} {
			t.Errorf("%v closed %q by %q, want unaffected by the record's lines", at, got[0], got[1])
		}
		if applied.Unaffected != 1 {
			t.Errorf("the run says %d closed unaffected, want 1", applied.Unaffected)
		}
		// What the package does not carry and its record does not answer
		// stands where it sits.
		for _, standing := range [][3]string{
			{inProgram, "golang.org/x/net", "runc"},
			{twoWaysReached, "requests", "python3-requests"},
		} {
			if got := f.judgedRows(t)[standing]; got.state != finding.FixAwaitingPackage {
				t.Errorf("%v is %q, want it standing at %s", standing, got.state, finding.FixAwaitingPackage)
			}
		}

		// The record is asked about what waits on its package, under every
		// name the issue was reported by, and about nothing else: neither
		// what the package carries itself nor what is judged on its own.
		var installers []string
		for _, a := range record.asked {
			installers = append(installers, a.installer)
			if a.installer == "python3-urllib3" && !slices.Equal(a.names, []string{onChildOnly, "GHSA-aaaa-bbbb-cccc"}) {
				t.Errorf("python3-urllib3's record was asked by %v, want the issue's name and its alias", a.names)
			}
			if slices.Contains(a.names, onBoth) {
				t.Errorf("%s's record was asked about %s, which the package carries", a.installer, onBoth)
			}
			if slices.Contains(a.names, underOwn) {
				t.Errorf("a record was asked about %s, judged on its own under the product's package", underOwn)
			}
		}
		slices.Sort(installers)
		if want := []string{"containerd.io", "python3-requests", "python3-urllib3"}; !slices.Equal(installers, want) {
			t.Errorf("the records asked were %v, want %v", installers, want)
		}
	})
}

func TestAFindingClosedOnTheDistributionsRecordReopensWhenItStopsSayingSo(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.namingNone(t)
		at := [3]string{onChildOnly, "urllib3", "python3-urllib3"}
		ship := func(version string) {
			deb := graph.Described{Purl: "pkg:deb/debian/python3-urllib3@" + version,
				Name: "python3-urllib3", Version: version}
			f.shipped(t, graph.Snapshot{
				Root:       root,
				Components: []graph.Described{deb, urllib3},
				Dependencies: []graph.Dependency{
					{Parent: root, Child: deb},
					{Parent: deb, Child: urllib3},
				},
			})
		}
		scan := found(onChildOnly, urllib3)
		record := &distribution{says: fixedFrom(onChildOnly, "2.3.0-3")}
		f.store.Distributing(record)

		ship("2.3.0-3")
		f.applied(t, scan)
		if _, open := f.judgedRows(t)[at]; open {
			t.Fatalf("%v is open at a package version the record says is fixed", at)
		}

		// The package moves back to a version before the fix.
		ship("2.3.0-2")
		f.applied(t, scan)
		if got, open := f.judgedRows(t)[at]; !open || got.state != finding.FixAwaitingPackage {
			t.Errorf("at a package version before the fix, %v is open %v at %q; want open, %s",
				at, open, got.state, finding.FixAwaitingPackage)
		}

		// Forward again, and then the record stops saying it is fixed.
		ship("2.3.0-3")
		f.applied(t, scan)
		if _, open := f.judgedRows(t)[at]; open {
			t.Fatalf("%v is open again at the fixed version", at)
		}
		record.says = nil
		f.applied(t, scan)
		if got, open := f.judgedRows(t)[at]; !open || got.state != finding.FixAwaitingPackage {
			t.Errorf("with the record withdrawn, %v is open %v at %q; want open, %s",
				at, open, got.state, finding.FixAwaitingPackage)
		}
	})
}

func TestTheCVERecordIsAskedBeforeTheDistributions(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.namingNone(t)
		f.shipped(t, graph.Snapshot{
			Root:       root,
			Components: []graph.Described{urllib3Deb, urllib3},
			Dependencies: []graph.Dependency{
				{Parent: root, Child: urllib3Deb},
				{Parent: urllib3Deb, Child: urllib3},
			},
		})
		const cveLines = `[{"entry":"urllib3","version":"2.0.0","status":"unaffected","lessThan":"2.4.0"}]`
		scan := found(onChildOnly, urllib3)
		scan.Unaffected = cveLines
		record := &distribution{says: fixedFrom(onChildOnly, "2.3.0-3")}
		f.store.Distributing(record)
		f.applied(t, scan)
		at := [3]string{onChildOnly, "urllib3", "python3-urllib3"}
		if got := f.closedReasons(t)[at]; got != [2]string{string(finding.Unaffected), cveLines} {
			t.Errorf("%v closed %q by %q, want the CVE record's lines", at, got[0], got[1])
		}
		if len(record.asked) != 0 {
			t.Errorf("the distribution's record was asked %v, although the CVE record already answered", record.asked)
		}
	})
}

func TestARecordThatCannotBeReadWritesNothing(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.namingNone(t)
		f.shipped(t, graph.Snapshot{
			Root:       root,
			Components: []graph.Described{urllib3Deb, urllib3},
			Dependencies: []graph.Dependency{
				{Parent: root, Child: urllib3Deb},
				{Parent: urllib3Deb, Child: urllib3},
			},
		})
		unread := errors.New("the scanner's database is unreadable")
		f.store.Distributing(&distribution{fails: unread})
		if _, err := f.store.Apply(t.Context(), f.build, f.run(t), []finding.Reported{found(onChildOnly, urllib3)}); !errors.Is(err, unread) {
			t.Fatalf("applied with an unreadable record: %v", err)
		}
		if got := f.judgedRows(t); len(got) != 0 {
			t.Errorf("a scan whose record could not be read wrote %v", got)
		}
	})
}

func TestAnIssueCountedAtItsPackageElsewhereIsNotAskedAbout(t *testing.T) {
	// urllib3 sits under python3-urllib3, which carries the issue, and under
	// python3-requests, which does not. The issue at urllib3 is counted at
	// python3-urllib3, so neither occurrence waits on a record.
	each(t, func(t *testing.T, f *fixture) {
		f.namingNone(t)
		requestsDeb := graph.Described{Purl: "pkg:deb/debian/python3-requests@2.31.0-1",
			Name: "python3-requests", Version: "2.31.0-1"}
		f.shipped(t, graph.Snapshot{
			Root:       root,
			Components: []graph.Described{urllib3Deb, requestsDeb, urllib3},
			Dependencies: []graph.Dependency{
				{Parent: root, Child: urllib3Deb},
				{Parent: root, Child: requestsDeb},
				{Parent: urllib3Deb, Child: urllib3},
				{Parent: requestsDeb, Child: urllib3},
			},
		})
		record := &distribution{says: func(graph.Component, []string) string { return debianFixed }}
		f.store.Distributing(record)
		onDeb := found(onBoth, urllib3Deb)
		onDeb.FixState, onDeb.FixedIn = finding.Unscheduled, ""
		f.applied(t, onDeb, found(onBoth, urllib3))
		for _, a := range record.asked {
			if slices.Contains(a.names, onBoth) {
				t.Errorf("%s's record was asked about %s, which is counted at python3-urllib3", a.installer, onBoth)
			}
		}
		at := [3]string{onBoth, "urllib3", "python3-requests"}
		if got, open := f.judgedRows(t)[at]; !open || got.state != finding.FixAtPackage {
			t.Errorf("%v is open %v at %q, want open at %s", at, open, got.state, finding.FixAtPackage)
		}
	})
}
