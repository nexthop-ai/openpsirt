// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"slices"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/sbom"
)

// throughOf reads the source package each open finding of an issue was
// matched through.
func throughOf(t *testing.T, f *fixture, issue string) []string {
	t.Helper()
	var through []*string
	if err := f.db.NewSelect().Table("finding").ColumnExpr(`"finding"."matched_through"`).
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "finding"."vulnerability_id"`).
		Where(`"v"."identifier" = ?`, issue).
		Where(`"finding"."closed_at" IS NULL`).
		Scan(t.Context(), &through); err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(through))
	for _, each := range through {
		if each == nil {
			out = append(out, "")
		} else {
			out = append(out, *each)
		}
	}
	return out
}

// filesOf reads the files an issue's record was last read as listing.
func filesOf(t *testing.T, f *fixture, issue string) []string {
	t.Helper()
	var id int64
	if err := f.db.NewSelect().Table("vulnerability").Column("id").
		Where(`"identifier" = ?`, issue).Scan(t.Context(), &id); err != nil {
		t.Fatal(err)
	}
	files, err := finding.ProgramFiles(t.Context(), f.db, []int64{id})
	if err != nil {
		t.Fatal(err)
	}
	return files[id]
}

func TestTheSourceAMatchWasMadeThroughIsKeptAndMoves(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.shipped(t, twoConsumers())
		through := found("CVE-2024-26600", teamd)
		through.MatchedThrough = "linux"
		own := found("CVE-2023-52603", swss)
		if _, err := f.store.Apply(t.Context(), f.build, f.run(t),
			[]finding.Reported{through, own}); err != nil {
			t.Fatal(err)
		}
		if got := throughOf(t, f, "CVE-2024-26600"); len(got) == 0 || got[0] != "linux" {
			t.Errorf("a match through the source reads as through %v, want linux", got)
		}
		if got := throughOf(t, f, "CVE-2023-52603"); len(got) == 0 || got[0] != "" {
			t.Errorf("a match on the package's own name reads as through %v, want none", got)
		}

		// The next scan matches the first on the package's own name, and the
		// open finding says so.
		through.MatchedThrough = ""
		if _, err := f.store.Apply(t.Context(), f.build, f.run(t),
			[]finding.Reported{through, own}); err != nil {
			t.Fatal(err)
		}
		if got := throughOf(t, f, "CVE-2024-26600"); len(got) == 0 || got[0] != "" {
			t.Errorf("a match that moved to the package's own name still reads as through %v", got)
		}
	})
}

func TestTheFilesAnIssuesRecordListsAreKeptAsTheRecordLastSaid(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.shipped(t, twoConsumers())
		listed := found("CVE-2024-26600", teamd)
		listed.RecordRead = true
		listed.RecordFiles = []string{"drivers/phy/ti/phy-omap-usb2.c", "drivers/phy/ti/phy-omap-usb2.c"}
		if _, err := f.store.Apply(t.Context(), f.build, f.run(t), []finding.Reported{listed}); err != nil {
			t.Fatal(err)
		}
		if got := filesOf(t, f, "CVE-2024-26600"); !slices.Equal(got, []string{"drivers/phy/ti/phy-omap-usb2.c"}) {
			t.Errorf("the issue lists %v, want the one file its record names", got)
		}

		// A run that read no records says nothing about the files.
		unread := found("CVE-2024-26600", teamd)
		if _, err := f.store.Apply(t.Context(), f.build, f.run(t), []finding.Reported{unread}); err != nil {
			t.Fatal(err)
		}
		if got := filesOf(t, f, "CVE-2024-26600"); len(got) != 1 {
			t.Errorf("a run reading no records left the issue listing %v", got)
		}

		// A record that lists none any more empties the list.
		emptied := found("CVE-2024-26600", teamd)
		emptied.RecordRead = true
		if _, err := f.store.Apply(t.Context(), f.build, f.run(t), []finding.Reported{emptied}); err != nil {
			t.Fatal(err)
		}
		if got := filesOf(t, f, "CVE-2024-26600"); len(got) != 0 {
			t.Errorf("a record listing nothing left the issue listing %v", got)
		}
	})
}

func TestTheNamesAMatchWasMadeUnderAreKeptAndMove(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.shipped(t, twoConsumers())
		type held struct {
			Names *string `bun:"matched_names"`
		}
		namesOf := func() []held {
			t.Helper()
			var names []held
			if err := f.db.NewSelect().Table("finding").Column("matched_names").
				Where(`"closed_at" IS NULL`).Scan(t.Context(), &names); err != nil {
				t.Fatal(err)
			}
			return names
		}
		under := found("CVE-2023-38039", teamd)
		for _, want := range []string{"haxx:libcurl", "curl:libcurl\nhaxx:libcurl", ""} {
			under.MatchedNames = want
			if _, err := f.store.Apply(t.Context(), f.build, f.run(t), []finding.Reported{under}); err != nil {
				t.Fatal(err)
			}
			names := namesOf()
			if len(names) == 0 {
				t.Fatal("nothing is open")
			}
			for _, one := range names {
				got := one.Names
				if (got == nil) != (want == "") || (got != nil && *got != want) {
					t.Errorf("an open finding holds %v, want %q", got, want)
				}
			}
		}
	})
}

// An earlier scan can record one identifier as an alias of another, and the
// next state each on a match of its own. They are one finding, and whichever
// the scanner reported last, it reads as the match under the component's own
// name.
func TestReportsOfOneIssueUnderTwoIdentifiersAreOneFinding(t *testing.T) {
	const advisory, cve = "GHSA-aaaa-bbbb-cccc", "CVE-2023-38039"
	const lines = `[{"version":"1.0","status":"unaffected"}]`
	report := func(identifier, names, unaffected string) finding.Reported {
		r := found(identifier, teamd)
		r.MatchedNames, r.Unaffected = names, unaffected
		return r
	}
	each(t, func(t *testing.T, f *fixture) {
		f.shipped(t, twoConsumers())
		known := found(cve, teamd)
		known.Issue.Aliases = []string{advisory}
		if _, err := f.store.Apply(t.Context(), f.build, f.run(t), []finding.Reported{known}); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			what     string
			reported []finding.Reported
			names    string
			open     bool
		}{
			{"its own name and another", []finding.Reported{
				report(advisory, "", ""), report(cve, "haxx:libcurl", "")}, "", true},
			{"two other names", []finding.Reported{
				report(advisory, "haxx:libcurl", ""), report(cve, "curl:libcurl", "")},
				"curl:libcurl\nhaxx:libcurl", true},
			{"a record excluding its own name alone", []finding.Reported{
				report(cve, "", lines), report(advisory, "haxx:libcurl", "")}, "", true},
			{"a record excluding both", []finding.Reported{
				report(cve, "", lines), report(advisory, "haxx:libcurl", lines)}, "", false},
		} {
			for _, order := range []string{"as listed", "reversed"} {
				if _, err := f.store.Apply(t.Context(), f.build, f.run(t), c.reported); err != nil {
					t.Fatal(err)
				}
				var rows []finding.Finding
				if err := f.db.NewSelect().Model(&rows).Where(`"closed_at" IS NULL`).Scan(t.Context()); err != nil {
					t.Fatal(err)
				}
				if (len(rows) > 0) != c.open {
					t.Errorf("%s, %s: %d findings open, want open to be %v", c.what, order, len(rows), c.open)
				}
				for _, row := range rows {
					if row.MatchedNames != c.names {
						t.Errorf("%s, %s: matched under %q, want %q", c.what, order, row.MatchedNames, c.names)
					}
				}
				slices.Reverse(c.reported)
			}
		}
	})
}

// One component's match under its own name says nothing of another's.
func TestAMatchAtOneComponentLeavesAnothersUnderAnotherNameOpen(t *testing.T) {
	const cve = "CVE-2023-38039"
	each(t, func(t *testing.T, f *fixture) {
		f.shipped(t, twoConsumers())
		renamed := found(cve, teamd)
		renamed.MatchedNames = "haxx:libcurl"
		if _, err := f.store.Apply(t.Context(), f.build, f.run(t),
			[]finding.Reported{found(cve, swss), renamed}); err != nil {
			t.Fatal(err)
		}
		var rows []struct {
			Component string  `bun:"component"`
			Names     *string `bun:"names"`
		}
		if err := f.db.NewSelect().TableExpr(`"finding" AS "f"`).
			Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
			ColumnExpr(`"c"."name" AS "component", "f"."matched_names" AS "names"`).
			Where(`"f"."closed_at" IS NULL`).OrderExpr(`"c"."name"`).Scan(t.Context(), &rows); err != nil {
			t.Fatal(err)
		}
		if len(rows) != 2 || rows[0].Component != swss.Name || rows[0].Names != nil ||
			rows[1].Component != teamd.Name || rows[1].Names == nil || *rows[1].Names != "haxx:libcurl" {
			t.Errorf("open as %+v, want one at each component, the second under haxx:libcurl", rows)
		}
	})
}

// A claim that a patch fixes an issue names it by one identifier. The finding
// answers to the identifiers of every match it was made by.
func TestAFindingAnswersToTheIdentifiersOfEveryMatch(t *testing.T) {
	const advisory, cve = "GHSA-aaaa-bbbb-cccc", "CVE-2023-38039"
	each(t, func(t *testing.T, f *fixture) {
		f.shipped(t, twoConsumers())
		known := found(cve, teamd)
		known.Issue.Aliases = []string{advisory}
		if _, err := f.store.Apply(t.Context(), f.build, f.run(t), []finding.Reported{known}); err != nil {
			t.Fatal(err)
		}
		f.claimed(t, aClaim(cve, sbom.AlreadyFixed, teamd, sbom.FromPedigree))
		renamed := found(cve, teamd)
		renamed.MatchedNames = "haxx:libcurl"
		if _, err := f.store.Apply(t.Context(), f.build, f.run(t),
			[]finding.Reported{found(advisory, teamd), renamed}); err != nil {
			t.Fatal(err)
		}
		open, err := f.db.NewSelect().Table("finding").Where(`"closed_at" IS NULL`).Count(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if open != 0 {
			t.Errorf("%d findings are open that the build's patch for %s fixes", open, cve)
		}
	})
}
