// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package notify_test

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/notify"
	"github.com/nexthop-ai/openpsirt/internal/setting"
)

func TestSomebodyJustAddedIsNotAlreadyAbsent(t *testing.T) {
	// The threshold runs from when somebody was added where they have never
	// signed in. Compared against the moment alone, an administrator adding a
	// colleague and assigning them something would raise an alert about them
	// in the same breath.
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		db := w.DB
		ctx := t.Context()
		hush := slog.New(slog.NewTextHandler(io.Discard, nil))

		rights := access.NewStore(db.DB)
		admin, err := rights.Ensure(ctx, "admin@example.com", "Admin", new(true), nil)
		if err != nil {
			t.Fatal(err)
		}
		// Added a moment ago, has never signed in, and holding something.
		fresh, err := rights.Ensure(ctx, "fresh@example.com", "Fresh Start", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		assignOne(t, w, fresh.PartyID)

		if _, _, err := notify.NewWatch(db.DB, hush).Once(ctx); err != nil {
			t.Fatal(err)
		}
		items, _, err := notify.NewStore(db.DB).Waiting(ctx,
			access.NewPerson(admin.ID, admin.Identity, true, nil, 0), 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range items {
			if item.Kind == notify.HoldingAbsent {
				t.Errorf("somebody added a moment ago was raised as absent: %q", item.Body)
			}
		}
	})
}

// assignOne records one open finding held by somebody, which is the least that
// makes them a person holding work. The holder is their party, which is what an
// assignment names.
func assignOne(t *testing.T, w *fixture.World, holder int64) {
	t.Helper()
	db := w.DB
	ctx := t.Context()
	build := w.Build
	named, err := finding.NewVulnerabilities(db.DB).Intern(ctx, []finding.Named{
		{Identifier: "CVE-2026-1", Severity: "high"},
	})
	if err != nil {
		t.Fatal(err)
	}
	component := &graph.Component{
		Identity: "c1", Name: "libnl-3-200", Version: "3.7.0",
		Purl: "pkg:deb/debian/libnl@3.7.0",
	}
	if _, err := db.DB.NewInsert().Model(component).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range named {
		row := &finding.Finding{
			BuildID: build.ID, Kind: finding.Vulnerable, VulnerabilityID: id,
			Visibility: access.Public, ComponentID: component.ID,
			OccurrenceIdentity: "place-1", Urgency: 1,
			OpenedAt: time.Now().UTC(), AssignedTo: &holder,
		}
		if _, err := db.DB.NewInsert().Model(row).Exec(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSomebodyAwayHoldingWorkIsRaisedAndAnIdleAccountIsNot(t *testing.T) {
	// and both halves of it. An account nobody has used in a month is
	// harmless if it holds nothing; work stuck behind somebody who is not
	// here is the problem, and this is the prompt that makes an
	// administrator realize they have gone.
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		db := w.DB
		ctx := t.Context()
		hush := slog.New(slog.NewTextHandler(io.Discard, nil))

		rights := access.NewStore(db.DB)
		admin, err := rights.Ensure(ctx, "admin@example.com", "Admin", new(true), nil)
		if err != nil {
			t.Fatal(err)
		}
		away, err := rights.Ensure(ctx, "away@example.com", "Ana Away", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Away just as long, and holding nothing. An idle account is not an
		// alert; it is an account.
		idle, err := rights.Ensure(ctx, "idle@example.com", "Ivan Idle", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Here yesterday and holding work, which is somebody doing their job.
		here, err := rights.Ensure(ctx, "here@example.com", "Hana Here", nil, nil)
		if err != nil {
			t.Fatal(err)
		}

		long := time.Now().UTC().Add(-30 * 24 * time.Hour)
		recent := time.Now().UTC().Add(-24 * time.Hour)
		for who, seen := range map[int64]time.Time{
			away.ID: long, idle.ID: long, here.ID: recent, admin.ID: recent,
		} {
			if _, err := db.DB.NewUpdate().Table("person").
				Set(`"last_seen_at" = ?`, seen).Where(`"id" = ?`, who).Exec(ctx); err != nil {
				t.Fatal(err)
			}
		}

		// A build with two findings, one held by each of the two who hold any.
		build := w.Build
		issues := finding.NewVulnerabilities(db.DB)
		named, err := issues.Intern(ctx, []finding.Named{
			{Identifier: "CVE-2026-1", Severity: "high"},
			{Identifier: "CVE-2026-2", Severity: "high"},
		})
		if err != nil {
			t.Fatal(err)
		}
		component := &graph.Component{
			Identity: "c1", Name: "libnl-3-200", Version: "3.7.0",
			Purl: "pkg:deb/debian/libnl@3.7.0",
		}
		if _, err := db.DB.NewInsert().Model(component).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		holder := map[string]int64{"CVE-2026-1": away.PartyID, "CVE-2026-2": here.PartyID}
		for identifier, id := range named {
			held := holder[identifier]
			row := &finding.Finding{
				BuildID: build.ID, Kind: finding.Vulnerable, VulnerabilityID: id,
				Visibility: access.Public, ComponentID: component.ID,
				OccurrenceIdentity: "place-" + identifier, Urgency: 1,
				OpenedAt: time.Now().UTC(), AssignedTo: &held,
			}
			if _, err := db.DB.NewInsert().Model(row).Exec(ctx); err != nil {
				t.Fatal(err)
			}
		}

		watch := notify.NewWatch(db.DB, hush)
		if _, _, err := watch.Once(ctx); err != nil {
			t.Fatal(err)
		}

		items, _, err := notify.NewStore(db.DB).Waiting(ctx,
			access.NewPerson(admin.ID, admin.Identity, true, nil, 0), 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		var said []string
		for _, item := range items {
			if item.Kind == notify.HoldingAbsent {
				said = append(said, item.Body)
			}
		}
		if len(said) != 1 {
			t.Fatalf("raised %d absences, want the one person away and holding work: %v", len(said), said)
		}
		// The sentence the decision asks for: who, how long, and how much.
		for _, want := range []string{"Ana Away", "4 weeks", "1 item"} {
			if !contains(said[0], want) {
				t.Errorf("the alert does not say %q: %q", want, said[0])
			}
		}

		// Running it again says the same thing, so nothing opens twice.
		if opened, _, err := watch.Once(ctx); err != nil || opened != 0 {
			t.Errorf("a second sweep opened %d (err %v), want nothing", opened, err)
		}

		// They come back, and the condition clears itself — nobody dismisses
		// it, which is what makes these conditions rather than events.
		if _, err := db.DB.NewUpdate().Table("person").
			Set(`"last_seen_at" = ?`, time.Now().UTC()).
			Where(`"id" = ?`, away.ID).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		if _, cleared, err := watch.Once(ctx); err != nil || cleared != 1 {
			t.Errorf("after they signed in: cleared %d (err %v), want 1", cleared, err)
		}
	})
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}

// An absence under a day is said as the smallest true thing, never as "0 days".
func TestAnAbsenceShorterThanADayIsSaidPlainly(t *testing.T) {
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		db := w.DB
		ctx := t.Context()
		hush := slog.New(slog.NewTextHandler(io.Discard, nil))
		if _, _, err := setting.NewStore(db.DB).Change(ctx, setting.AbsentAfter, "12h"); err != nil {
			t.Fatal(err)
		}

		rights := access.NewStore(db.DB)
		admin, err := rights.Ensure(ctx, "admin@example.com", "Admin", new(true), nil)
		if err != nil {
			t.Fatal(err)
		}
		away, err := rights.Ensure(ctx, "away@example.com", "Ana Away", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.DB.NewUpdate().Table("person").
			Set(`"last_seen_at" = ?`, time.Now().UTC().Add(-13*time.Hour)).
			Where(`"id" = ?`, away.ID).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		assignOne(t, w, away.PartyID)

		if _, _, err := notify.NewWatch(db.DB, hush).Once(ctx); err != nil {
			t.Fatal(err)
		}
		items, _, err := notify.NewStore(db.DB).Waiting(ctx,
			access.NewPerson(admin.ID, admin.Identity, true, nil, 0), 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		var said []string
		for _, item := range items {
			if item.Kind == notify.HoldingAbsent {
				said = append(said, item.Body)
			}
		}
		if len(said) != 1 {
			t.Fatalf("raised %d absences, want the one: %v", len(said), said)
		}
		if contains(said[0], "0 days") || !contains(said[0], "for a day") {
			t.Errorf("an absence of thirteen hours reads %q, want it said as a day", said[0])
		}
	})
}

// An open report counts as one piece of work its holder holds, and a judged
// one counts as nothing: somebody away holding only reports is raised, and
// somebody holding a finding and a report holds two items.
func TestSomebodyAwayHoldingOnlyReportsIsRaised(t *testing.T) {
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		db := w.DB
		ctx := t.Context()
		hush := slog.New(slog.NewTextHandler(io.Discard, nil))

		rights := access.NewStore(db.DB)
		admin, err := rights.Ensure(ctx, "admin@example.com", "Admin", new(true), nil)
		if err != nil {
			t.Fatal(err)
		}
		reports, err := rights.Ensure(ctx, "reports@example.com", "Rita Reports", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		both, err := rights.Ensure(ctx, "both@example.com", "Bo Both", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		long := time.Now().UTC().Add(-30 * 24 * time.Hour)
		for _, who := range []int64{reports.ID, both.ID} {
			if _, err := db.DB.NewUpdate().Table("person").
				Set(`"last_seen_at" = ?`, long).Where(`"id" = ?`, who).Exec(ctx); err != nil {
				t.Fatal(err)
			}
		}

		now := time.Now().UTC().Truncate(time.Microsecond)
		report := func(reference string, holder int64, judged bool) {
			t.Helper()
			row := &finding.FlawReport{
				Reference: reference, ProductID: w.Product.ID, ReportedProblem: "A report.",
				RecordedBy: admin.ID, RecordedAt: now, AssignedTo: &holder, AssignedAt: &now,
			}
			if judged {
				row.EvaluatedAt, row.EvaluatedBy = &now, &admin.ID
			}
			if _, err := db.DB.NewInsert().Model(row).Exec(ctx); err != nil {
				t.Fatal(err)
			}
		}
		report("SONIC-R-2026-000001", reports.PartyID, false)
		report("SONIC-R-2026-000002", reports.PartyID, true)
		report("SONIC-R-2026-000003", both.PartyID, false)
		assignOne(t, w, both.PartyID)

		if _, _, err := notify.NewWatch(db.DB, hush).Once(ctx); err != nil {
			t.Fatal(err)
		}
		items, _, err := notify.NewStore(db.DB).Waiting(ctx,
			access.NewPerson(admin.ID, admin.Identity, true, nil, 0), 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		said := map[string]string{}
		for _, item := range items {
			if item.Kind != notify.HoldingAbsent {
				continue
			}
			for _, name := range []string{"Rita Reports", "Bo Both"} {
				if contains(item.Body, name) {
					said[name] = item.Body
				}
			}
		}
		for name, want := range map[string]string{"Rita Reports": "1 item", "Bo Both": "2 items"} {
			if !contains(said[name], want) {
				t.Errorf("the alert about %s says %q, want %q", name, said[name], want)
			}
		}
	})
}

func TestWorkCountedAtItsPackageIsNotHeldAgainstSomebodyAway(t *testing.T) {
	// One issue at a deb and at the Python package the deb installed is one
	// piece of work, so somebody away holding both holds one item.
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		db := w.DB
		ctx := t.Context()
		rights := access.NewStore(db.DB)
		admin, err := rights.Ensure(ctx, "admin@example.com", "Admin", new(true), nil)
		if err != nil {
			t.Fatal(err)
		}
		away, err := rights.Ensure(ctx, "away@example.com", "Ana Away", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.DB.NewUpdate().Table("person").
			Set(`"last_seen_at" = ?`, time.Now().UTC().Add(-30*24*time.Hour)).
			Where(`"id" = ?`, away.ID).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		named, err := finding.NewVulnerabilities(db.DB).Intern(ctx,
			[]finding.Named{{Identifier: "CVE-2025-66471", Severity: "high"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, held := range []struct {
			component graph.Component
			state     finding.FixState
		}{
			{graph.Component{Identity: "deb", Name: "python3-urllib3", Version: "2.3.0-3",
				Purl: "pkg:deb/debian/python3-urllib3@2.3.0-3"}, finding.Unscheduled},
			{graph.Component{Identity: "pypi", Name: "urllib3", Version: "2.3.0",
				Purl: "pkg:pypi/urllib3@2.3.0"}, finding.FixAtPackage},
		} {
			component := held.component
			if _, err := db.DB.NewInsert().Model(&component).Exec(ctx); err != nil {
				t.Fatal(err)
			}
			row := &finding.Finding{
				BuildID: w.Build.ID, Kind: finding.Vulnerable, VulnerabilityID: named["CVE-2025-66471"],
				Visibility: access.Public, ComponentID: component.ID, FixState: held.state,
				OccurrenceIdentity: "place-" + component.Identity, Urgency: 1,
				OpenedAt: time.Now().UTC(), AssignedTo: &away.PartyID,
			}
			if _, err := db.DB.NewInsert().Model(row).Exec(ctx); err != nil {
				t.Fatal(err)
			}
		}

		if _, _, err := notify.NewWatch(db.DB, slog.New(slog.NewTextHandler(io.Discard, nil))).Once(ctx); err != nil {
			t.Fatal(err)
		}
		items, _, err := notify.NewStore(db.DB).Waiting(ctx,
			access.NewPerson(admin.ID, admin.Identity, true, nil, 0), 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		var said []string
		for _, item := range items {
			if item.Kind == notify.HoldingAbsent {
				said = append(said, item.Body)
			}
		}
		if len(said) != 1 || !contains(said[0], "1 item") {
			t.Errorf("the absence says %q, want one item", said)
		}
	})
}
