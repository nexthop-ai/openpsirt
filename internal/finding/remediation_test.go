// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// closeIt marks every open row for one issue as closed, for a reason, at a
// moment — which is what a scan does, expressed directly so a test can put a
// fix a fortnight in the past.
func (f *fixture) closeIt(t *testing.T, issue string, because finding.Closure, at time.Time) {
	t.Helper()
	if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
		Set(`"closed_at" = ?`, at).
		Set(`"closed_because" = ?`, because).
		Where(`"vulnerability_id" = ?`, f.issueID(t, issue)).
		Where(`"closed_at" IS NULL`).
		Exec(t.Context()); err != nil {
		t.Fatalf("close %s: %v", issue, err)
	}
}

// aged moves when an issue's rows opened, so that a fix can have taken time.
func (f *fixture) aged(t *testing.T, issue string, at time.Time) {
	t.Helper()
	if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
		Set(`"opened_at" = ?`, at).
		Where(`"vulnerability_id" = ?`, f.issueID(t, issue)).
		Exec(t.Context()); err != nil {
		t.Fatalf("age %s: %v", issue, err)
	}
}

func TestAChurnedVersionIsNotCountedAsAFix(t *testing.T) {
	// and the rule that makes the whole figure worth having. A bump that
	// carried the issue with it closed one row and opened another with the
	// same flaw in it, and a scanner that stopped reporting something
	// explained nothing. Counting either as a fix measures churn and
	// reports it as progress — the number improves while nothing does.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		f.shipped(t, through(libnl))
		f.applied(t,
			found("CVE-2026-1", libnl),
			found("CVE-2026-2", libnl),
			found("CVE-2026-3", libnl),
		)
		now := time.Now().UTC()
		for _, issue := range []string{"CVE-2026-1", "CVE-2026-2", "CVE-2026-3"} {
			f.aged(t, issue, now.Add(-10*24*time.Hour))
		}
		// One genuinely fixed, one carried into the next version, one the
		// scanner simply stopped mentioning.
		f.closeIt(t, "CVE-2026-1", finding.Upgraded, now.Add(-24*time.Hour))
		f.closeIt(t, "CVE-2026-2", finding.Superseded, now.Add(-24*time.Hour))
		f.closeIt(t, "CVE-2026-3", finding.Unexplained, now.Add(-24*time.Hour))

		got, err := f.store.Remediation(ctx, f.holding(t, access.PublicRead),
			f.wholeProduct(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if got.Fixed != 1 {
			t.Errorf("counted %d fixes, want the one issue that actually went away", got.Fixed)
		}
	})
}

func TestHowLongAFixTookIsCountedPerIssueAndNotPerOccurrence(t *testing.T) {
	// One kernel flaw across sixty modules is one thing that was fixed. An
	// average weighted by how far a component fans out measures the dependency
	// graph rather than anybody's work.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		// The same library under two consumers, so one issue sits at two
		// occurrences and would be counted twice by a naive average.
		f.shipped(t, graph.Snapshot{
			Root:       root,
			Components: []graph.Described{swss, teamd, libnl},
			Dependencies: []graph.Dependency{
				{Parent: root, Child: swss}, {Parent: root, Child: teamd},
				{Parent: swss, Child: libnl}, {Parent: teamd, Child: libnl},
			},
		})
		f.foundOnLibnl(t)
		var occurrences int
		if err := f.db.DB.NewSelect().Model((*finding.Finding)(nil)).
			ColumnExpr("COUNT(*)").Where(`"closed_at" IS NULL`).Scan(ctx, &occurrences); err != nil {
			t.Fatal(err)
		}
		if occurrences < 2 {
			t.Fatalf("the fixture put this at %d occurrences, want more than one", occurrences)
		}

		now := time.Now().UTC()
		f.aged(t, "CVE-2026-1", now.Add(-10*24*time.Hour))
		f.closeIt(t, "CVE-2026-1", finding.Upgraded, now)

		got, err := f.store.Remediation(ctx, f.holding(t, access.PublicRead),
			f.wholeProduct(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if got.Fixed != 1 {
			t.Errorf("one issue at %d occurrences counted as %d fixes", occurrences, got.Fixed)
		}
		// Ten days, however many occurrences it sat at.
		for band, took := range got.TimeToFix {
			if took < 9*24*time.Hour || took > 11*24*time.Hour {
				t.Errorf("%s took %s, want about ten days", band, took)
			}
		}
	})
}

func TestWhatIsAgingIsCountedInTheBucketsPeopleAskIn(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		f.shipped(t, through(libnl))
		f.applied(t, found("CVE-2026-1", libnl), found("CVE-2026-2", libnl))
		now := time.Now().UTC()
		f.aged(t, "CVE-2026-1", now.Add(-2*24*time.Hour))
		f.aged(t, "CVE-2026-2", now.Add(-120*24*time.Hour))

		got, err := f.store.Remediation(ctx, f.holding(t, access.PublicRead),
			f.wholeProduct(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		for _, bucket := range got.Aging {
			counts[bucket.Label] = bucket.Open
		}
		if counts["under a week"] != 1 {
			t.Errorf("a two-day-old issue landed in %v", counts)
		}
		if counts["over three months"] != 1 {
			t.Errorf("a four-month-old issue landed in %v", counts)
		}
	})
}

func TestEachAgingBucketNamesBothEndsOfItsStretch(t *testing.T) {
	// A link from a bucket asks the list for the same stretch, which it can
	// only do knowing where the stretch ends as well as where it starts.
	each(t, func(t *testing.T, f *fixture) {
		got, err := f.store.Remediation(t.Context(), f.holding(t, access.PublicRead),
			f.wholeProduct(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Aging) < 2 {
			t.Fatalf("%d buckets, so nothing here is checked", len(got.Aging))
		}
		for at, bucket := range got.Aging {
			if at == len(got.Aging)-1 {
				if bucket.Until != 0 {
					t.Errorf("the last bucket ends at %d days, want no end", bucket.Until)
				}
				continue
			}
			if next := got.Aging[at+1]; bucket.Until != next.Days {
				t.Errorf("%q ends at %d days and %q starts at %d",
					bucket.Label, bucket.Until, next.Label, next.Days)
			}
		}
	})
}

func TestSomebodyWhoReadsNothingMeasuresNothing(t *testing.T) {
	// The same rule as every other aggregate: a figure is over what the
	// asker may see, and it is the data layer that decides.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		f.shipped(t, through(libnl))
		f.foundOnLibnl(t)
		f.aged(t, "CVE-2026-1", time.Now().UTC().Add(-5*24*time.Hour))
		f.closeIt(t, "CVE-2026-1", finding.Upgraded, time.Now().UTC())

		stranger := access.NewPerson(9, "nobody@example.com", false,
			map[int64][]access.Role{f.productID + 999: {access.PublicRead}}, 0)
		got, err := f.store.Remediation(ctx, stranger, finding.Scope{}, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if got != nil && got.Fixed != 0 {
			t.Errorf("somebody holding nothing here was told about %d fixes", got.Fixed)
		}
	})
}

func TestAnIssueIsFixedInThePeriodItsLastOccurrenceClosed(t *testing.T) {
	// An issue at two occurrences: one fixed in the window with the other still
	// open is not fixed, one whose second occurrence closes after the window is
	// not fixed in it, and one whose second occurrence closes in the window is
	// fixed there, timed from its first occurrence opening. One whose
	// occurrence in the window is out of the reader's reach is timed by what
	// the reader reads, and its last readable occurrence closed before the
	// window.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		f.shipped(t, graph.Snapshot{
			Root:       root,
			Components: []graph.Described{swss, teamd, libnl},
			Dependencies: []graph.Dependency{
				{Parent: root, Child: swss}, {Parent: root, Child: teamd},
				{Parent: swss, Child: libnl}, {Parent: teamd, Child: libnl},
			},
		})
		f.applied(t, found("CVE-2026-1", libnl), found("CVE-2026-2", libnl),
			found("CVE-2026-3", libnl), found("CVE-2026-4", libnl))
		now := time.Now().UTC()
		since, until := now.Add(-7*24*time.Hour), now.Add(-12*time.Hour)
		closeOne := func(t *testing.T, issue string, at time.Time) {
			t.Helper()
			var id int64
			if err := f.db.DB.NewSelect().Model((*finding.Finding)(nil)).Column("id").
				Where(`"vulnerability_id" = ?`, f.issueID(t, issue)).
				Where(`"closed_at" IS NULL`).OrderExpr(`"id"`).Limit(1).Scan(ctx, &id); err != nil {
				t.Fatal(err)
			}
			if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
				Set(`"closed_at" = ?`, at).Set(`"closed_because" = ?`, finding.Upgraded).
				Where(`"id" = ?`, id).Exec(ctx); err != nil {
				t.Fatal(err)
			}
		}
		for _, issue := range []string{"CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-4"} {
			f.aged(t, issue, now.Add(-30*24*time.Hour))
		}
		// The first: one occurrence fixed in the window, the other open.
		closeOne(t, "CVE-2026-1", now.Add(-24*time.Hour))
		// The second: one occurrence fixed before the window, the other in it.
		closeOne(t, "CVE-2026-2", now.Add(-20*24*time.Hour))
		closeOne(t, "CVE-2026-2", now.Add(-24*time.Hour))
		// The third: one occurrence fixed in the window, the other after it ends.
		closeOne(t, "CVE-2026-3", now.Add(-24*time.Hour))
		closeOne(t, "CVE-2026-3", now.Add(-time.Hour))
		// The fourth: one occurrence fixed before the window, the other in it and
		// undisclosed, so a reader of disclosed findings saw its last fix
		// before the window.
		closeOne(t, "CVE-2026-4", now.Add(-20*24*time.Hour))
		closeOne(t, "CVE-2026-4", now.Add(-24*time.Hour))
		if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
			Set(`"visibility" = ?`, access.Private).
			Where(`"vulnerability_id" = ?`, f.issueID(t, "CVE-2026-4")).
			Where(`"closed_at" >= ?`, since).Exec(ctx); err != nil {
			t.Fatal(err)
		}

		got, err := f.store.Remediation(ctx, f.holding(t, access.PublicRead),
			f.wholeProduct(), since, until)
		if err != nil {
			t.Fatal(err)
		}
		if got.Fixed != 1 {
			t.Errorf("counted %d fixes, want the one issue whose last occurrence closed in the window", got.Fixed)
		}
		for band, took := range got.TimeToFix {
			if took < 28*24*time.Hour || took > 30*24*time.Hour {
				t.Errorf("%s took %s, want about twenty-nine days", band, took)
			}
		}
	})
}

// An issue open only in a product the scope leaves out is fixed in the
// product asked about.
func TestAnIssueOpenOnlyOutsideTheScopeIsFixedInIt(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		f.shipped(t, twoConsumers())
		f.applied(t, found("CVE-2026-1", libnl))
		now := time.Now().UTC()
		f.aged(t, "CVE-2026-1", now.Add(-10*24*time.Hour))
		var open []finding.Finding
		if err := f.db.DB.NewSelect().Model(&open).
			Where(`"vulnerability_id" = ?`, f.issueID(t, "CVE-2026-1")).Scan(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
			Set(`"closed_at" = ?`, now.Add(-24*time.Hour)).Set(`"closed_because" = ?`, finding.Upgraded).
			Where(`"vulnerability_id" = ?`, f.issueID(t, "CVE-2026-1")).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		// The same issue, open in a build of another product.
		places := catalog.NewStore(f.db.DB)
		other, err := places.DeclareProduct(ctx, "edge-router", "Edge")
		if err != nil {
			t.Fatal(err)
		}
		branch, err := places.DeclareBranchOrTag(ctx, other.ID, "main", catalog.Branch, nil)
		if err != nil {
			t.Fatal(err)
		}
		variant, err := places.DeclareVariant(ctx, other.ID, "base", true)
		if err != nil {
			t.Fatal(err)
		}
		build, err := places.BuildFor(ctx, branch.ID, variant.ID)
		if err != nil {
			t.Fatal(err)
		}
		elsewhere := open[0]
		elsewhere.ID, elsewhere.BuildID, elsewhere.ClosedAt, elsewhere.ClosedBecause = 0, build.ID, nil, ""
		elsewhere.ClosedRunID = nil
		if _, err := f.db.DB.NewInsert().Model(&elsewhere).Exec(ctx); err != nil {
			t.Fatal(err)
		}

		who := f.holdingIn(t, []int64{f.productID, other.ID}, access.PublicRead)
		for _, listed := range []bool{true, false} {
			if !listed {
				// Past the bound, the issues closing are asked as a subquery.
				finding.ListClosingAtMost(t, 0)
			}
			got, err := f.store.Remediation(ctx, who, f.wholeProduct(), now.Add(-7*24*time.Hour), time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if got.Fixed != 1 {
				t.Errorf("listed %v: %d fixed in the product, want the issue open only in another product counted",
					listed, got.Fixed)
			}
		}
		if everywhere, err := f.store.Remediation(ctx, who, finding.Scope{}, now.Add(-7*24*time.Hour),
			time.Time{}); err != nil || everywhere.Fixed != 0 {
			t.Errorf("%v fixed across both products (%v), want none while it is open in one", everywhere, err)
		}
	})
}

// A product holding no build holds no fix, whatever another product fixed.
func TestAProductWithNoBuildFixesNothing(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		f.shipped(t, twoConsumers())
		f.applied(t, found("CVE-2026-1", libnl))
		now := time.Now().UTC()
		f.aged(t, "CVE-2026-1", now.Add(-10*24*time.Hour))
		if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
			Set(`"closed_at" = ?`, now.Add(-24*time.Hour)).Set(`"closed_because" = ?`, finding.Upgraded).
			Where(`"vulnerability_id" = ?`, f.issueID(t, "CVE-2026-1")).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		empty, err := catalog.NewStore(f.db.DB).DeclareProduct(ctx, "edge-router", "Edge")
		if err != nil {
			t.Fatal(err)
		}
		who := f.holdingIn(t, []int64{f.productID, empty.ID}, access.PublicRead)
		got, err := f.store.Remediation(ctx, who, finding.Scope{ProductID: &empty.ID},
			now.Add(-7*24*time.Hour), time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if got.Fixed != 0 {
			t.Errorf("%d fixed in a product with no build, want none", got.Fixed)
		}
	})
}

// An occurrence the reader may not read keeps no issue from being fixed for
// them: an issue fixed at its disclosed occurrence and still open at an
// undisclosed one is a fix to a reader of disclosed findings, and open to a
// reader of both.
func TestAnIssueOpenOnlyOutOfTheReadersReachIsFixedForThem(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		f.shipped(t, graph.Snapshot{
			Root:       root,
			Components: []graph.Described{swss, teamd, libnl},
			Dependencies: []graph.Dependency{
				{Parent: root, Child: swss}, {Parent: root, Child: teamd},
				{Parent: swss, Child: libnl}, {Parent: teamd, Child: libnl},
			},
		})
		f.applied(t, found("CVE-2026-1", libnl))
		now := time.Now().UTC()
		f.aged(t, "CVE-2026-1", now.Add(-10*24*time.Hour))
		var ids []int64
		if err := f.db.DB.NewSelect().Model((*finding.Finding)(nil)).Column("id").
			Where(`"vulnerability_id" = ?`, f.issueID(t, "CVE-2026-1")).
			OrderExpr(`"id"`).Scan(ctx, &ids); err != nil {
			t.Fatal(err)
		}
		if len(ids) < 2 {
			t.Fatalf("the fixture put the issue at %d occurrences, want two", len(ids))
		}
		if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
			Set(`"closed_at" = ?`, now.Add(-24*time.Hour)).Set(`"closed_because" = ?`, finding.Upgraded).
			Where(`"id" = ?`, ids[0]).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
			Set(`"visibility" = ?`, access.Private).Where(`"id" = ?`, ids[1]).Exec(ctx); err != nil {
			t.Fatal(err)
		}

		for _, asked := range []struct {
			roles []access.Role
			want  int
		}{
			{[]access.Role{access.PublicRead}, 1},
			{[]access.Role{access.PublicRead, access.PrivateRead}, 0},
		} {
			got, err := f.store.Remediation(ctx, f.holding(t, asked.roles...),
				f.wholeProduct(), now.Add(-7*24*time.Hour), time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if got.Fixed != asked.want {
				t.Errorf("a reader holding %v counted %d fixes, want %d", asked.roles, got.Fixed, asked.want)
			}
		}
	})
}
