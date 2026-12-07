// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package ingest_test

import (
	"reflect"
	"testing"
	"time"

	world "github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
)

// published records an issue as OSV answered it: published at at, or asked
// and given no date where at is zero.
func published(t *testing.T, w *world.World, identifier string, at time.Time) {
	t.Helper()
	q := w.DB.DB.NewUpdate().Table("vulnerability").Set(`"dates_asked_at" = ?`, time.Now().UTC()).
		Where(`"identifier" = ?`, identifier)
	if at.IsZero() {
		q = q.Set(`"published_at" = NULL`)
	} else {
		q = q.Set(`"published_at" = ?`, at)
	}
	res, err := q.Exec(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("dated %d issues named %s, want 1 (%v)", n, identifier, err)
	}
}

// issueID is the identifier of the issue stored under a name.
func issueID(t *testing.T, w *world.World, identifier string) int64 {
	t.Helper()
	var id int64
	if err := w.DB.DB.NewSelect().Table("vulnerability").Column("id").
		Where(`"identifier" = ?`, identifier).Scan(t.Context(), &id); err != nil {
		t.Fatal(err)
	}
	return id
}

// builtDaily reads the trend by build date daily from the earliest build
// time, every point kept, holding every issue the walk tells it counted to
// its points.
func builtDaily(t *testing.T, w *world.World, scope finding.Scope) *ingest.BuiltTrended {
	t.Helper()
	trended, err := ingest.NewStore(w.DB.DB).BuiltTrendRows(t.Context(), reader(w), scope, finding.Within{},
		finding.Daily, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if err := builtListedAsCounted(trended.Points, trended.Rows); err != nil {
		t.Error(err)
	}
	return trended
}

// dayOf is the index of the daily point holding a moment.
func dayOf(t *testing.T, points []finding.Point, at time.Time) int {
	t.Helper()
	end := at.UTC().Truncate(day).Add(day)
	for i, p := range points {
		if p.At.Equal(end) {
			return i
		}
	}
	t.Fatalf("no point ends at %v", end)
	return 0
}

func TestAnIssuePublishedAfterItsBuildArrivesAtItsPublicationByBuildDate(t *testing.T) {
	// A build made 60 days back is first uploaded and scanned two days back,
	// against today's data. One issue was published before the build, one 30
	// days back, after it; one OSV gave no date and one was never asked.
	world.Each(t, func(t *testing.T, w *world.World) {
		now := time.Now().UTC().Truncate(time.Second)
		u := &uploads{t: t, w: w, build: w.Build.ID, now: now}
		built, disclosed := now.Add(-60*day), now.Add(-30*day)
		u.upload(built, now.Add(-2*day), kernelOld, curl)
		u.scan(now.Add(-2*day+time.Minute),
			issue("CVE-2026-0001", "critical", kernelOld), issue("CVE-2026-0002", "high", kernelOld),
			issue("CVE-2026-0003", "high", curl), issue("CVE-2026-0004", "medium", curl))
		published(t, w, "CVE-2026-0001", disclosed)
		published(t, w, "CVE-2026-0002", built.Add(-10*day))
		published(t, w, "CVE-2026-0003", time.Time{})

		trended := builtDaily(t, w, finding.Scope{ProductID: &w.Product.ID})
		points := trended.Points
		atBuild, atDisclosure := dayOf(t, points, built), dayOf(t, points, disclosed)
		if p := points[atBuild]; p.Open != 3 || p.Baseline != 3 || p.New != 0 || p.FirstScans != 1 {
			t.Errorf("the build's day holds %d open, %d baseline, %d new from %d first uploads; want 3, 3, 0 and 1: "+
				"the issue published before it and the two undated ones", p.Open, p.Baseline, p.New, p.FirstScans)
		}
		if p := points[atDisclosure-1]; p.Open != 3 || p.New != 0 {
			t.Errorf("the day before the disclosure holds %d open and %d new, want 3 and 0", p.Open, p.New)
		}
		if p := points[atDisclosure]; p.Open != 4 || p.New != 1 || p.NewBySeverity["critical"] != 1 || p.Baseline != 0 {
			t.Errorf("the disclosure's day holds %d open, %d new (%v), %d baseline; want 4, 1 critical and 0",
				p.Open, p.New, p.NewBySeverity, p.Baseline)
		}
		var told []int64
		for _, m := range trended.Rows.Moves {
			if m.Move == finding.MovedNew {
				if m.Day != atDisclosure {
					t.Errorf("a new move is told at reading %d, want %d", m.Day, atDisclosure)
				}
				told = append(told, m.Moment.VulnerabilityID)
			}
		}
		if want := issueID(t, w, "CVE-2026-0001"); len(told) != 1 || told[0] != want {
			t.Errorf("the walk tells new issues %v, want the one disclosed after the build, %d", told, want)
		}
	})
}

func TestAnIssuePublishedOnItsBuildsFirstDayAfterTheBuildIsNew(t *testing.T) {
	// The second build's first upload was built at one in the morning, and
	// one of its issues was published at five: the inventory arrived without
	// it, so it is new on that day, beside the baseline of the other.
	world.Each(t, func(t *testing.T, w *world.World) {
		now := time.Now().UTC().Truncate(time.Second)
		a := &uploads{t: t, w: w, build: w.Build.ID, now: now}
		b := &uploads{t: t, w: w, build: w.BuildFor(w.Branch, w.Internal).ID, now: now}
		a.upload(now.Add(-60*day), now.Add(-9*day), curl)
		a.scan(now.Add(-9*day+time.Minute), issue("CVE-2026-0003", "high", curl))
		morning := now.Truncate(day).Add(-10*day + time.Hour)
		b.upload(morning, now.Add(-2*day), kernelOld)
		b.scan(now.Add(-2*day+time.Minute),
			issue("CVE-2026-0001", "critical", kernelOld), issue("CVE-2026-0002", "high", kernelOld))
		published(t, w, "CVE-2026-0001", morning.Add(4*time.Hour))
		published(t, w, "CVE-2026-0002", morning.Add(-day))

		points := builtDaily(t, w, finding.Scope{ProductID: &w.Product.ID}).Points
		if p := points[dayOf(t, points, morning)]; p.Open != 3 || p.Baseline != 1 || p.New != 1 || p.FirstScans != 1 {
			t.Errorf("the second build's first day holds %d open, %d baseline, %d new from %d first uploads; "+
				"want 3, 1, 1 and 1", p.Open, p.Baseline, p.New, p.FirstScans)
		}
	})
}

func TestABuildUploadedAndScannedDailyTrendsAlikeWithAndWithoutPublicationDates(t *testing.T) {
	// A build uploaded every day and scanned the same night: an issue
	// published on the third day is first seen by that night's scan, one
	// published long before is in every upload, and one is fixed by the
	// fourth day's kernel. Publication dates move nothing, because every
	// scan already ran after what it found was published.
	world.Each(t, func(t *testing.T, w *world.World) {
		now := time.Now().UTC().Truncate(time.Second)
		u := &uploads{t: t, w: w, build: w.Build.ID, now: now}
		base := now.Truncate(day).Add(-6 * day)
		for d := range 5 {
			on := base.Add(time.Duration(d) * day)
			kernel := kernelNew
			found := []finding.Reported{issue("CVE-2026-0002", "high", curl)}
			if d >= 2 {
				found = append(found, issue("CVE-2026-0001", "critical", curl))
			}
			if d < 3 {
				kernel = kernelOld
				found = append(found, issue("CVE-2026-0003", "medium", kernelOld))
			}
			u.upload(on.Add(2*time.Hour), on.Add(3*time.Hour), kernel, curl)
			u.scan(on.Add(23*time.Hour), found...)
		}
		scope := finding.Scope{ProductID: &w.Product.ID}
		undated := builtDaily(t, w, scope).Points
		published(t, w, "CVE-2026-0001", base.Add(2*day+10*time.Hour))
		published(t, w, "CVE-2026-0002", base.Add(-30*day))
		published(t, w, "CVE-2026-0003", base.Add(-30*day))
		dated := builtDaily(t, w, scope).Points

		if !reflect.DeepEqual(undated, dated) {
			t.Errorf("publication dates moved a daily scanned build's trend:\nundated %+v\ndated   %+v", undated, dated)
		}
		third := dayOf(t, dated, base.Add(2*day))
		if p := dated[third]; p.New != 1 || p.Open != 3 {
			t.Errorf("the third day holds %d open and %d new, want 3 and 1", p.Open, p.New)
		}
		if p := dated[third+1]; p.Corrected != 1 || p.Open != 2 {
			t.Errorf("the fourth day holds %d open and %d corrected, want 2 and 1", p.Open, p.Corrected)
		}
	})
}

func TestAnIssueSeenHereBeforeItsPublicationCountsFromTheSighting(t *testing.T) {
	// A build made 60 days back is scanned 50 days back, and the scan finds
	// an issue OSV publishes 40 days back: it counts from the scan, as new,
	// never from the publication.
	world.Each(t, func(t *testing.T, w *world.World) {
		now := time.Now().UTC().Truncate(time.Second)
		u := &uploads{t: t, w: w, build: w.Build.ID, now: now}
		seen := now.Add(-50 * day)
		u.upload(now.Add(-60*day), seen, kernelOld, curl)
		u.scan(seen.Add(time.Minute), issue("CVE-2026-0001", "critical", curl))
		published(t, w, "CVE-2026-0001", now.Add(-40*day))

		points := builtDaily(t, w, finding.Scope{ProductID: &w.Product.ID}).Points
		atSighting := dayOf(t, points, seen)
		if p := points[atSighting-1]; p.Open != 0 {
			t.Errorf("the day before the sighting holds %d open, want 0", p.Open)
		}
		if p := points[atSighting]; p.Open != 1 || p.New != 1 || p.Baseline != 0 {
			t.Errorf("the sighting's day holds %d open, %d new, %d baseline; want 1, 1 and 0",
				p.Open, p.New, p.Baseline)
		}
		if p := points[dayOf(t, points, now.Add(-40*day))]; p.Open != 1 || p.New != 0 {
			t.Errorf("the publication's day holds %d open and %d new, want 1 and 0", p.Open, p.New)
		}
	})
}

func TestAnIssueOnlyInAnUploadReplacedBeforeItsPublicationStillCounts(t *testing.T) {
	// The first upload's scan finds an issue at curl; an upload built two
	// days later drops curl before OSV publishes the issue. The issue counts
	// for the days the first upload was the build's.
	world.Each(t, func(t *testing.T, w *world.World) {
		now := time.Now().UTC().Truncate(time.Second)
		u := &uploads{t: t, w: w, build: w.Build.ID, now: now}
		seen := now.Add(-50 * day)
		u.upload(now.Add(-60*day), seen, kernelOld, curl)
		u.scan(seen.Add(time.Minute), issue("CVE-2026-0001", "critical", curl))
		replaced := now.Add(-48 * day)
		u.upload(replaced, now.Add(-45*day), kernelOld)
		u.scan(now.Add(-45*day + time.Minute))
		published(t, w, "CVE-2026-0001", now.Add(-30*day))

		points := builtDaily(t, w, finding.Scope{ProductID: &w.Product.ID}).Points
		if p := points[dayOf(t, points, seen)]; p.Open != 1 || p.New != 1 {
			t.Errorf("the sighting's day holds %d open and %d new, want 1 and 1", p.Open, p.New)
		}
		if p := points[dayOf(t, points, replaced)]; p.Open != 0 {
			t.Errorf("the replacing upload's day holds %d open, want 0", p.Open)
		}
	})
}
