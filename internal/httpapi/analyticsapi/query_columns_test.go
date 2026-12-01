// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// openedDaysBack moves when one issue's findings opened.
func openedDaysBack(t *testing.T, r *httpapitest.Reach, identifier string, days int) {
	t.Helper()
	if _, err := r.DB.DB.NewUpdate().Table("finding").
		Set(`"opened_at" = ?`, time.Now().UTC().AddDate(0, 0, -days)).
		Where(`"vulnerability_id" IN (SELECT "id" FROM "vulnerability" WHERE "identifier" = ?)`, identifier).
		Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestTheBacklogHoldsDismissedIssuesInAColumnOfTheirOwn(t *testing.T) {
	// CVE-2026-1000 is dismissed today, and CVE-2026-9999 is left: both are
	// open, one is off the backlog a burndown draws.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		openedTenDaysBack(t, r)
		decision, _ := r.Claimed(t, "triager", "CVE-2026-1000", "linux-image", httpapitest.Dismissal)
		r.Agreed(t, decision)
		today := time.Now().UTC().Format(time.DateOnly)
		const backlog = `{"from":"backlog","measures":["issues_at_components"],"every":{"column":"as_of","unit":"day","last":1}%s}`
		for where, want := range map[string][]string{
			``: {today + " 2"},
			`,"where":[{"field":"dismissed","values":[false]}]`: {today + " 1"},
			`,"where":[{"field":"dismissed","values":[true]}]`:  {today + " 1"},
			`,"by":["dismissed"]`:                               {today + " false 1", today + " true 1"},
			`,"by":["dismissed","severity"],"where":[{"field":"dismissed","values":[true]}]`: {
				today + " true critical 0", today + " true high 0", today + " true medium 0", today + " true low 1"},
		} {
			got := askOver(t, r, "private", fmt.Sprintf(backlog, where))
			if !slices.Equal(got.cells(), want) {
				t.Errorf("the backlog%s answered %v, want %v", where, got.cells(), want)
			}
			// The pace is the backlog a burndown draws, so it is stated only
			// where the query keeps that backlog alone.
			if paced := got.Notes.Rate != nil; paced != (where == `,"where":[{"field":"dismissed","values":[false]}]`) {
				t.Errorf("the backlog%s states a pace: %v", where, paced)
			}
		}
		moves := askOver(t, r, "private", `{"from":"moves","measures":["moves"],"where":[{"field":"move","values":["dismissed"]}],`+
			`"every":{"column":"moved_at","unit":"day","last":1}}`)
		if !slices.Equal(moves.cells(), []string{today + " 1"}) {
			t.Errorf("today's dismissals answered %v, want the one", moves.cells())
		}
	})
}

func TestTheBacklogByBuildDateReadsEachPeriodAtItsNewestBuild(t *testing.T) {
	// The one upload states it was built three days back, so every day from
	// then holds what it holds, and its first day holds its arrival.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		built := time.Now().UTC().AddDate(0, 0, -3)
		if _, err := r.DB.DB.NewUpdate().Table("scan").Set(`"built_at" = ?`, built).Where("1 = 1").
			Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		day := func(back int) string { return time.Now().UTC().AddDate(0, 0, -back).Format(time.DateOnly) }

		backlog := askOver(t, r, "private", `{"from":"backlog","measures":["issues_at_components"],`+
			`"every":{"column":"built_at","unit":"day","last":5}}`)
		if want := []string{day(4) + " 0", day(3) + " 2", day(2) + " 2", day(1) + " 2", day(0) + " 2"}; !slices.Equal(backlog.cells(), want) {
			t.Errorf("the backlog by build date answered %v, want %v", backlog.cells(), want)
		}
		from := askOver(t, r, "private", `{"from":"backlog","measures":["issues_at_components"],"by":["severity"],`+
			`"where":[{"field":"severity","values":["critical","high"]}],"every":{"column":"built_at","unit":"day"}}`)
		if want := []string{
			day(3) + " critical 0", day(3) + " high 1", day(2) + " critical 0", day(2) + " high 1",
			day(1) + " critical 0", day(1) + " high 1", day(0) + " critical 0", day(0) + " high 1",
		}; !slices.Equal(from.cells(), want) || from.Notes.DayZero != day(3) {
			t.Errorf("high and worse by build date from the first build answered %v from %s, want %v from %s",
				from.cells(), from.Notes.DayZero, want, day(3))
		}
		moves := askOver(t, r, "private", `{"from":"moves","measures":["moves"],"by":["move"],`+
			`"where":[{"field":"move","values":["new","baseline"]}],"every":{"column":"built_at","unit":"day","last":4}}`)
		if want := []string{
			day(3) + " new 0", day(3) + " baseline 2", day(2) + " new 0", day(2) + " baseline 0",
			day(1) + " new 0", day(1) + " baseline 0", day(0) + " new 0", day(0) + " baseline 0",
		}; !slices.Equal(moves.cells(), want) {
			t.Errorf("moves by build date answered %v, want %v", moves.cells(), want)
		}

		// Yesterday's upload moves the kernel past both issues, and today's
		// moves it back: two fixed, then two returned.
		upload := func(hash, version string, back int, reported []finding.Reported) {
			kernel := graph.Described{Purl: "pkg:deb/debian/linux-image@" + version, Name: "linux-image", Version: version}
			_, scan := r.ScanAt(t, httpapitest.SeededBuild, hash, graph.Snapshot{
				Root: httpapitest.SeededRoot, Components: []graph.Described{kernel},
				Dependencies: []graph.Dependency{{Parent: httpapitest.SeededRoot, Child: kernel}},
			}, reported)
			if _, err := r.DB.DB.NewUpdate().Table("scan").Set(`"built_at" = ?`, time.Now().UTC().AddDate(0, 0, -back)).
				Where(`"id" = ?`, scan).Exec(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		upload("kernel-moved", "5.11", 1, nil)
		back := graph.Described{Purl: "pkg:deb/debian/linux-image@5.10", Name: "linux-image", Version: "5.10"}
		upload("kernel-back", "5.10", 0, []finding.Reported{
			{Issue: finding.Named{Identifier: "CVE-2026-9999", Severity: "high"}, Component: back,
				FixState: finding.FixedUpstream, FixedIn: "5.10.0-27"},
			{Issue: finding.Named{Identifier: "CVE-2026-1000", Severity: "low"}, Component: back, FixState: finding.NoFix},
		})
		moved := askOver(t, r, "private", `{"from":"moves","measures":["moves"],"by":["move"],`+
			`"where":[{"field":"move","values":["returned","fixed"]}],"every":{"column":"built_at","unit":"day","last":3}}`)
		if want := []string{
			day(2) + " returned 0", day(2) + " fixed 0", day(1) + " returned 0", day(1) + " fixed 2",
			day(0) + " returned 2", day(0) + " fixed 0",
		}; !slices.Equal(moved.cells(), want) {
			t.Errorf("a fix and a return by build date answered %v, want %v", moved.cells(), want)
		}
	})
}

func TestOpenFindingsOverTimeCountWhatOpenedInEachPeriod(t *testing.T) {
	// CVE-2026-9999, high, opened ten days back; CVE-2026-1000, low, three.
	// Weeks end today and a week before, so each falls in a week of its own.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		openedDaysBack(t, r, "CVE-2026-9999", 10)
		openedDaysBack(t, r, "CVE-2026-1000", 3)
		day := func(back int) string { return time.Now().UTC().AddDate(0, 0, -back).Format(time.DateOnly) }
		const weekly = `{"measures":["findings","issues"],"by":["severity"],` +
			`"every":{"column":"opened_at","unit":"week","last":2}}`
		// Each value met in any period is in every one.
		want := []string{
			day(7) + " high 1 1", day(7) + " low 0 0", day(0) + " high 0 0", day(0) + " low 1 1",
		}
		got := askOver(t, r, "private", weekly)
		if !slices.Equal(got.cells(), want) || got.Columns[0].Name != "opened_at" || got.Columns[0].Kind != "date" ||
			got.Notes.Limit != nil || got.Notes.DayZero != day(13) {
			t.Errorf("two weeks of open findings by severity answered %v under %+v from %s, want %v from %s",
				got.cells(), got.Columns, got.Notes.DayZero, want, day(13))
		}
		text := askOver(t, r, "private", `{"text":`+strconv.Quote("SELECT opened_at, severity, COUNT(*), "+
			"COUNT(DISTINCT issue) FROM open_findings EVERY opened_at WEEK LAST 2 WEEKS GROUP BY severity")+`}`)
		if !slices.Equal(text.cells(), want) {
			t.Errorf("the same written as text answered %v", text.cells())
		}

		// Without SINCE or LAST, day 0 is the day the earliest opened.
		daily := askOver(t, r, "private", `{"measures":["findings"],"every":{"column":"opened_at","unit":"day"}}`)
		if len(daily.Rows) != 11 || daily.Notes.DayZero != day(10) || daily.cells()[0] != day(10)+" 1" ||
			daily.cells()[7] != day(3)+" 1" || daily.lastOf(t, "findings") != 0 {
			t.Errorf("every day since the earliest opened answered %v from %s", daily.cells(), daily.Notes.DayZero)
		}

		// What the reader cannot see is in no period.
		undisclosed(t, r, "CVE-2026-1000")
		seen := askOver(t, r, "reader", `{"measures":["findings"],"every":{"column":"opened_at","unit":"week","last":2}}`)
		if !slices.Equal(seen.cells(), []string{day(7) + " 1", day(0) + " 0"}) {
			t.Errorf("a reader of one issue answered %v", seen.cells())
		}
		nobody := askOver(t, r, "outsider", `{"measures":["findings"],"every":{"column":"opened_at","unit":"week","last":2}}`)
		if !slices.Equal(nobody.cells(), []string{day(7) + " 0", day(0) + " 0"}) {
			t.Errorf("a reader of nothing here answered %v, want both weeks holding nothing", nobody.cells())
		}
	})
}
