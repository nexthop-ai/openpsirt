// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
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
			if got.Projection != nil {
				t.Errorf("the backlog%s projects with no project asked", where)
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
			day(3) + " new <nil>", day(3) + " baseline 2", day(2) + " new 0", day(2) + " baseline 0",
			day(1) + " new 0", day(1) + " baseline 0", day(0) + " new 0", day(0) + " baseline 0",
		}; !slices.Equal(moves.cells(), want) {
			t.Errorf("moves by build date answered %v, want %v", moves.cells(), want)
		}
		// In weeks, the build's first upload is plotted in the week holding
		// its build date, which ends today.
		weekly := askOver(t, r, "private", `{"from":"moves","measures":["moves"],"by":["move"],`+
			`"where":[{"field":"move","values":["baseline"]}],"every":{"column":"built_at","unit":"week","last":2}}`)
		if want := []string{day(7) + " baseline 0", day(0) + " baseline 2"}; !slices.Equal(weekly.cells(), want) {
			t.Errorf("baselines by build date in weeks answered %v, want %v", weekly.cells(), want)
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
			day(2) + " returned <nil>", day(2) + " fixed <nil>", day(1) + " returned 0", day(1) + " fixed 2",
			day(0) + " returned 2", day(0) + " fixed 0",
		}; !slices.Equal(moved.cells(), want) {
			t.Errorf("a fix and a return by build date answered %v, want %v", moved.cells(), want)
		}
		// A count reading every move, or every move but one, is unknown only
		// in the first period: a departure not done is no move by build date.
		for _, text := range []string{
			`SELECT built_at, COUNT(*) FROM moves EVERY built_at DAY LAST 3 DAYS`,
			`SELECT built_at, COUNT(*) FILTER (WHERE move NOT IN ('baseline')) FROM moves EVERY built_at DAY LAST 3 DAYS`,
		} {
			every := askOver(t, r, "private", `{"text":"`+text+`"}`)
			if want := []string{day(2) + " <nil>", day(1) + " 2", day(0) + " 2"}; !slices.Equal(every.cells(), want) {
				t.Errorf("%s answered %v, want %v", text, every.cells(), want)
			}
		}
		split := askOver(t, r, "private", `{"from":"moves","measures":["moves"],"by":["move"],`+
			`"every":{"column":"built_at","unit":"day","last":1}}`)
		for _, row := range split.cells() {
			if strings.Contains(row, "left_not_done") {
				t.Errorf("moves by build date split by move answered %v, holding a departure not done", split.cells())
			}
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

// openedAt sets when one issue's findings opened.
func openedAt(t *testing.T, r *httpapitest.Reach, identifier string, at time.Time) {
	t.Helper()
	if _, err := r.DB.DB.NewUpdate().Table("finding").
		Set(`"opened_at" = ?`, at).
		Where(`"vulnerability_id" IN (SELECT "id" FROM "vulnerability" WHERE "identifier" = ?)`, identifier).
		Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestAMonthIsACalendarMonthInUTCTheLastToDate(t *testing.T) {
	// CVE-2026-9999, high, opened in the last second of last month, and
	// CVE-2026-1000, low, in the first second of this one. A month is a
	// calendar month in UTC, dated by its last day; this one ends today.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		now := time.Now().UTC()
		today := now.Format(time.DateOnly)
		thisMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
		lastMonth := thisMonth.AddDate(0, -1, 0)
		monthBefore := thisMonth.AddDate(0, -2, 0)
		lastMonthEnds := thisMonth.AddDate(0, 0, -1).Format(time.DateOnly)
		monthBeforeEnds := lastMonth.AddDate(0, 0, -1).Format(time.DateOnly)
		openedAt(t, r, "CVE-2026-9999", thisMonth.Add(-time.Second))
		openedAt(t, r, "CVE-2026-1000", thisMonth)

		const monthly = `{"measures":["findings","issues"],"by":["severity"],` +
			`"every":{"column":"opened_at","unit":"month","last":2}}`
		want := []string{
			lastMonthEnds + " high 1 1", lastMonthEnds + " low 0 0", today + " high 0 0", today + " low 1 1",
		}
		got := askOver(t, r, "private", monthly)
		if !slices.Equal(got.cells(), want) || got.Notes.DayZero != lastMonth.Format(time.DateOnly) {
			t.Errorf("two months of open findings by severity answered %v from %s, want %v from %s",
				got.cells(), got.Notes.DayZero, want, lastMonth.Format(time.DateOnly))
		}
		text := askOver(t, r, "private", `{"text":`+strconv.Quote("SELECT opened_at, severity, COUNT(*), "+
			"COUNT(DISTINCT issue) FROM open_findings EVERY opened_at MONTH LAST 2 MONTHS GROUP BY severity")+`}`)
		if !slices.Equal(text.cells(), want) {
			t.Errorf("the same written as text answered %v", text.cells())
		}

		// LAST counts periods, the earliest of them empty.
		three := askOver(t, r, "private", `{"measures":["findings"],"every":{"column":"opened_at","unit":"month","last":3}}`)
		if want := []string{monthBeforeEnds + " 0", lastMonthEnds + " 1", today + " 1"}; !slices.Equal(three.cells(), want) ||
			three.Notes.DayZero != monthBefore.Format(time.DateOnly) {
			t.Errorf("three months answered %v from %s, want %v", three.cells(), three.Notes.DayZero, want)
		}

		// SINCE mid-month starts the first period there, through its month's end.
		midMonth := lastMonth.AddDate(0, 0, 14).Format(time.DateOnly)
		since := askOver(t, r, "private", `{"measures":["findings"],`+
			`"every":{"column":"opened_at","unit":"month","since":"`+midMonth+`"}}`)
		if want := []string{lastMonthEnds + " 1", today + " 1"}; !slices.Equal(since.cells(), want) || since.Notes.DayZero != midMonth {
			t.Errorf("since %s answered %v from %s, want %v", midMonth, since.cells(), since.Notes.DayZero, want)
		}
		// A month starting on its first day leaves the last second before it out.
		first := askOver(t, r, "private", `{"measures":["findings"],`+
			`"every":{"column":"opened_at","unit":"month","since":"`+thisMonth.Format(time.DateOnly)+`"}}`)
		if want := []string{today + " 1"}; !slices.Equal(first.cells(), want) {
			t.Errorf("this month answered %v, want %v", first.cells(), want)
		}
		// Without SINCE or LAST, the first period starts on the day the
		// earliest opened and holds the rest of its month.
		all := askOver(t, r, "private", `{"measures":["findings"],"every":{"column":"opened_at","unit":"month"}}`)
		if want := []string{lastMonthEnds + " 1", today + " 1"}; !slices.Equal(all.cells(), want) || all.Notes.DayZero != lastMonthEnds {
			t.Errorf("every month since the earliest opened answered %v from %s, want %v", all.cells(), all.Notes.DayZero, want)
		}

		// The backlog holds a month's last snapshot, and its moves every one
		// in the month. A snapshot at midnight holds what opened at it, so
		// CVE-2026-1000 moves an hour into this month.
		inMonth := thisMonth.Add(time.Hour)
		if inMonth.After(now) {
			inMonth = now
		}
		openedAt(t, r, "CVE-2026-1000", inMonth)
		// Filtered to what is not dismissed, which a daily backlog carries a
		// pace for.
		backlog := askOver(t, r, "private", `{"from":"backlog","measures":["issues_at_components"],`+
			`"where":[{"field":"dismissed","values":[false]}],"every":{"column":"as_of","unit":"month","last":2}}`)
		if want := []string{lastMonthEnds + " 1", today + " 2"}; !slices.Equal(backlog.cells(), want) ||
			backlog.Projection != nil || backlog.Notes.DayZero != lastMonth.Format(time.DateOnly) {
			t.Errorf("two months of the backlog answered %v with %+v, want %v and no pace", backlog.cells(), backlog.Notes, want)
		}
		moves := askOver(t, r, "private", `{"from":"moves","measures":["moves"],"by":["move"],`+
			`"where":[{"field":"move","values":["new","baseline"]}],"every":{"column":"moved_at","unit":"month","last":2}}`)
		arrived := map[string]float64{}
		for _, row := range moves.Rows {
			arrived[row[0].(string)] += row[2].(float64)
		}
		if len(moves.Rows) != 2*2 || arrived[lastMonthEnds] != 1 || arrived[today] != 1 {
			t.Errorf("two months of arrivals answered %v, want one in each", moves.Rows)
		}

		// By build date, a month reads every build at the month's end: the
		// upload states it was built in the month before last.
		if _, err := r.DB.DB.NewUpdate().Table("scan").Set(`"built_at" = ?`, monthBefore.AddDate(0, 0, 20)).
			Where("1 = 1").Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		built := askOver(t, r, "private", `{"from":"backlog","measures":["issues_at_components"],`+
			`"every":{"column":"built_at","unit":"month"}}`)
		if want := []string{monthBeforeEnds + " 2", lastMonthEnds + " 2", today + " 2"}; !slices.Equal(built.cells(), want) ||
			built.Notes.DayZero != monthBefore.AddDate(0, 0, 20).Format(time.DateOnly) {
			t.Errorf("the backlog by build date in months answered %v from %s, want %v", built.cells(), built.Notes.DayZero, want)
		}
		// The build's first upload is plotted in the month holding its build date.
		baselines := askOver(t, r, "private", `{"from":"moves","measures":["moves"],"by":["move"],`+
			`"where":[{"field":"move","values":["baseline"]}],"every":{"column":"built_at","unit":"month"}}`)
		if want := []string{monthBeforeEnds + " baseline 2", lastMonthEnds + " baseline 0", today + " baseline 0"}; !slices.Equal(baselines.cells(), want) {
			t.Errorf("baselines by build date in months answered %v, want %v", baselines.cells(), want)
		}
	})
}
