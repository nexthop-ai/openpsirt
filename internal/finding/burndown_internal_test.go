// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"testing"
	"time"
)

func TestAZeroDateMoreThanTenYearsAwayIsNotGiven(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		left int
		date bool
	}{
		// One done a day over the fourteen: the bound in days left is the
		// bound exactly.
		{mostProjectionDays, true},
		{mostProjectionDays + 1, false},
	} {
		points := make([]BurnPoint, ProjectionDays)
		for i := range points {
			points[i].Fixed = 1
		}
		done, added := Moves(points)
		ahead := Projected(c.left, done, added, ProjectionDays, 0, now)
		if !ahead.Converging || (ahead.ReachedOn != nil) != c.date {
			t.Errorf("%d left at one a day projected %+v, want a date: %v", c.left, ahead, c.date)
		}
	}
}

func TestTheProjectionAimsAtItsTargetFromWhatIsLeftToday(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	today := now.Truncate(24 * time.Hour)
	for _, c := range []struct {
		name         string
		left, target int
		after        int
	}{
		// Two done a day over the fourteen.
		{"ten above a floor of twenty", 30, 20, 5},
		{"thirty above zero", 30, 0, 15},
		{"at its target", 20, 20, -1},
		{"nothing left, toward zero", 0, 0, -1},
	} {
		t.Run(c.name, func(t *testing.T) {
			points := make([]BurnPoint, ProjectionDays)
			for i := range points {
				points[i].Fixed = 2
			}
			done, added := Moves(points)
			ahead := Projected(c.left, done, added, ProjectionDays, c.target, now)
			if ahead.Target != c.target || !ahead.Converging || ahead.Days != ProjectionDays {
				t.Fatalf("projected %+v, want a target of %d over %d days, converging", ahead, c.target, ProjectionDays)
			}
			switch {
			case c.after < 0 && ahead.ReachedOn != nil:
				t.Errorf("at its target, it is reached on %s, want no date", ahead.ReachedOn)
			case c.after >= 0 && (ahead.ReachedOn == nil || !ahead.ReachedOn.Equal(today.AddDate(0, 0, c.after))):
				t.Errorf("reached on %v, want %d days from today", ahead.ReachedOn, c.after)
			}
		})
	}
}

func TestThePaceReadsTheLatestDaysAsked(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	// Ten quiet days, then four days of three done and one added each.
	points := make([]BurnPoint, 14)
	for i := 10; i < 14; i++ {
		points[i].Fixed, points[i].New = 3, 1
	}
	done, added := Moves(points)
	ahead := Projected(40, done, added, 4, 0, now)
	if ahead.Days != 4 || ahead.Done != 12 || ahead.Added != 4 || ahead.PerDay != 2 {
		t.Errorf("the latest four days read %+v, want 12 done and 4 added, 2 a day", ahead)
	}
	if all := Projected(40, done, added, 30, 0, now); all.Days != 14 {
		t.Errorf("thirty days asked of fourteen read %d", all.Days)
	}
}

func TestAFixDatedToADayIsAvailableFromThatDaysEnd(t *testing.T) {
	day := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	dated := trendRow{FixedFrom: &day}
	if dated.fixedAt(day) {
		t.Error("a fix dated today reads as available at today's start")
	}
	if !dated.fixedAt(day.Add(24 * time.Hour)) {
		t.Error("a fix dated today reads as unavailable at today's end")
	}
	if !(trendRow{FixUnplaced: 1}).fixedAt(day.AddDate(-5, 0, 0)) {
		t.Error("a fix with no date reads as unavailable at some moment")
	}
	if (trendRow{}).fixedAt(day) {
		t.Error("a moment with no fix reads as fixed")
	}
}

func TestChosenPackagesSaysWhetherItChoseMore(t *testing.T) {
	for _, c := range []struct {
		packages int
		more     bool
	}{{mostMatched, false}, {mostMatched + 1, true}} {
		rows := make([]trendRow, c.packages)
		for i := range rows {
			rows[i].Component = string(rune('a' + i))
		}
		chosen, more := chosenPackages(rows, Within{Components: []string{"x"}})
		if len(chosen) != min(c.packages, mostMatched) || more != c.more {
			t.Errorf("%d packages chose %d, more %v; want %d, more %v",
				c.packages, len(chosen), more, min(c.packages, mostMatched), c.more)
		}
	}
}
