// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"testing"
	"time"
)

// falling is a level falling by perDay over days to end, and no marks.
func falling(days, perDay, end int) (levels, marks []int) {
	levels = make([]int, days+1)
	for i := range levels {
		levels[i] = end + (days-i)*perDay
	}
	return levels, make([]int, days)
}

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
		levels, marks := falling(ProjectionDays, 1, c.left)
		ahead := Projected(levels, marks, ProjectionDays, 0, now)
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
			levels, marks := falling(ProjectionDays, 2, c.left)
			ahead := Projected(levels, marks, ProjectionDays, c.target, now)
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
	// Ten quiet days at 48, then four days falling by two each.
	levels, marks := falling(4, 2, 40)
	levels = append([]int{48, 48, 48, 48, 48, 48, 48, 48, 48, 48}, levels...)
	marks = append(make([]int, 10), marks...)
	ahead := Projected(levels, marks, 4, 0, now)
	if ahead.Days != 4 || ahead.From != 48 || ahead.To != 40 || ahead.PerDay != 2 {
		t.Errorf("the latest four days read %+v, want 48 to 40, 2 a day", ahead)
	}
	if all := Projected(levels, marks, 30, 0, now); all.Days != 14 || all.From != 48 {
		t.Errorf("thirty days asked of fourteen read %+v, want fourteen from day 0's start", all)
	}
}

func TestThePaceTakesTheMarksOutOfTheLinesFall(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	// Falling by two a day over four days, with a first scan bringing six
	// in on the second and a departure not done taking two out on the
	// third: the line falls by four, and the work by eight.
	levels := []int{50, 48, 52, 48, 46}
	marks := []int{0, 6, -2, 0}
	ahead := Projected(levels, marks, 4, 0, now)
	if ahead.From != 50 || ahead.To != 46 || ahead.Marks != 4 || ahead.PerDay != 2 {
		t.Errorf("projected %+v, want 50 to 46, +4 by marks, 2 a day", ahead)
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
