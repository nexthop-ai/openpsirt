// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"math"
	"testing"
	"time"
)

// window is the days the pace tests draw.
const window = 14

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
		// One done a day over fourteen: the bound in days left is the bound
		// exactly.
		{mostProjectionDays, true},
		{mostProjectionDays + 1, false},
	} {
		levels, marks := falling(window, 1, c.left)
		ahead := Projected(levels, marks, window, 0, now)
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
		// Two done a day over fourteen.
		{"ten above a floor of twenty", 30, 20, 5},
		{"thirty above zero", 30, 0, 15},
		{"at its target", 20, 20, -1},
		{"nothing left, toward zero", 0, 0, -1},
	} {
		t.Run(c.name, func(t *testing.T) {
			levels, marks := falling(window, 2, c.left)
			ahead := Projected(levels, marks, window, c.target, now)
			if ahead.Target != c.target || !ahead.Converging || ahead.Days != window {
				t.Fatalf("projected %+v, want a target of %d over %d days, converging", ahead, c.target, window)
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
	if all := Projected(levels, marks, 0, 0, now); all.Days != 14 || all.From != 48 {
		t.Errorf("no window read %+v, want every day from day 0's start", all)
	}
}

// batched is 56 days growing by five a day from 1,000, with 700 fixed on the
// day given.
func batched(on int) (levels, marks []int) {
	levels = make([]int, 57)
	for i := range levels {
		levels[i] = 1000 + 5*i
		if i >= on {
			levels[i] -= 700
		}
	}
	return levels, make([]int, 56)
}

func TestABatchOfFixesEitherSideOfTwoWeeksBackGivesOneVerdict(t *testing.T) {
	// The batch lands two days apart, either side of the day fourteen days
	// back. Read over the latest fourteen days the two verdicts are opposite;
	// read over every day they agree and differ by little.
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	insideLevels, insideMarks := batched(43)
	outsideLevels, outsideMarks := batched(41)
	if inside, outside := Projected(insideLevels, insideMarks, 14, 0, now),
		Projected(outsideLevels, outsideMarks, 14, 0, now); inside.Converging == outside.Converging {
		t.Fatalf("over fourteen days, both read converging %v: %+v and %+v, so this pins nothing",
			inside.Converging, inside, outside)
	}
	inside := Projected(insideLevels, insideMarks, 0, 0, now)
	outside := Projected(outsideLevels, outsideMarks, 0, 0, now)
	if !inside.Converging || !outside.Converging || math.Abs(inside.PerDay-outside.PerDay) > 1.5 {
		t.Errorf("over every day the batch read %+v inside and %+v outside, want both converging within 1.5 a day",
			inside, outside)
	}
}

func TestThePaceIsTheBestFitRateOverItsDays(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	// 10, 12, 8, 6, 4: endpoints read 1.5 a day, the fit 1.8.
	if ahead := Projected([]int{10, 12, 8, 6, 4}, make([]int, 4), 0, 0, now); math.Abs(ahead.PerDay-1.8) > 1e-9 ||
		!ahead.Converging {
		t.Errorf("projected %+v, want 1.8 a day, converging", ahead)
	}
	// A rising line is not converging and says how fast it grows.
	if ahead := Projected([]int{4, 6, 8, 10}, make([]int, 3), 0, 0, now); ahead.Converging || ahead.PerDay != -2 ||
		ahead.ReachedOn != nil {
		t.Errorf("a line rising two a day projected %+v, want -2 a day, not converging, no date", ahead)
	}
	if ahead := Projected([]int{7, 7, 7}, make([]int, 2), 0, 0, now); ahead.Converging || ahead.PerDay != 0 {
		t.Errorf("a flat line projected %+v, want 0 a day, not converging", ahead)
	}
	for _, levels := range [][]int{{7}, {}} {
		if ahead := Projected(levels, make([]int, max(len(levels)-1, 0)), 0, 0, now); ahead.Days != 0 ||
			ahead.Converging || ahead.PerDay != 0 {
			t.Errorf("%d levels projected %+v, want no pace", len(levels), ahead)
		}
	}
}

func TestThePaceTakesADepartureNotDoneOutOfTheLinesFall(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	// Flat at 50, then 40 leave on the third day by a closure that is no
	// progress: the line falls, and the pace is nothing.
	ahead := Projected([]int{50, 50, 50, 10, 10}, []int{0, 0, -40, 0}, 0, 0, now)
	if ahead.Converging || ahead.PerDay != 0 || ahead.Marks != -40 {
		t.Errorf("projected %+v, want no pace, -40 by marks", ahead)
	}
}

func TestThePaceTakesAFirstScanOutOfTheLinesFall(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	// Falling by two a day over four days, with a first scan bringing six
	// in on the second: the line falls by four, and the pace is eight over
	// the four days.
	levels := []int{50, 48, 52, 50, 48}
	marks := []int{0, 6, 0, 0}
	ahead := Projected(levels, marks, 4, 0, now)
	if ahead.From != 50 || ahead.To != 48 || ahead.Marks != 6 || ahead.PerDay != 2 {
		t.Errorf("projected %+v, want 50 to 48, +6 by marks, 2 a day", ahead)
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
