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
		points[len(points)-1].Left = c.left
		ahead := projected(points, now, false)
		if !ahead.Converging || (ahead.ReachedOn != nil) != c.date {
			t.Errorf("%d left at one a day projected %+v, want a date: %v", c.left, ahead, c.date)
		}
	}
}

func TestTheProjectionAimsAtTodaysNoFixFloorWhereTheFloorIsOn(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	today := now.Truncate(24 * time.Hour)
	for _, c := range []struct {
		name          string
		left, noFix   int
		toFloor       bool
		target, after int
	}{
		// Two done a day over the fourteen.
		{"on, ten above the floor", 30, 20, true, 20, 5},
		{"off, thirty above zero", 30, 20, false, 0, 15},
		{"on, at the floor", 20, 20, true, 20, -1},
		{"off, nothing left", 0, 0, false, 0, -1},
	} {
		t.Run(c.name, func(t *testing.T) {
			points := make([]BurnPoint, ProjectionDays)
			for i := range points {
				points[i].Fixed = 2
			}
			points[len(points)-1].Left = c.left
			points[len(points)-1].NoFix = c.noFix
			ahead := projected(points, now, c.toFloor)
			if ahead.ToFloor != c.toFloor || ahead.Target != c.target || !ahead.Converging {
				t.Fatalf("projected %+v, want a target of %d, converging", ahead, c.target)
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
		chosen, more := chosenPackages(rows, Within{Component: "x"})
		if len(chosen) != min(c.packages, mostMatched) || more != c.more {
			t.Errorf("%d packages chose %d, more %v; want %d, more %v",
				c.packages, len(chosen), more, min(c.packages, mostMatched), c.more)
		}
	}
}
