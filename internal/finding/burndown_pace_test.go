// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/finding"
)

// twelveIssues is a first scan forty days back finding twelve issues on
// libnl, named CVE-2026-100 to CVE-2026-111.
func (f *fixture) twelveIssues(t *testing.T) {
	t.Helper()
	var reported []finding.Reported
	for i := range 12 {
		reported = append(reported, found(fmt.Sprintf("CVE-2026-%d", 100+i), libnl))
	}
	f.scannedAt(t, twoConsumers(), ago(40), reported...)
}

// fixedOn closes issues CVE-2026-100 onward, n of them, by an upgrade.
func (f *fixture) fixedOn(t *testing.T, n int, at time.Time) {
	t.Helper()
	for i := range n {
		f.closeIt(t, fmt.Sprintf("CVE-2026-%d", 100+i), finding.Upgraded, at)
	}
}

func TestThePaceIsTheBestFitFallOverEveryDayDrawn(t *testing.T) {
	// Twelve issues from a first scan forty days back; every day since day 0
	// is read. A lump of eight fixes converges; the same lump with another
	// build's first scan of five after it reads the same pace, the mark taken
	// out; eight closures that are no progress read no pace at all.
	lump := func(t *testing.T, f *fixture) { f.fixedOn(t, 8, ago(5)) }
	for name, c := range map[string]struct {
		moved      func(t *testing.T, f *fixture)
		to, marks  int
		converging bool
		departed   int
	}{
		// Day 0 is the first scan's, which brings the twelve in as a mark.
		"a lump of fixes": {lump, 4, 12, true, 0},
		"a lump, then a first scan": {func(t *testing.T, f *fixture) {
			lump(t, f)
			other := f.anotherVariant(t, "mellanox")
			var reported []finding.Reported
			for i := range 5 {
				reported = append(reported, found(fmt.Sprintf("CVE-2026-%d", 200+i), teamd))
			}
			f.scannedOn(t, other, twoConsumers(), ago(3), reported...)
		}, 9, 17, true, 0},
		"a lump left, not done": {func(t *testing.T, f *fixture) {
			for i := range 8 {
				f.closeIt(t, fmt.Sprintf("CVE-2026-%d", 100+i), finding.Unexplained, ago(5))
			}
		}, 4, 4, false, 8},
	} {
		t.Run(name, func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				f.twelveIssues(t)
				c.moved(t, f)
				b := f.burndown(t, "", finding.Within{})
				if p := pointOn(t, b, ago(5)); p.Departed != c.departed {
					t.Errorf("five days back %d left, not done, want %d", p.Departed, c.departed)
				}
				ahead := projectedFrom(b, 0)
				if ahead.Days != len(b.Points) || ahead.From != 0 || ahead.To != c.to || ahead.Marks != c.marks ||
					ahead.Converging != c.converging {
					t.Fatalf("projected %+v, want 0 to %d, %+d by marks, converging %v, over all %d days",
						ahead, c.to, c.marks, c.converging, len(b.Points))
				}
				if !c.converging {
					if ahead.PerDay != 0 || ahead.ReachedOn != nil {
						t.Errorf("a line flat but for closures that are no progress paced %v and reached %v, want none",
							ahead.PerDay, ahead.ReachedOn)
					}
					return
				}
				// The lump alone, fitted over every day: the same line with
				// or without the mark.
				alone, marks := make([]int, len(b.Points)+1), make([]int, len(b.Points))
				marks[0] = 12
				for i := 1; i < len(alone); i++ {
					alone[i] = 12
					if b.Points[i-1].At.After(ago(5)) {
						alone[i] = 4
					}
				}
				want := finding.Projected(alone, marks, 0, 0, b.Now)
				if math.Abs(ahead.PerDay-want.PerDay) > 1e-9 || ahead.PerDay <= 0 {
					t.Errorf("the pace is %v a day, want the lump's own fitted fall, %v", ahead.PerDay, want.PerDay)
				}
			})
		})
	}
}

func TestAPaceWindowReadsOnlyItsLatestDays(t *testing.T) {
	// PACE LAST 14 DAYS: a lump of eight fixes five days back is inside it
	// and converges; sixteen days back it is before it, and the window holds a
	// flat line.
	for name, c := range map[string]struct {
		back, from int
		converging bool
	}{
		"a lump inside": {5, 12, true},
		"a lump before": {16, 4, false},
	} {
		t.Run(name, func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				f.twelveIssues(t)
				f.fixedOn(t, 8, ago(c.back))
				ahead := projectedOver(f.burndown(t, "", finding.Within{}), 14, 0)
				if ahead.Days != 14 || ahead.From != c.from || ahead.To != 4 || ahead.Converging != c.converging {
					t.Errorf("projected %+v, want %d to 4 over 14 days, converging %v", ahead, c.from, c.converging)
				}
			})
		})
	}
}

func TestAnInventoryPutRightInsideTheWindowNetsToNothingInThePace(t *testing.T) {
	// Twelve issues on libnl from a first scan forty days back. A sharp
	// upload drops libnl, and a later one puts it back with all twelve.
	for name, c := range map[string]struct {
		removed, restored time.Time
		from, to, marks   int
	}{
		// Both inside the window: the line is flat, and the departure not
		// done and the return are both taken out, netting to nothing.
		"removed and restored inside": {ago(5), ago(4), 12, 12, 0},
		// Removed before the window and restored inside it: the line rises
		// by twelve, all of it the return, which is taken out.
		"removed before, restored inside": {ago(20), ago(4), 0, 12, 12},
	} {
		t.Run(name, func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				var reported []finding.Reported
				for i := range 12 {
					reported = append(reported, found(fmt.Sprintf("CVE-2026-%d", 100+i), libnl))
				}
				f.scannedAt(t, widened(), ago(40), reported...)
				f.scannedAt(t, rootOnly(), c.removed)
				f.scannedAt(t, widened(), c.restored, reported...)
				b := f.burndown(t, "", finding.Within{})
				if p := pointOn(t, b, c.restored); p.Restored != 12 {
					t.Fatalf("the day libnl came back counted %d restored, want twelve", p.Restored)
				}
				ahead := projectedOver(b, 14, 0)
				if ahead.From != c.from || ahead.To != c.to || ahead.Marks != c.marks || ahead.PerDay != 0 ||
					ahead.Converging || ahead.ReachedOn != nil {
					t.Errorf("projected %+v, want %d to %d, %+d by marks, no pace and no date",
						ahead, c.from, c.to, c.marks)
				}
			})
		})
	}
}

func TestAFixThatCameBackNetsToNothingInThePace(t *testing.T) {
	// Eight of the twelve are fixed six days back and found again three days
	// back: the departure is not done, and the return it reverses is taken
	// out with it, so the line between reads no pace.
	each(t, func(t *testing.T, f *fixture) {
		f.twelveIssues(t)
		f.fixedOn(t, 8, ago(6))
		var reported []finding.Reported
		for i := range 12 {
			reported = append(reported, found(fmt.Sprintf("CVE-2026-%d", 100+i), libnl))
		}
		f.scannedAt(t, twoConsumers(), ago(3), reported...)
		b := f.burndown(t, "", finding.Within{})
		if p := pointOn(t, b, ago(6)); p.Departed != 8 {
			t.Fatalf("six days back %d left, not done, want eight", p.Departed)
		}
		if p := pointOn(t, b, ago(3)); p.Returned != 8 {
			t.Fatalf("three days back %d returned, want eight", p.Returned)
		}
		if ahead := projectedFrom(b, 0); ahead.PerDay != 0 || ahead.Converging || ahead.To != 12 {
			t.Errorf("projected %+v, want twelve left and no pace", ahead)
		}
	})
}

func TestAReturnWhoseDepartureIsBeforeThePaceWindowCountsAsAnArrival(t *testing.T) {
	// Eight of the twelve leave twenty days back and are found again five
	// days back. Over every day drawn the departure and the return net to
	// nothing; over the last fourteen days the departure is outside, so the
	// return is eight issues arriving and the line rises.
	each(t, func(t *testing.T, f *fixture) {
		f.twelveIssues(t)
		f.fixedOn(t, 8, ago(20))
		var reported []finding.Reported
		for i := range 12 {
			reported = append(reported, found(fmt.Sprintf("CVE-2026-%d", 100+i), libnl))
		}
		f.scannedAt(t, twoConsumers(), ago(5), reported...)
		b := f.burndown(t, "", finding.Within{})
		if p := pointOn(t, b, ago(5)); p.Returned != 8 {
			t.Fatalf("five days back %d returned, want eight", p.Returned)
		}
		if ahead := projectedOver(b, 0, 0); ahead.PerDay != 0 || ahead.Converging {
			t.Errorf("over every day projected %+v, want no pace", ahead)
		}
		const window = 14
		marks, all := 0, b.PaceMarks(window)
		for _, m := range all[len(all)-window:] {
			marks += m
		}
		if marks != 0 {
			t.Errorf("the last %d days mark %d, want none: the return's departure is before them", window, marks)
		}
		if ahead := projectedOver(b, window, 0); ahead.PerDay >= 0 || ahead.Converging {
			t.Errorf("over the last %d days projected %+v, want the line rising", window, ahead)
		}
	})
}
