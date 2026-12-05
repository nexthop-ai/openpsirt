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

func TestThePaceIsTheLinesOwnFallOverTheWindow(t *testing.T) {
	for name, c := range map[string]struct {
		moved      func(t *testing.T, f *fixture)
		from, to   int
		marks      int
		converging bool
		// days is how many days from today the line reaches zero, where it
		// converges.
		days int
		// departed is how many left, not done five days back.
		departed int
	}{
		// One lump of eight fixes five days back: the line falls by eight
		// over the fourteen days, and the four left take seven more.
		"a drop inside the window": {func(t *testing.T, f *fixture) {
			f.fixedOn(t, 8, ago(5))
		}, 12, 4, 0, true, 7, 0},
		// The same lump sixteen days back is before the window, which
		// holds a flat line.
		"a drop just outside the window": {func(t *testing.T, f *fixture) {
			f.fixedOn(t, 8, ago(16))
		}, 4, 4, 0, false, 0, 0},
		// The same lump, then another build's first scan bringing five in:
		// the mark is taken out, and the pace is the lump's alone.
		"a first scan inside the window": {func(t *testing.T, f *fixture) {
			f.fixedOn(t, 8, ago(5))
			other := f.anotherVariant(t, "mellanox")
			var reported []finding.Reported
			for i := range 5 {
				reported = append(reported, found(fmt.Sprintf("CVE-2026-%d", 200+i), teamd))
			}
			f.scannedOn(t, other, twoConsumers(), ago(3), reported...)
		}, 12, 9, 5, true, 16, 0},
		// Eight closures that are no fix five days back: every one is left,
		// not done, and the line's fall is the pace.
		"a drop all left, not done": {func(t *testing.T, f *fixture) {
			for i := range 8 {
				f.closeIt(t, fmt.Sprintf("CVE-2026-%d", 100+i), finding.Unexplained, ago(5))
			}
		}, 12, 4, 0, true, 7, 8},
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
				if ahead.From != c.from || ahead.To != c.to || ahead.Marks != c.marks ||
					ahead.Converging != c.converging || ahead.Days != finding.ProjectionDays {
					t.Fatalf("projected %+v, want %d to %d, %+d by marks, converging %v, over %d days",
						ahead, c.from, c.to, c.marks, c.converging, finding.ProjectionDays)
				}
				if !c.converging {
					if ahead.ReachedOn != nil {
						t.Errorf("a flat window reaches zero on %v, want no date", ahead.ReachedOn)
					}
					return
				}
				if want := 8.0 / finding.ProjectionDays; math.Abs(ahead.PerDay-want) > 1e-9 {
					t.Errorf("the pace is %v a day, want the lump of eight over the window, %v", ahead.PerDay, want)
				}
				want := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, c.days)
				if ahead.ReachedOn == nil || ahead.ReachedOn.Sub(want).Abs() > 24*time.Hour {
					t.Errorf("reaches zero on %v, want about %s", ahead.ReachedOn, want.Format(time.DateOnly))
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
		// Both inside the window: the line is flat, the departure and the
		// return are both in the pace, and nothing is taken out.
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
				ahead := projectedFrom(b, 0)
				if ahead.From != c.from || ahead.To != c.to || ahead.Marks != c.marks || ahead.PerDay != 0 ||
					ahead.Converging || ahead.ReachedOn != nil {
					t.Errorf("projected %+v, want %d to %d, %+d by marks, no pace and no date",
						ahead, c.from, c.to, c.marks)
				}
			})
		})
	}
}
