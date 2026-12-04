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
	}{
		// One lump of eight fixes five days back: the line falls by eight
		// over the fourteen days, and the four left take seven more.
		"a drop inside the window": {func(t *testing.T, f *fixture) {
			f.fixedOn(t, 8, ago(5))
		}, 12, 4, 0, true, 7},
		// The same lump sixteen days back is before the window, which
		// holds a flat line.
		"a drop just outside the window": {func(t *testing.T, f *fixture) {
			f.fixedOn(t, 8, ago(16))
		}, 4, 4, 0, false, 0},
		// The same lump, then another build's first scan bringing five in
		// and a closure that is no fix taking one out: the marks move the
		// line by four, and the pace is the lump's alone.
		"marks inside the window": {func(t *testing.T, f *fixture) {
			f.fixedOn(t, 8, ago(5))
			other := f.anotherVariant(t, "mellanox")
			var reported []finding.Reported
			for i := range 5 {
				reported = append(reported, found(fmt.Sprintf("CVE-2026-%d", 200+i), teamd))
			}
			f.scannedOn(t, other, twoConsumers(), ago(3), reported...)
			f.closeIt(t, "CVE-2026-111", finding.Unexplained, ago(2))
		}, 12, 8, 4, true, 14},
	} {
		t.Run(name, func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				f.twelveIssues(t)
				c.moved(t, f)
				ahead := projectedFrom(f.burndown(t, "", finding.Within{}), 0)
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
