// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"fmt"
	"maps"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// listedAsCounted holds the issues a burndown tells it counted to its counts:
// on every day, the moves told of each move and severity are the day's moves,
// and the issues told held on the backlog, or answered, at each severity, with
// and without a fixed version, are the day's counts.
func listedAsCounted(b *finding.Burndown, rows *finding.BurnRows) error {
	type key struct {
		day        int
		what, band string
		fixed      bool
	}
	told := map[key]int{}
	for _, m := range rows.Moves {
		told[key{day: m.Day, what: m.Move, band: m.Severity}]++
		if m.Moment.VulnerabilityID == 0 || m.Moment.Identifying == "" {
			return fmt.Errorf("a %s move on day %d names no issue at a component", m.Move, m.Day)
		}
	}
	for _, h := range rows.Held {
		for day := h.From; day < h.To; day++ {
			what := "answered"
			if h.Left {
				what = "left"
			}
			told[key{day: day, what: what, band: h.Severity}]++
			if !h.Fixed {
				told[key{day: day, what: what, band: h.Severity, fixed: true}]++
			}
		}
	}
	for i, p := range b.Points {
		counted := map[key]int{}
		for move, bands := range p.Moved {
			for band, n := range bands {
				counted[key{day: i, what: move, band: band}] = n
			}
		}
		for band, n := range p.BySeverity {
			counted[key{day: i, what: "left", band: band}] = n
		}
		for band, n := range p.NoFixBySeverity {
			counted[key{day: i, what: "left", band: band, fixed: true}] = n
		}
		for band, n := range p.AnsweredBySeverity {
			counted[key{day: i, what: "answered", band: band}] = n
		}
		for band, n := range p.AnsweredNoFixBySeverity {
			counted[key{day: i, what: "answered", band: band, fixed: true}] = n
		}
		for k, n := range counted {
			if told[k] != n {
				return fmt.Errorf("on %s the burndown counts %d %s at %q (no fix: %v), and tells %d",
					p.At.Format(time.DateOnly), n, k.what, k.band, k.fixed, told[k])
			}
		}
		for k, n := range told {
			if k.day == i && counted[k] != n {
				return fmt.Errorf("on %s the burndown tells %d %s at %q (no fix: %v), and counts %d",
					p.At.Format(time.DateOnly), n, k.what, k.band, k.fixed, counted[k])
			}
		}
	}
	return nil
}

// movedAsWalked holds the walk told only a window's moves to the whole walk:
// over every day alone, and every window of up to a week ending on a day, it
// tells the moves the whole walk tells on those days, by move, severity,
// issue at a component and dismissal.
func movedAsWalked(t *testing.T, f *fixture, b *finding.Burndown, rows *finding.BurnRows) error {
	t.Helper()
	dated := func(p finding.BurnPoint) string { return p.At.Add(-time.Nanosecond).Format(time.DateOnly) }
	said := func(m finding.BurnMove, day string) string {
		return fmt.Sprint(day, m.Move, m.Severity, m.Moment.VulnerabilityID, m.Moment.Identifying, m.Decision)
	}
	for last := range b.Points {
		for first := max(0, last-6); first <= last; first++ {
			from, through := b.Points[first].At.AddDate(0, 0, -1), b.Points[last].At.AddDate(0, 0, -1)
			window, told, err := f.store.BurndownMovesIn(t.Context(), f.holding(t, access.PublicTriage),
				finding.Scope{}, time.Time{}, "", finding.Within{}, from, through)
			if err != nil {
				return err
			}
			want, got := map[string]int{}, map[string]int{}
			for _, m := range rows.Moves {
				if m.Day >= first && m.Day <= last {
					want[said(m, dated(b.Points[m.Day]))]++
				}
			}
			for _, m := range told.Moves {
				day := dated(window.Points[m.Day])
				if day >= dated(b.Points[first]) && day <= dated(b.Points[last]) {
					got[said(m, day)]++
				}
			}
			if !maps.Equal(want, got) {
				return fmt.Errorf("from %s through %s the whole walk tells %v, and the window's %v",
					dated(b.Points[first]), dated(b.Points[last]), want, got)
			}
		}
	}
	return nil
}

// reconciled is how many days of a burndown it examined, each held to move
// the line by its moves and marks: what is left at a day's end, in total and
// in each band, is what was left the day before, plus new, returned, restored
// and baseline, less fixed, dismissed and departed. The bands hold only
// where every product rates an issue alike, as in every shape here: an issue
// whose strictest open rating changes moves between bands with no move.
func reconciled(b *finding.Burndown) (int, error) {
	was, wasBySeverity := b.Start, b.StartBySeverity
	for i, p := range b.Points {
		in := p.New + p.Returned + p.Restored + p.Baseline
		out := p.Fixed + p.Dismissed + p.Departed
		if p.Left-was != in-out {
			return i + 1, fmt.Errorf("on %s what is left moved from %d to %d, and the day's moves and marks say %+d "+
				"(new %d, returned %d, restored %d, baseline %d, fixed %d, dismissed %d, departed %d)",
				p.At.Format(time.DateOnly), was, p.Left, in-out, p.New, p.Returned, p.Restored, p.Baseline,
				p.Fixed, p.Dismissed, p.Departed)
		}
		bands := map[string]bool{}
		for band := range wasBySeverity {
			bands[band] = true
		}
		for band := range p.BySeverity {
			bands[band] = true
		}
		for band := range bands {
			moved := 0
			for _, name := range []string{finding.MovedNew, finding.MovedReturned, finding.MovedRestored,
				finding.MovedBaseline} {
				moved += p.Moved[name][band]
			}
			for _, name := range []string{finding.MovedFixed, finding.MovedDismissed, finding.MovedDeparted} {
				moved -= p.Moved[name][band]
			}
			if got := p.BySeverity[band] - wasBySeverity[band]; got != moved {
				return i + 1, fmt.Errorf("on %s %s moved by %+d, and its moves and marks say %+d",
					p.At.Format(time.DateOnly), band, got, moved)
			}
		}
		was, wasBySeverity = p.Left, p.BySeverity
	}
	return len(b.Points), nil
}

// scannedOn is scannedAt against a build other than the fixture's own.
func (f *fixture) scannedOn(t *testing.T, build int64, snap graph.Snapshot, when time.Time,
	reported ...finding.Reported) {
	t.Helper()
	own := f.build
	f.build = build
	defer func() { f.build = own }()
	f.scannedAt(t, snap, when, reported...)
}

// replaced is an inventory with one component swapped for another under
// whatever pulled it in.
func replaced(snap graph.Snapshot, gone, by graph.Described) graph.Snapshot {
	for i, c := range snap.Components {
		if c == gone {
			snap.Components[i] = by
		}
	}
	for i, e := range snap.Dependencies {
		if e.Child == gone {
			snap.Dependencies[i].Child = by
		}
		if e.Parent == gone {
			snap.Dependencies[i].Parent = by
		}
	}
	return snap
}

func TestTwoVariantsGivenOneFixCountItFixedThoughOneUploadMovedSharply(t *testing.T) {
	// Both variants carry the issue on libnl and take the same fix on the
	// same day. Mellanox takes it in one upload. Broadcom's first upload
	// that day drops most of its inventory and moves libnl to a version
	// still carrying the issue, a supersession; its second moves libnl to
	// the fixed version. The issue left both by the upgrade, so both count
	// one fixed, and every day of each moves the line by its moves and marks.
	// The fix lands at midday, so broadcom's second upload an hour later falls
	// on the same day whatever the hour the test runs; taken from the clock,
	// it falls on the next day from 23:00.
	each(t, func(t *testing.T, f *fixture) {
		broadcom, mellanox := f.build, f.anotherVariant(t, "mellanox")
		between := at("libnl-3-200", "3.8.0")
		for _, build := range []int64{broadcom, mellanox} {
			f.scannedOn(t, build, widened(), ago(20), critical("CVE-2026-1", libnl))
		}
		fixedOn := time.Now().UTC().Truncate(24 * time.Hour).Add(-10*24*time.Hour + 12*time.Hour)
		f.scannedOn(t, broadcom, replaced(twoConsumers(), libnl, between), fixedOn,
			critical("CVE-2026-1", between))
		f.scannedOn(t, broadcom, replaced(widened(), libnl, libnlNew), fixedOn.Add(time.Hour))
		f.scannedOn(t, mellanox, replaced(widened(), libnl, libnlNew), fixedOn)

		for name, build := range map[string]int64{"broadcom": broadcom, "mellanox": mellanox} {
			b, err := f.store.Burndown(t.Context(), f.holding(t, access.PublicTriage), f.scopeOf(t, build),
				time.Time{}, "", finding.Within{}, true)
			if err != nil {
				t.Fatal(err)
			}
			if days, err := reconciled(b); err != nil || days == 0 {
				t.Errorf("%s: %d days examined: %v", name, days, err)
			}
			if p := pointOn(t, b, fixedOn); p.Fixed != 1 || p.Moved[finding.MovedFixed]["critical"] != 1 ||
				p.Departed != 0 || p.Left != 0 {
				t.Errorf("%s: the day of the fix counted %d fixed (%v critical) and %d departed with %d left, "+
					"want one critical fixed and nothing left", name, p.Fixed, p.Moved[finding.MovedFixed], p.Departed, p.Left)
			}
		}
	})
}

func TestADepartureThatIsNotDoneIsMarkedDeparted(t *testing.T) {
	for name, c := range map[string]struct {
		// moved is what happens after a first scan at twenty days back that
		// finds the issue on libnl.
		moved    func(t *testing.T, f *fixture)
		departed int
		fixed    int
	}{
		// The component unchanged and the scanner no longer reporting it is
		// no progress.
		"an unexplained closure": {func(t *testing.T, f *fixture) {
			f.scannedAt(t, widened(), ago(10))
		}, 1, 0},
		// A broken inventory put right: the removal is undone by the return,
		// so it is no fix, and the return is a mark.
		"a sharp removal restored": {func(t *testing.T, f *fixture) {
			f.scannedAt(t, rootOnly(), ago(10))
			f.scannedAt(t, widened(), ago(9), found("CVE-2026-1", libnl))
		}, 1, 0},
		// A removal by a sharp upload nothing has put back ships without
		// the component.
		"a sharp removal not come back": {func(t *testing.T, f *fixture) {
			f.scannedAt(t, rootOnly(), ago(10))
		}, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				f.scannedAt(t, widened(), ago(20), found("CVE-2026-1", libnl))
				c.moved(t, f)
				b := f.burndown(t, "", finding.Within{})
				if p := pointOn(t, b, ago(10)); p.Departed != c.departed || p.Fixed != c.fixed {
					t.Errorf("the day it left counted %d departed and %d fixed, want %d and %d",
						p.Departed, p.Fixed, c.departed, c.fixed)
				}
			})
		})
	}
}

func TestEveryBurndownDayMovesTheLineByItsMovesAndMarks(t *testing.T) {
	// Every shape the burndown's tests build, read again and held to the
	// line's moves: a fix, a dismissal in force and one waiting, a dismissal
	// that lapsed before a supersession, a statement after a fix, a bounce,
	// a sharp removal, an unexplained closure and a promise.
	agreed, lapsed := ago(8), ago(6)
	shapes := map[string]func(t *testing.T, f *fixture){
		"a fix and a dismissal": func(t *testing.T, f *fixture) {
			f.fourIssues(t)
			f.closeIt(t, "CVE-2026-1", finding.Upgraded, ago(10))
			f.dismissed(t, dismissal{issue: "CVE-2026-2", proposed: ago(9), agreed: &agreed})
			f.dismissed(t, dismissal{issue: "CVE-2026-3", proposed: ago(6), state: "proposed"})
		},
		"a lapsed dismissal then a supersession": func(t *testing.T, f *fixture) {
			f.fourIssues(t)
			f.dismissed(t, dismissal{issue: "CVE-2026-3", proposed: agreed, agreed: &agreed, ended: &lapsed,
				state: "lapsed"})
			f.closeIt(t, "CVE-2026-3", finding.Superseded, ago(4))
		},
		"a statement": func(t *testing.T, f *fixture) {
			f.fourIssues(t)
			f.closeIt(t, "CVE-2026-2", finding.Disclaimed, ago(5))
		},
		"a bounce": func(t *testing.T, f *fixture) {
			f.scannedAt(t, twoConsumers(), ago(20), found("CVE-2026-1", libnl))
			f.scannedAt(t, rootOnly(), ago(10))
			f.scannedAt(t, twoConsumers(), ago(9), found("CVE-2026-1", libnl))
		},
		"a sharp removal restored": func(t *testing.T, f *fixture) {
			f.scannedAt(t, widened(), ago(20), found("CVE-2026-1", libnl), found("CVE-2026-2", teamd))
			f.scannedAt(t, rootOnly(), ago(10))
			f.scannedAt(t, widened(), ago(9), found("CVE-2026-1", libnl))
		},
		"an unexplained closure": func(t *testing.T, f *fixture) {
			f.scannedAt(t, widened(), ago(20), found("CVE-2026-1", libnl), found("CVE-2026-2", teamd))
			f.scannedAt(t, widened(), ago(10), found("CVE-2026-2", teamd))
		},
		"a promise": func(t *testing.T, f *fixture) {
			f.fourIssues(t)
			f.dismissed(t, dismissal{issue: "CVE-2026-2", outcome: finding.OutcomeUpgradeNeeded, proposed: agreed,
				agreed: &agreed})
		},
	}
	// The shapes run in parallel, so the count is kept atomically and read
	// once the group holding them has returned.
	var examined atomic.Int64
	t.Run("shapes", func(t *testing.T) {
		for name, shape := range shapes {
			t.Run(name, func(t *testing.T) {
				each(t, func(t *testing.T, f *fixture) {
					shape(t, f)
					b, rows, err := f.store.BurndownRows(t.Context(), f.holding(t, access.PublicTriage), finding.Scope{},
						time.Time{}, "", finding.Within{}, true)
					if err != nil {
						t.Fatal(err)
					}
					days, err := reconciled(b)
					if err != nil {
						t.Error(err)
					}
					if err := listedAsCounted(b, rows); err != nil {
						t.Error(err)
					}
					if err := movedAsWalked(t, f, b, rows); err != nil {
						t.Error(err)
					}
					examined.Add(int64(days))
				})
			})
		}
	})
	if examined.Load() == 0 {
		t.Fatal("no burndown day was examined, so this checked nothing")
	}
}
