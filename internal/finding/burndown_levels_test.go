// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// level is what a backlog reads of one period's end.
type level struct {
	Left                                        int
	BySeverity, NoFixBySeverity                 map[string]int
	AnsweredBySeverity, AnsweredNoFixBySeverity map[string]int
	NoFix                                       int
}

func levelOf(p finding.BurnPoint) level {
	return level{Left: p.Left, BySeverity: p.BySeverity, NoFixBySeverity: p.NoFixBySeverity,
		AnsweredBySeverity: p.AnsweredBySeverity, AnsweredNoFixBySeverity: p.AnsweredNoFixBySeverity,
		NoFix: p.NoFix}
}

// A burndown read for its levels holds, at the end of every period, what the
// whole burndown holds there, though it reads only the moments still open at
// the first period's end. The history closes and brings back issues at every
// scan, before day 0, inside the first period and in every period after it,
// at four severities, with and without a fixed version, one of them under a
// dismissal in force.
func TestABurndownReadForItsLevelsHoldsTheWholeBacklogAtEveryPeriodEnd(t *testing.T) {
	const issues = 32
	severities := []string{"critical", "high", "medium", "low"}
	each(t, func(t *testing.T, f *fixture) {
		answered := found("CVE-2026-0999", swss)
		for j, days := range []int{60, 52, 44, 37, 30, 23, 16, 9, 2} {
			held := []finding.Reported{answered}
			for i := range issues {
				if (i/2+j)%4 == 0 {
					continue
				}
				one := finding.Reported{
					Issue:     finding.Named{Identifier: fmt.Sprintf("CVE-2026-%04d", 1000+i), Severity: severities[i%4]},
					Component: []graph.Described{libnl, teamd}[i%2],
				}
				one.FixState = finding.NoFix
				if i%3 != 0 {
					one.FixState, one.FixedIn = finding.FixedUpstream, "9.9.9"
				}
				held = append(held, one)
			}
			f.scannedAt(t, twoConsumers(), ago(days), held...)
		}
		agreed := ago(20)
		f.dismissed(t, dismissal{issue: "CVE-2026-0999", proposed: ago(21), agreed: &agreed})

		who := f.holding(t, access.PublicTriage)
		week := finding.Step{Days: 7}
		for _, least := range []string{"", "high"} {
			whole, err := f.store.Burndown(t.Context(), who, finding.Scope{}, ago(45), least, finding.Within{}, true)
			if err != nil {
				t.Fatal(err)
			}
			levels, err := f.store.BurndownLevels(t.Context(), who, finding.Scope{}, ago(45), least, finding.Within{},
				true, week)
			if err != nil {
				t.Fatal(err)
			}
			if len(whole.Points) == 0 || len(levels.Points) != len(whole.Points) || !levels.Since.Equal(whole.Since) {
				t.Fatalf("at least %q: %d days from %s whole and %d from %s for its levels", least,
					len(whole.Points), whole.Since, len(levels.Points), levels.Since)
			}
			// What closed inside the first period was left at day 0 and is
			// not read for the levels, so the read was narrower.
			if levels.Start >= whole.Start {
				t.Errorf("at least %q: %d left at day 0 read for the levels and %d whole, want fewer: the read was not narrowed",
					least, levels.Start, whole.Start)
			}
			at := map[int64]int{}
			for i, p := range whole.Points {
				at[p.At.Unix()] = i
			}
			ends := week.Ends(whole.Since, whole.Points[len(whole.Points)-1].At)
			for _, end := range ends {
				i, ok := at[end.Unix()]
				if !ok {
					t.Fatalf("no day ends at the period end %s", end)
				}
				if got, want := levelOf(levels.Points[i]), levelOf(whole.Points[i]); !reflect.DeepEqual(got, want) {
					t.Errorf("at least %q, the period ending %s holds %+v read for its levels and %+v whole",
						least, end.Format("2006-01-02"), got, want)
				}
			}
			if last := levelOf(whole.Points[len(whole.Points)-1]); last.NoFix == 0 || len(last.AnsweredBySeverity) == 0 {
				t.Errorf("at least %q: the last day holds %+v, want some of it without a fix and some answered", least, last)
			}
			if len(ends) < 6 {
				t.Errorf("at least %q: %d period ends compared, want every week of the window", least, len(ends))
			}
		}
	})
}

// A burndown read for its levels names every package the narrowing chose by
// name, as the whole burndown does, though one of them closed everywhere
// inside the first period and is open at none of the levels.
func TestABurndownReadForItsLevelsNamesEveryPackageTheNarrowingChose(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.scannedAt(t, twoConsumers(), ago(60), found("CVE-2026-0001", teamd), found("CVE-2026-0002", libnl))
		f.scannedAt(t, twoConsumers(), ago(44), found("CVE-2026-0002", libnl))
		who := f.holding(t, access.PublicTriage)
		within := finding.Within{Components: []string{teamd.Name, libnl.Name}}
		whole, err := f.store.Burndown(t.Context(), who, finding.Scope{}, ago(45), "", within, false)
		if err != nil {
			t.Fatal(err)
		}
		levels, err := f.store.BurndownLevels(t.Context(), who, finding.Scope{}, ago(45), "", within, false,
			finding.Step{Days: 7})
		if err != nil {
			t.Fatal(err)
		}
		if len(whole.Chosen) != 2 {
			t.Fatalf("the whole burndown names %+v, want both packages", whole.Chosen)
		}
		if !reflect.DeepEqual(levels.Chosen, whole.Chosen) || levels.MoreChosen != whole.MoreChosen {
			t.Errorf("read for its levels the burndown names %+v, and whole %+v", levels.Chosen, whole.Chosen)
		}
	})
}

// With no day 0 asked for, a burndown read for its levels starts on the day
// the whole burndown starts: the earliest day drawn, where a finding open then
// closed on that day's first period, which a read of what is still open at
// the period's end never sees.
func TestABurndownReadForItsLevelsStartsWhereTheWholeOneDoesWithNoDayAsked(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.scannedAt(t, twoConsumers(), ago(800), found("CVE-2026-0001", teamd))
		f.scannedAt(t, twoConsumers(), ago(729))
		f.scannedAt(t, twoConsumers(), ago(100), found("CVE-2026-0002", libnl))
		who := f.holding(t, access.PublicTriage)
		whole, err := f.store.Burndown(t.Context(), who, finding.Scope{}, time.Time{}, "", finding.Within{}, false)
		if err != nil {
			t.Fatal(err)
		}
		levels, err := f.store.BurndownLevels(t.Context(), who, finding.Scope{}, time.Time{}, "", finding.Within{},
			false, finding.Daily)
		if err != nil {
			t.Fatal(err)
		}
		if len(whole.Points) != finding.MostBurndownDays {
			t.Fatalf("the whole burndown draws %d days from %s, want the most drawn", len(whole.Points), whole.Since)
		}
		if !levels.Since.Equal(whole.Since) || len(levels.Points) != len(whole.Points) {
			t.Errorf("read for its levels the burndown starts on %s over %d days, and whole on %s over %d",
				levels.Since.Format(time.DateOnly), len(levels.Points), whole.Since.Format(time.DateOnly), len(whole.Points))
		}
	})
}
