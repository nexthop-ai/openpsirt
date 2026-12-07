// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// dismissal is a decision about every open finding of one issue, written as
// the triage store writes one: a decision, a revision, an agreement where it
// needs one, and a row per occurrence at the versions the finding holds.
type dismissal struct {
	issue   string
	outcome string
	// Proposed is when it was made; Agreed when a second person agreed, nil
	// for one waiting; Withdrawn when that agreement was taken back; Ended
	// when the row stopped applying.
	proposed          time.Time
	agreed, withdrawn *time.Time
	ended             *time.Time
	needsNobody       bool
	state             string
	// oneOccurrence answers only the first open finding of the issue.
	oneOccurrence bool
}

func (f *fixture) dismissed(t *testing.T, d dismissal) {
	t.Helper()
	ctx := t.Context()
	by := f.somebodyElse(t)
	outcome := d.outcome
	if outcome == "" {
		outcome = finding.OutcomeNotApplicable
	}
	decision := decisionSaying(t, f.db, by, outcome)
	revision := map[string]any{
		"decision_id": decision, "ordinal": 1, "body": "not reachable", "written_by": by,
		"written_at": d.proposed,
	}
	if _, err := f.db.DB.NewInsert().Model(&revision).TableExpr(`"decision_revision"`).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	var revisionID int64
	if err := f.db.DB.NewSelect().TableExpr(`"decision_revision"`).ColumnExpr(`MAX("id")`).
		Scan(ctx, &revisionID); err != nil {
		t.Fatal(err)
	}
	if d.agreed != nil {
		approval := map[string]any{
			"decision_id": decision, "revision_id": revisionID, "approved_by": by, "approved_at": *d.agreed,
		}
		if d.withdrawn != nil {
			approval["withdrawn_at"] = *d.withdrawn
		}
		if _, err := f.db.DB.NewInsert().Model(&approval).TableExpr(`"decision_approval"`).Exec(ctx); err != nil {
			t.Fatal(err)
		}
	}
	state := d.state
	if state == "" {
		state = "approved"
	}
	for i, row := range f.open(t) {
		if row.VulnerabilityID != f.issueID(t, d.issue) {
			continue
		}
		component := f.upstreamOf(t, row.ComponentID)
		occurrence := decisionRow{
			By: by, Decision: decision, Issue: row.VulnerabilityID, Occurrence: row.OccurrenceIdentity,
			State: state, Unreviewed: d.needsNobody, Component: &component, ProposedAt: d.proposed,
			Ended: d.ended,
		}
		if row.ConsumerID != nil {
			consumer := f.upstreamOf(t, *row.ConsumerID)
			occurrence.Consumer = &consumer
		}
		if d.ended == nil {
			occurrence.Key = fmt.Sprintf("%s-%d", d.issue, i)
		}
		f.decision(t, occurrence)
		if d.oneOccurrence {
			return
		}
	}
}

// upstreamOf is the version a decision about a component is keyed on.
func (f *fixture) upstreamOf(t *testing.T, component int64) string {
	t.Helper()
	var version string
	if err := f.db.DB.NewSelect().TableExpr(`"component" AS "c"`).
		ColumnExpr(finding.ComponentUpstreamExpr).Where(`"c"."id" = ?`, component).
		Scan(t.Context(), &version); err != nil {
		t.Fatal(err)
	}
	return version
}

// burned is the sum of each flow over a burndown, and what is left at its end.
type burned struct{ left, fresh, returned, fixed, dismissed, restored, baseline, departed int }

func burnedOver(b *finding.Burndown) burned {
	var out burned
	for _, p := range b.Points {
		out.fresh += p.New
		out.returned += p.Returned
		out.fixed += p.Fixed
		out.dismissed += p.Dismissed
		out.restored += p.Restored
		out.baseline += p.Baseline
		out.departed += p.Departed
	}
	if len(b.Points) > 0 {
		out.left = b.Points[len(b.Points)-1].Left
	}
	return out
}

// pointOn is the burndown's day holding a moment.
// pointOn is the burndown's point on a day, each point's moves first held to
// their split by band.
func pointOn(t *testing.T, b *finding.Burndown, at time.Time) finding.BurnPoint {
	t.Helper()
	for _, p := range b.Points {
		if err := splitByBand(p); err != nil {
			t.Error(err)
		}
	}
	for _, p := range b.Points {
		if !p.At.Before(at) {
			return p
		}
	}
	return finding.BurnPoint{}
}

func ago(days int) time.Time { return time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour) }

// fourIssues is a first scan of three issues and a later one adding a fourth on
// the same component as the first.
func (f *fixture) fourIssues(t *testing.T) {
	t.Helper()
	f.scannedAt(t, twoConsumers(), ago(20),
		found("CVE-2026-1", libnl), found("CVE-2026-2", teamd), found("CVE-2026-3", swss))
	f.scannedAt(t, twoConsumers(), ago(15),
		found("CVE-2026-1", libnl), found("CVE-2026-2", teamd), found("CVE-2026-3", swss),
		found("CVE-2026-4", libnl))
}

func (f *fixture) burndown(t *testing.T, least string, within finding.Within) *finding.Burndown {
	t.Helper()
	return f.burndownSince(t, time.Time{}, least, within)
}

func (f *fixture) burndownSince(t *testing.T, since time.Time, least string, within finding.Within) *finding.Burndown {
	t.Helper()
	return f.burndownBy(t, f.holding(t, access.PublicTriage), since, least, within)
}

// burndownBy is the burndown a subject reads.
func (f *fixture) burndownBy(t *testing.T, who access.Subject, since time.Time, least string,
	within finding.Within) *finding.Burndown {
	t.Helper()
	b, rows, err := f.store.BurndownRows(t.Context(), who, finding.Scope{}, since, least, within, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reconciled(b); err != nil {
		t.Error(err)
	}
	if err := listedAsCounted(b, rows); err != nil {
		t.Error(err)
	}
	return b
}

// projectedFrom is where a burndown's pace takes what is left today, over
// every day drawn, toward a target: the line of what is left, and its marks
// in every band.
func projectedFrom(b *finding.Burndown, target int) finding.Projection {
	return projectedOver(b, 0, target)
}

// reachedAfter is the day a pace takes a level above its target to it, from
// today: what is above over the pace, as the projection counts it.
func reachedAfter(ahead finding.Projection, above int) time.Time {
	at := time.Duration(float64(above) / ahead.PerDay * 24 * float64(time.Hour))
	return time.Now().UTC().Truncate(24 * time.Hour).Add(at.Truncate(time.Hour))
}

// projectedOver is projectedFrom over a window of days.
func projectedOver(b *finding.Burndown, days, target int) finding.Projection {
	levels := []int{b.Start}
	for i := range b.Points {
		levels = append(levels, b.Points[i].Left)
	}
	return finding.Projected(levels, b.PaceMarks(days), days, target, b.Now)
}

func TestABurndownCountsAFixAndADismissalInForceAsDoneAndAWaitingOneAsLeft(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		f.closeIt(t, "CVE-2026-1", finding.Upgraded, ago(10))
		agreed := ago(8)
		f.dismissed(t, dismissal{issue: "CVE-2026-2", proposed: ago(9), agreed: &agreed})
		// A proposal nobody agreed to answers nothing.
		f.dismissed(t, dismissal{issue: "CVE-2026-3", proposed: ago(6), state: "proposed"})

		b := f.burndown(t, "", finding.Within{})
		if got := burnedOver(b); got != (burned{left: 2, fresh: 1, fixed: 1, dismissed: 1, baseline: 3}) {
			t.Errorf("counted %+v, want three baseline, one new, one fixed, one dismissed and two left", got)
		}
		if p := pointOn(t, b, agreed); p.Dismissed != 1 {
			t.Errorf("the day it was agreed says %d dismissed, want the dismissal counted when it took effect", p.Dismissed)
		}
		if want := ago(20).Truncate(24 * time.Hour); !b.Since.Equal(want) {
			t.Errorf("day 0 is %s, want the day the first scan found anything, %s", b.Since, want)
		}
		if b.Start != 0 {
			t.Errorf("%d were left before day 0, want none before the first scan", b.Start)
		}
	})
}

func TestADismissalNeedingNobodyIsDoneFromItsProposal(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		f.dismissed(t, dismissal{issue: "CVE-2026-2", proposed: ago(7), needsNobody: true, state: "proposed"})

		b := f.burndown(t, "", finding.Within{})
		if p := pointOn(t, b, ago(7)); p.Dismissed != 1 {
			t.Errorf("the day it was proposed says %d dismissed, want one", p.Dismissed)
		}
	})
}

func TestADismissalThatStopsStandingPutsTheIssueBackAsReturned(t *testing.T) {
	// A lapsed or withdrawn dismissal answered the issue for a while. It is
	// back now, so it is not done, and coming back is a return.
	for name, d := range map[string]func(agreed, stopped time.Time) dismissal{
		"lapsed": func(agreed, stopped time.Time) dismissal {
			return dismissal{issue: "CVE-2026-2", proposed: agreed, agreed: &agreed, ended: &stopped, state: "lapsed"}
		},
		"agreement withdrawn": func(agreed, stopped time.Time) dismissal {
			return dismissal{issue: "CVE-2026-2", proposed: agreed, agreed: &agreed, withdrawn: &stopped, state: "proposed"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				f.fourIssues(t)
				f.dismissed(t, d(ago(8), ago(4)))

				b := f.burndown(t, "", finding.Within{})
				if got := burnedOver(b); got.dismissed != 0 || got.returned != 1 || got.left != 4 {
					t.Errorf("counted %+v, want nothing dismissed, one returned and four left", got)
				}
				if p := pointOn(t, b, ago(4)); p.Returned != 1 {
					t.Errorf("the day it stopped says %d returned, want one", p.Returned)
				}
				if p := pointOn(t, b, ago(6)); p.Left != 3 {
					t.Errorf("while it stood %d were left, want three", p.Left)
				}
			})
		})
	}
}

func TestAStatementThatItIsNotAffectedIsDoneAndAClosureThatIsNoFixIsNot(t *testing.T) {
	for _, one := range []struct {
		because          finding.Closure
		fixed, dismissed int
	}{
		{finding.Disclaimed, 0, 1},
		{finding.Patched, 1, 0},
		{finding.Superseded, 0, 0},
		{finding.Unexplained, 0, 0},
	} {
		t.Run(string(one.because), func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				f.fourIssues(t)
				f.closeIt(t, "CVE-2026-3", one.because, ago(5))

				got := burnedOver(f.burndown(t, "", finding.Within{}))
				if got.fixed != one.fixed || got.dismissed != one.dismissed || got.left != 3 {
					t.Errorf("closed as %s counted %+v, want %d fixed, %d dismissed and three left",
						one.because, got, one.fixed, one.dismissed)
				}
			})
		})
	}
}

func TestADeferralAndAPromiseAreNotDone(t *testing.T) {
	for _, outcome := range []string{finding.OutcomeDeferred, finding.OutcomeUpgradeNeeded, finding.OutcomeAffected} {
		t.Run(outcome, func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				f.fourIssues(t)
				agreed := ago(8)
				f.dismissed(t, dismissal{issue: "CVE-2026-2", outcome: outcome, proposed: agreed, agreed: &agreed})

				if got := burnedOver(f.burndown(t, "", finding.Within{})); got.dismissed != 0 || got.left != 4 {
					t.Errorf("a %s decision counted %+v, want nothing done and four left", outcome, got)
				}
			})
		})
	}
}

func TestTheProjectionReachesItsTargetOnlyWhereTheLineFalls(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		f.closeIt(t, "CVE-2026-1", finding.Upgraded, ago(10))
		f.closeIt(t, "CVE-2026-2", finding.Upgraded, ago(9))

		b := f.burndown(t, "", finding.Within{})
		ahead := projectedFrom(b, 0)
		if ahead.Days != len(b.Points) || ahead.From != 0 || ahead.To != 2 || !ahead.Converging {
			t.Fatalf("projected %+v, want from day 0's start to two over all %d days", ahead, len(b.Points))
		}
		if want := reachedAfter(ahead, 2); ahead.ReachedOn == nil || ahead.ReachedOn.Sub(want).Abs() > time.Hour {
			t.Errorf("reaches its target on %v, want %s, two left at %.3f a day", ahead.ReachedOn, want, ahead.PerDay)
		}
	})
}

func TestTheProjectionDrawsNoZeroDateWhereAddedKeepsPace(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		f.closeIt(t, "CVE-2026-1", finding.Upgraded, ago(10))
		f.scannedAt(t, twoConsumers(), ago(3), found("CVE-2026-2", teamd), found("CVE-2026-3", swss),
			found("CVE-2026-4", libnl), found("CVE-2026-5", libnl), found("CVE-2026-6", teamd))

		ahead := projectedFrom(f.burndown(t, "", finding.Within{}), 0)
		if ahead.Converging || ahead.ReachedOn != nil || ahead.PerDay >= 0 {
			t.Errorf("projected %+v, want no zero date where two arrived against one done", ahead)
		}
	})
}

func TestABurndownNarrowsBySeverityAndByPackageIdentifier(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		low := found("CVE-2026-9", teamd)
		low.Issue.Severity = "low"
		f.scannedAt(t, twoConsumers(), ago(20), found("CVE-2026-1", libnl), found("CVE-2026-2", teamd), low)

		if got := burnedOver(f.burndown(t, "high", finding.Within{})); got.left != 2 {
			t.Errorf("high and worse left %d, want the two high issues", got.left)
		}
		chosen := f.burndown(t, "", finding.Within{Purls: []graph.PurlPrefix{graph.ParsePurlPrefix("pkg:deb/debian/libnl-3-200")}})
		if got := burnedOver(chosen); got.left != 1 {
			t.Errorf("chosen by identifier, %d left, want the one issue on libnl", got.left)
		}
		if len(chosen.Chosen) != 1 || chosen.Chosen[0].Package != "pkg:deb/debian/libnl-3-200" ||
			chosen.Chosen[0].Ecosystem != "deb" {
			t.Errorf("chose %+v, want libnl's package in deb", chosen.Chosen)
		}
		if got := burnedOver(f.burndown(t, "", finding.Within{Purls: []graph.PurlPrefix{graph.ParsePurlPrefix("pkg:deb/debian/")}})); got.left != 3 {
			t.Errorf("everything under the path left %d, want all three", got.left)
		}
	})
}

func TestAnIssueAnsweredAtOneOccurrenceAndOpenAtAnotherIsNotDone(t *testing.T) {
	// CVE-2026-1 sits on libnl under swss and under teamd: one answered is
	// not the issue at the component answered.
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		agreed := ago(8)
		f.dismissed(t, dismissal{issue: "CVE-2026-1", proposed: agreed, agreed: &agreed, oneOccurrence: true})
		if got := burnedOver(f.burndown(t, "", finding.Within{})); got.dismissed != 0 || got.left != 4 {
			t.Errorf("counted %+v, want nothing dismissed and four left", got)
		}
	})
}

func TestABurndownFromAPickedDayZeroStartsFromWhatWasLeftThen(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		b := f.burndownSince(t, ago(12), "", finding.Within{})
		if b.Start != 4 || !b.Since.Equal(ago(12).Truncate(24*time.Hour)) {
			t.Errorf("started on %s with %d left, want day 0 as picked with all four", b.Since, b.Start)
		}
		if got := burnedOver(b); got.fresh != 0 || got.baseline != 0 || got.left != 4 {
			t.Errorf("counted %+v, want nothing added after day 0 and four left", got)
		}
	})
}

func TestADayZeroMoreThanTheWidestWindowBackIsMovedToItsStart(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		b := f.burndownSince(t, ago(800), "", finding.Within{})
		want := time.Now().UTC().Truncate(24 * time.Hour).Add(-(finding.MostBurndownDays - 1) * 24 * time.Hour)
		if !b.Since.Equal(want) || len(b.Points) != finding.MostBurndownDays {
			t.Errorf("started on %s over %d days, want %s over %d", b.Since, len(b.Points), want, finding.MostBurndownDays)
		}
	})
}

// The moments are read from the earliest day drawn, so a finding that closed
// before it is not among them; it still opened before day 0 would.
func TestHistoryClosedBeforeTheWidestWindowKeepsDayZeroAtItsStart(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.scannedAt(t, twoConsumers(), ago(800), found("CVE-2026-1", libnl))
		f.closeIt(t, "CVE-2026-1", finding.Upgraded, ago(760))
		f.scannedAt(t, twoConsumers(), ago(100), found("CVE-2026-2", teamd))
		b := f.burndown(t, "", finding.Within{})
		want := time.Now().UTC().Truncate(24 * time.Hour).Add(-(finding.MostBurndownDays - 1) * 24 * time.Hour)
		if !b.Since.Equal(want) || len(b.Points) != finding.MostBurndownDays {
			t.Errorf("started on %s over %d days, want %s over %d", b.Since, len(b.Points), want, finding.MostBurndownDays)
		}
	})
}

func TestASelectionWhoseHistoryAllClosedBeforeTheWidestWindowStartsThere(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.scannedAt(t, twoConsumers(), ago(800), found("CVE-2026-1", libnl))
		f.closeIt(t, "CVE-2026-1", finding.Upgraded, ago(760))
		b := f.burndown(t, "", finding.Within{})
		want := time.Now().UTC().Truncate(24 * time.Hour).Add(-(finding.MostBurndownDays - 1) * 24 * time.Hour)
		if !b.Since.Equal(want) || len(b.Points) != finding.MostBurndownDays {
			t.Errorf("started on %s over %d days, want %s over %d", b.Since, len(b.Points), want, finding.MostBurndownDays)
		}
		if got := burnedOver(b); got.left != 0 {
			t.Errorf("counted %+v, want nothing left", got)
		}
	})
}

func TestAChosenNameIsNamedWhereNothingOfItReachesTheSeverity(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		low := found("CVE-2026-9", teamd)
		low.Issue.Severity = "low"
		f.scannedAt(t, twoConsumers(), ago(20), found("CVE-2026-1", libnl), low)
		b := f.burndown(t, "critical", finding.Within{Components: []string{"teamd"}})
		if got := burnedOver(b); got.left != 0 {
			t.Errorf("critical on teamd left %d, want none", got.left)
		}
		if len(b.Chosen) != 1 || b.MoreChosen {
			t.Errorf("chose %+v (more: %v), want teamd's one package", b.Chosen, b.MoreChosen)
		}
	})
}

func TestABurndownMarksAReturnAfterASharpRemovalAndCountsASmallOneAsReturned(t *testing.T) {
	for name, c := range map[string]struct {
		removed            func() graph.Snapshot
		restored, returned int
	}{
		"the whole inventory lost": {rootOnly, 1, 0},
		"one package of fifteen":   {func() graph.Snapshot { return widened(libnl) }, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				f.scannedAt(t, widened(), ago(20), found("CVE-2026-1", libnl))
				f.scannedAt(t, c.removed(), ago(10))
				f.scannedAt(t, widened(), ago(9), found("CVE-2026-1", libnl))
				got := burnedOver(f.burndown(t, "", finding.Within{}))
				if got.restored != c.restored || got.returned != c.returned || got.left != 1 {
					t.Errorf("counted %+v, want %d restored, %d returned and one left", got, c.restored, c.returned)
				}
			})
		})
	}
}

func TestADismissalSetAsideWithItsAgreementOpenIsNotDone(t *testing.T) {
	// Setting a row aside writes no withdrawal, so the agreement reads as
	// open still; the row no longer standing is what says it holds nothing.
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		agreed := ago(8)
		f.dismissed(t, dismissal{issue: "CVE-2026-2", proposed: ago(9), agreed: &agreed, state: "proposed"})

		if got := burnedOver(f.burndown(t, "", finding.Within{})); got.dismissed != 0 || got.returned != 0 || got.left != 4 {
			t.Errorf("counted %+v, want nothing dismissed or returned and four left", got)
		}
	})
}

func TestADismissalAgreedAfterNowIsNotDone(t *testing.T) {
	// An agreement stamped later than this server's clock reads as not yet
	// taken effect, though the day it falls on is the one drawn last.
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		now := time.Now().UTC()
		f.store.Clock(func() time.Time { return now })
		endOfToday := now.Truncate(24 * time.Hour).Add(24 * time.Hour)
		agreed := now.Add(endOfToday.Sub(now) / 2)
		f.dismissed(t, dismissal{issue: "CVE-2026-2", proposed: ago(1), agreed: &agreed})

		if got := burnedOver(f.burndown(t, "", finding.Within{})); got.dismissed != 0 || got.left != 4 {
			t.Errorf("counted %+v, want nothing dismissed and four left", got)
		}
	})
}

func TestAnIssueClosedOnTwoDaysIsJudgedByTheClosureOnTheDayItLeft(t *testing.T) {
	// CVE-2026-1 sits on libnl under swss and under teamd. Fixed under one
	// first and stated not affected under the other later, it left the
	// backlog by the statement; the earlier fix left nothing.
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		var first int64
		for _, row := range f.open(t) {
			if row.VulnerabilityID == f.issueID(t, "CVE-2026-1") {
				first = row.ID
				break
			}
		}
		if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
			Set(`"closed_at" = ?`, ago(10)).Set(`"closed_because" = ?`, finding.Upgraded).
			Where(`"id" = ?`, first).Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.closeIt(t, "CVE-2026-1", finding.Disclaimed, ago(5))

		b := f.burndown(t, "", finding.Within{})
		if got := burnedOver(b); got.fixed != 0 || got.dismissed != 1 || got.left != 3 {
			t.Errorf("counted %+v, want one dismissed by the statement, nothing fixed and three left", got)
		}
		if p := pointOn(t, b, ago(5)); p.Dismissed != 1 {
			t.Errorf("the day of the statement says %d dismissed, want one", p.Dismissed)
		}
	})
}

func TestADismissalThatLapsedBeforeTheIssueClosedIsNotDone(t *testing.T) {
	// The issue was answered while the dismissal stood and left again when
	// it lapsed, so the day it was agreed is no progress; the closure after
	// it, a supersession, is none either.
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		agreed, lapsed := ago(8), ago(6)
		f.dismissed(t, dismissal{issue: "CVE-2026-3", proposed: agreed, agreed: &agreed, ended: &lapsed, state: "lapsed"})
		f.closeIt(t, "CVE-2026-3", finding.Superseded, ago(4))

		b := f.burndown(t, "", finding.Within{})
		if got := burnedOver(b); got.dismissed != 0 || got.returned != 1 || got.left != 3 {
			t.Errorf("counted %+v, want nothing dismissed, one returned and three left", got)
		}
		if p := pointOn(t, b, lapsed); p.Returned != 1 {
			t.Errorf("the day it lapsed says %d returned, want one", p.Returned)
		}
	})
}

// fixHeld sets what upstream had done about one issue on every row of it: a
// fix state, and the day a fixed version became available where one did.
func (f *fixture) fixHeld(t *testing.T, issue string, state finding.FixState, availableOn *time.Time) {
	t.Helper()
	if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
		Set(`"fix_state" = ?`, state).
		Set(`"fixed_at" = ?`, availableOn).
		Where(`"vulnerability_id" = ?`, f.issueID(t, issue)).
		Exec(t.Context()); err != nil {
		t.Fatalf("set the fix of %s: %v", issue, err)
	}
}

func TestTheNoFixFloorHoldsAnIssueUntilAFixedVersionOfItIsAvailable(t *testing.T) {
	// CVE-2026-1 has a fixed version with no date, CVE-2026-2 none released,
	// CVE-2026-3 one from five days back, CVE-2026-4 none scheduled.
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		available := ago(5).Truncate(24 * time.Hour)
		f.fixHeld(t, "CVE-2026-2", finding.NoFix, nil)
		f.fixHeld(t, "CVE-2026-3", finding.FixedUpstream, &available)
		f.fixHeld(t, "CVE-2026-4", finding.Unscheduled, nil)

		b := f.burndownSince(t, ago(12), "", finding.Within{})
		if b.Start != 4 || b.StartNoFix != 3 {
			t.Errorf("day 0 started with %d left and %d with no fix, want four and three", b.Start, b.StartNoFix)
		}
		if p := pointOn(t, b, ago(10)); p.Left != 4 || p.NoFix != 3 || p.NoFixBySeverity["high"] != 3 {
			t.Errorf("before the fix, %d left and %d with no fix (%v), want four and three, all high",
				p.Left, p.NoFix, p.NoFixBySeverity)
		}
		if p := pointOn(t, b, available); !p.At.Equal(available) || p.NoFix != 3 {
			t.Errorf("at the end of the day before the fix, %d with no fix, want three", p.NoFix)
		}
		if p := pointOn(t, b, available.Add(time.Nanosecond)); p.NoFix != 2 {
			t.Errorf("at the end of the fix's day, %d with no fix, want two", p.NoFix)
		}
		if p := pointOn(t, b, ago(3)); p.Left != 4 || p.NoFix != 2 {
			t.Errorf("after the fix, %d left and %d with no fix, want four and two", p.Left, p.NoFix)
		}
	})
}

func TestAFixStateTheScannerDidNotGiveIsNotOnTheNoFixFloor(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		f.fixHeld(t, "CVE-2026-2", finding.NoFix, nil)
		f.fixHeld(t, "CVE-2026-3", finding.FixUnknown, nil)

		if p := pointOn(t, f.burndown(t, "", finding.Within{}), ago(3)); p.NoFix != 1 {
			t.Errorf("%d with no fix, want CVE-2026-2 alone", p.NoFix)
		}
	})
}

func TestTheProjectionAimsAtTodaysNoFixCount(t *testing.T) {
	for _, c := range []struct {
		name   string
		noFix  []string
		target int
		// above is how many are left above the target, or -1 for no date.
		above int
	}{
		{"one above the no-fix count", []string{"CVE-2026-2"}, 1, 1},
		{"at the no-fix count", []string{"CVE-2026-2", "CVE-2026-4"}, 2, -1},
	} {
		t.Run(c.name, func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				f.fourIssues(t)
				f.closeIt(t, "CVE-2026-1", finding.Upgraded, ago(10))
				f.closeIt(t, "CVE-2026-3", finding.Upgraded, ago(9))
				for _, issue := range c.noFix {
					f.fixHeld(t, issue, finding.NoFix, nil)
				}

				b := f.burndownBy(t, f.holding(t, access.PublicTriage), time.Time{}, "", finding.Within{})
				noFix := b.Points[len(b.Points)-1].NoFix
				ahead := projectedFrom(b, noFix)
				// Toward zero at the same pace, two left.
				if z := projectedFrom(b, 0); z.PerDay != ahead.PerDay || z.ReachedOn == nil ||
					z.ReachedOn.Sub(reachedAfter(z, 2)).Abs() > time.Hour {
					t.Errorf("projected toward zero %+v, want the same pace and two left", z)
				}
				if noFix != c.target || ahead.Target != c.target || !ahead.Converging {
					t.Fatalf("projected %+v from %d with no fix, want a target of %d, converging", ahead, noFix, c.target)
				}
				switch {
				case c.above < 0 && ahead.ReachedOn != nil:
					t.Errorf("at the no-fix count already, reached on %s, want no date", ahead.ReachedOn)
				case c.above >= 0 && (ahead.ReachedOn == nil || ahead.ReachedOn.Sub(reachedAfter(ahead, c.above)).Abs() > time.Hour):
					t.Errorf("reached on %v, want %s", ahead.ReachedOn, reachedAfter(ahead, c.above))
				}
			})
		})
	}
}

func TestAnUndisclosedFindingMovesNoNoFixCountForAReaderWhoCannotSeeIt(t *testing.T) {
	// CVE-2026-1 sits on libnl under swss and under teamd. Under one it has
	// no fix; under the other it has one, and that finding is undisclosed.
	each(t, func(t *testing.T, f *fixture) {
		f.fourIssues(t)
		f.fixHeld(t, "CVE-2026-1", finding.NoFix, nil)
		var hidden int64
		for _, row := range f.open(t) {
			if row.VulnerabilityID == f.issueID(t, "CVE-2026-1") {
				hidden = row.ID
				break
			}
		}
		if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
			Set(`"fix_state" = ?`, finding.FixedUpstream).
			Set(`"visibility" = ?`, access.Private).
			Where(`"id" = ?`, hidden).Exec(t.Context()); err != nil {
			t.Fatal(err)
		}

		for _, c := range []struct {
			name  string
			who   access.Subject
			noFix int
		}{
			{"disclosed alone", f.holding(t, access.PublicTriage), 1},
			{"undisclosed too", f.holding(t, access.PublicTriage, access.PrivateTriage), 0},
		} {
			b := f.burndownBy(t, c.who, time.Time{}, "", finding.Within{})
			if p := b.Points[len(b.Points)-1]; p.Left != 4 || p.NoFix != c.noFix {
				t.Errorf("reading %s: %d left and %d with no fix, want four left and %d",
					c.name, p.Left, p.NoFix, c.noFix)
			}
		}
	})
}

func TestAMomentTwoBuildsShareHasAFixWhereEitherBuildsFindingsDo(t *testing.T) {
	// CVE-2026-1 opens with no run at one moment in two builds, each its own
	// chunk, so the two reductions are merged into one moment; one build's
	// findings have no fix and the other's have one.
	available := ago(5).Truncate(24 * time.Hour)
	for _, c := range []struct {
		name         string
		first, other func(*testing.T, *fixture, int64)
		// before and after are what has no fix ten and three days back.
		before, after int
	}{
		{"no fix, then fixed with no date", noFixIn, fixedIn(nil), 0, 0},
		{"fixed with no date, then no fix", fixedIn(nil), noFixIn, 0, 0},
		{"no fix, then fixed five days back", noFixIn, fixedIn(&available), 1, 0},
		{"fixed five days back, then no fix", fixedIn(&available), noFixIn, 1, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				ctx := t.Context()
				f.store.ChunkRows(1)
				reported := []finding.Reported{found("CVE-2026-1", libnl)}
				f.scannedAt(t, twoConsumers(), ago(20), reported...)
				other := f.anotherVariant(t, "variant-01")
				f.shippedTo(t, other, twoConsumers())
				if _, err := f.store.Apply(ctx, other, f.runOn(t, other), reported); err != nil {
					t.Fatal(err)
				}
				if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
					Set(`"opened_run_id" = NULL`).Set(`"opened_at" = ?`, ago(20)).
					Where(`"vulnerability_id" = ?`, f.issueID(t, "CVE-2026-1")).Exec(ctx); err != nil {
					t.Fatal(err)
				}
				c.first(t, f, f.build)
				c.other(t, f, other)

				b := f.burndown(t, "", finding.Within{})
				if p := pointOn(t, b, ago(10)); p.Left != 1 || p.NoFix != c.before {
					t.Errorf("ten days back, %d left and %d with no fix, want one and %d", p.Left, p.NoFix, c.before)
				}
				if p := pointOn(t, b, ago(3)); p.Left != 1 || p.NoFix != c.after {
					t.Errorf("three days back, %d left and %d with no fix, want one and %d", p.Left, p.NoFix, c.after)
				}
			})
		})
	}
}

// noFixIn says upstream has released no fix for any finding in a build.
func noFixIn(t *testing.T, f *fixture, build int64) {
	t.Helper()
	fixIn(t, f, build, finding.NoFix, nil)
}

// fixedIn says a fixed version exists for every finding in a build, available
// from a day or with no date.
func fixedIn(availableOn *time.Time) func(*testing.T, *fixture, int64) {
	return func(t *testing.T, f *fixture, build int64) {
		t.Helper()
		fixIn(t, f, build, finding.FixedUpstream, availableOn)
	}
}

func fixIn(t *testing.T, f *fixture, build int64, state finding.FixState, availableOn *time.Time) {
	t.Helper()
	if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
		Set(`"fix_state" = ?`, state).Set(`"fixed_at" = ?`, availableOn).
		Where(`"build_id" = ?`, build).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}
