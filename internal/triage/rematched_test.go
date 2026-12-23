// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triage_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

// standingCase is one kind of standing correction over a world of its own: two
// issues it answers, and how another is opened that it covers.
type standingCase struct {
	in          build
	component   int64
	place       string
	first, rest int64
	covers      func(issue int64)
	propose     func() (int64, error)
}

// eachKind runs fn for each kind of standing correction.
func eachKind(t *testing.T, engines func(*testing.T, func(*testing.T, *fixture)),
	fn func(t *testing.T, f *fixture, c standingCase)) {

	t.Helper()
	t.Run("by name", func(t *testing.T) {
		engines(t, func(t *testing.T, f *fixture) {
			w := f.curlWorld(t)
			fn(t, f, standingCase{in: w.in, component: w.curl, place: placeOfCurl, first: w.wrong, rest: w.alsoWrong,
				covers: func(issue int64) {
					f.underNames(t, w.in, issue, w.curl, placeOfCurl, "haxx:libcurl", access.Public)
				},
				propose: func() (int64, error) {
					made, err := f.store.ProposeByName(t.Context(), f.triager, f.curlCorrection())
					return made.DecisionID, err
				}})
		})
	})
	t.Run("by source paths", func(t *testing.T) {
		engines(t, func(t *testing.T, f *fixture) {
			w := f.perfWorld(t)
			const place = "place-of-linux-perf"
			fn(t, f, standingCase{in: w.in, component: w.perf, place: place, first: w.outside, rest: w.alsoOutside,
				covers: func(issue int64) {
					f.throughSource(t, w.in, issue, w.perf, place, "linux", access.Public)
				},
				propose: func() (int64, error) {
					made, err := f.store.ProposeBySource(t.Context(), f.triager, f.perfCorrection())
					return made.DecisionID, err
				}})
		})
	})
}

func (c standingCase) proposed(t *testing.T) int64 {
	t.Helper()
	decision, err := c.propose()
	if err != nil {
		t.Fatal(err)
	}
	return decision
}

// flawAt records a flaw in the case's component at its place, in another build.
func (f *fixture) flawAt(t *testing.T, c standingCase, issue int64) build {
	t.Helper()
	in := f.build(t, f.product, "2026.12")
	id := f.throughSource(t, in, issue, c.component, c.place, "", access.Public)
	if _, err := f.db.DB.NewUpdate().Table("finding").Set(`"kind" = ?`, finding.Entered).
		Where(`"id" = ?`, id).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	return in
}

// outOfForce takes a row out of force as a merge superseding it does: with no
// withdrawal recorded on its answer.
func (f *fixture) outOfForce(t *testing.T, id int64) {
	t.Helper()
	if changed, err := finding.LapseOccurrences(t.Context(), f.db.DB, []int64{id},
		time.Now().UTC().Truncate(time.Microsecond)); err != nil || changed != 1 {
		t.Fatalf("lapsing the row changed %d (%v), want one", changed, err)
	}
}

// stated is a version a row holds, empty where it holds none.
func stated(version *string) string {
	if version == nil {
		return ""
	}
	return *version
}

// Agreeing to a correction leaves out an answer whose issue is matched
// otherwise since it was proposed, and with none left there is nothing to agree
// to. The next pass withdraws it.
func TestAgreeingLeavesOutAnAnswerMatchedOtherwiseSince(t *testing.T) {
	eachKind(t, each, func(t *testing.T, f *fixture, c standingCase) {
		decision := c.proposed(t)
		rows, _ := f.answeredIssues(t, decision)
		in := f.flawAt(t, c, c.first)
		if err := agreeTo(t.Context(), f.store, f.reviewer, decision, ""); err != nil {
			t.Fatal(err)
		}
		if got := f.rowOf(t, rows[c.first].ID); got.State != triage.Proposed {
			t.Errorf("the answer matched otherwise is %q after agreeing, want waiting", got.State)
		}
		if got := f.rowOf(t, rows[c.rest].ID); got.State != triage.Approved {
			t.Errorf("the answer still borne out is %q after agreeing, want approved", got.State)
		}
		if err := agreeTo(t.Context(), f.store, f.reviewer, decision, ""); !errors.Is(err, triage.ErrNoLongerAnswers) {
			t.Errorf("agreeing with only that answer left gave %v, want that nothing waiting holds", err)
		}
		if _, err := f.store.AnswerBySource(t.Context(), in.build); err != nil {
			t.Fatal(err)
		}
		if got := f.rowOf(t, rows[c.first].ID); got.State != triage.LapsedState {
			t.Errorf("the answer matched otherwise is %q after a pass, want lapsed", got.State)
		}
	})
}

// A lapsed answer whose issue is matched otherwise since is brought back by
// neither path: a revision's agreement leaves it out, and re-affirming it, alone
// or with its decision, waits for a second person.
func TestALapsedAnswerMatchedOtherwiseSinceTakesNoAgreementAlong(t *testing.T) {
	eachKind(t, each, func(t *testing.T, f *fixture, c standingCase) {
		decision := c.proposed(t)
		if err := agreeTo(t.Context(), f.store, f.reviewer, decision, ""); err != nil {
			t.Fatal(err)
		}
		rows, _ := f.answeredIssues(t, decision)
		f.outOfForce(t, rows[c.first].ID)
		f.flawAt(t, c, c.first)
		if _, err := f.store.Revise(t.Context(), f.triager, decision, "Read again."); err != nil {
			t.Fatal(err)
		}
		if err := agreeTo(t.Context(), f.store, f.reviewer, decision, ""); err != nil {
			t.Fatal(err)
		}
		if got := f.rowOf(t, rows[c.first].ID); got.State != triage.Proposed {
			t.Errorf("the lapsed answer is %q after a revision is agreed to, want waiting", got.State)
		}
	})
	for _, whole := range []bool{false, true} {
		eachKind(t, each, func(t *testing.T, f *fixture, c standingCase) {
			decision := c.proposed(t)
			if err := agreeTo(t.Context(), f.store, f.reviewer, decision, ""); err != nil {
				t.Fatal(err)
			}
			rows, _ := f.answeredIssues(t, decision)
			again := func(issue int64) triage.State {
				t.Helper()
				row := rows[issue]
				f.outOfForce(t, row.ID)
				if whole {
					made, err := f.store.ReaffirmDecision(t.Context(), f.triager, triage.ReaffirmingDecision{
						PreviousDecisionID: decision, Reasoning: "Still so.", By: f.proposer, Bounds: triage.DefaultBounds()})
					if err != nil {
						t.Fatal(err)
					}
					return f.rowOf(t, made.DecisionOccurrences[0]).State
				}
				made, err := f.store.Reaffirm(t.Context(), f.triager, triage.Reaffirmation{PreviousID: row.ID,
					Occurrence: triage.Occurrence{ProductID: row.ProductID, VulnerabilityID: issue,
						OccurrenceIdentity: row.OccurrenceIdentity, Visibility: row.Visibility,
						ComponentUpstream: stated(row.ComponentUpstreamVersion), ConsumerUpstream: stated(row.ConsumerUpstreamVersion)},
					Reasoning: "Still so.", By: f.proposer})
				if err != nil {
					t.Fatal(err)
				}
				return made.State
			}
			if got := again(c.rest); got != triage.Approved {
				t.Errorf("an answer still borne out is %q re-affirmed (whole %v), want approved", got, whole)
			}
			f.flawAt(t, c, c.first)
			if got := again(c.first); got != triage.Proposed {
				t.Errorf("an answer matched otherwise is %q re-affirmed (whole %v), want waiting", got, whole)
			}
		})
	}
}

// A flaw a person recorded is a match on the package itself in a build whose
// last run recorded no sources: no run reads it.
func TestARecordedFlawWithdrawsWhereNoSourcesWereRecorded(t *testing.T) {
	eachKind(t, each, func(t *testing.T, f *fixture, c standingCase) {
		decision := c.proposed(t)
		rows, _ := f.answeredIssues(t, decision)
		in := f.flawAt(t, c, c.first)
		if _, err := f.db.DB.NewUpdate().Table("scan_run").Set(`"sources_recorded" = ?`, false).
			Where(`"id" = ?`, in.run).Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.AnswerBySource(t.Context(), c.in.build); err != nil {
			t.Fatal(err)
		}
		if got := f.rowOf(t, rows[c.first].ID); got.State != triage.LapsedState {
			t.Errorf("the answer about the recorded issue is %q, want lapsed", got.State)
		}
	})
}

// joining is a report of an issue naming another, applied as a merge on this
// handle.
func joining(ctx context.Context, db bun.IDB, one, other string) error {
	return database.Within(ctx, db, func(ctx context.Context, tx bun.IDB) error {
		_, err := finding.NewVulnerabilities(tx).Intern(ctx, []finding.Named{{Identifier: one, Aliases: []string{other}}})
		return err
	})
}

// A merge joining an answered issue to a flaw somebody has decided about
// withdraws the answer before it compares the two decisions, so the approved
// answer does not take the person's proposal out of force. Both stand at any
// version, as two that hold one key do.
func TestAMergeWithdrawingAnAnswerKeepsADecisionAboutTheFlaw(t *testing.T) {
	const published, flaw = "CVE-2026-93101", "GHSA-AAAA-9310-0001"
	eachKind(t, each, func(t *testing.T, f *fixture, c standingCase) {
		issue := f.kernelIssue(t, published, "kernel/sched/core.c")
		c.covers(issue)
		decision := c.proposed(t)
		if err := agreeTo(t.Context(), f.store, f.reviewer, decision, ""); err != nil {
			t.Fatal(err)
		}
		rows, _ := f.answeredIssues(t, decision)
		recorded := f.kernelIssue(t, flaw)
		f.flawAt(t, c, recorded)
		answer := rows[issue]
		own, err := f.store.Propose(t.Context(), f.triager, triage.Proposal{
			Occurrence: triage.Occurrence{ProductID: f.product, VulnerabilityID: recorded,
				OccurrenceIdentity: c.place, Visibility: access.Public,
				ComponentUpstream: stated(answer.ComponentUpstreamVersion),
				ConsumerUpstream:  stated(answer.ConsumerUpstreamVersion)},
			Outcome: triage.Mismatched, Justification: triage.CodeNotPresent, Reasoning: "Recorded against the wrong package.", By: f.proposer, NeedsApproval: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := joining(t.Context(), f.db.DB, published, flaw); err != nil {
			t.Fatal(err)
		}
		if got := f.rowOf(t, answer.ID); got.State != triage.LapsedState {
			t.Errorf("the answer is %q after the merge, want lapsed", got.State)
		}
		f.standsAs(t, own.ID, f.issueNamed(t, published))
	})
}

// standsAs expects a decision standing and holding its key under this issue, so
// no second one can be made at its occurrence.
func (f *fixture) standsAs(t *testing.T, id, issue int64) {
	t.Helper()
	row := f.rowOf(t, id)
	want := finding.LiveKey(row.ProductID, issue, row.OccurrenceIdentity,
		stated(row.ComponentUpstreamVersion), stated(row.ConsumerUpstreamVersion), true)
	if row.State.Ended() || row.LiveKey == nil || *row.LiveKey != want {
		t.Errorf("the decision is %q and holds %q, want standing and holding %q", row.State, stated(row.LiveKey), want)
	}
}

// One scan merging an issue into a second and the second into a third settles
// the decisions of all three once, after the answer among them is withdrawn. The
// answer, approved and out of force by then, supersedes nothing, and the
// person's decision holds its key under the last.
func TestAScanChainingTwoMergesKeepsADecisionUnderTheLastIssue(t *testing.T) {
	const first, second, third = "GHSA-AAAA-9500-0001", "GHSA-AAAA-9500-0002", "CVE-2026-95001"
	eachKind(t, each, func(t *testing.T, f *fixture, c standingCase) {
		decided, answered := f.kernelIssue(t, first), f.kernelIssue(t, second, "kernel/sched/core.c")
		c.covers(answered)
		decision := c.proposed(t)
		if err := agreeTo(t.Context(), f.store, f.reviewer, decision, ""); err != nil {
			t.Fatal(err)
		}
		rows, _ := f.answeredIssues(t, decision)
		answer := rows[answered]
		own, err := f.store.Propose(t.Context(), f.triager, triage.Proposal{
			Occurrence: triage.Occurrence{ProductID: f.product, VulnerabilityID: decided,
				OccurrenceIdentity: c.place, Visibility: access.Public,
				ComponentUpstream: stated(answer.ComponentUpstreamVersion), ConsumerUpstream: stated(answer.ConsumerUpstreamVersion)},
			Outcome: triage.Mismatched, Justification: triage.CodeNotPresent, Reasoning: "Another package.",
			By: f.proposer, NeedsApproval: true})
		if err != nil {
			t.Fatal(err)
		}
		f.flawAt(t, c, f.kernelIssue(t, third))
		theirs, store := f.elsewhere(t), finding.NewStore(f.db.DB)
		run, err := store.Begin(t.Context(), finding.Run{BuildID: theirs.build, Scanner: "grype", RanHere: true})
		if err != nil {
			t.Fatal(err)
		}
		at := graph.Described{Purl: "pkg:generic/elsewhere@1", Name: "elsewhere", Version: "1"}
		applied, err := store.Apply(t.Context(), theirs.build, run.ID, []finding.Reported{
			{Issue: finding.Named{Identifier: second, Aliases: []string{first}, Severity: "high"}, Component: at},
			{Issue: finding.Named{Identifier: third, Aliases: []string{second}, Severity: "high"}, Component: at}})
		if err != nil {
			t.Fatal(err)
		}
		if applied.Merged != 2 || len(applied.Withdrawn) != 1 {
			t.Fatalf("merged %d and withdrew %d, want two and one", applied.Merged, len(applied.Withdrawn))
		}
		if got := f.rowOf(t, answer.ID); got.State != triage.LapsedState || got.LiveKey != nil {
			t.Errorf("the answer is %q and holds %q, want lapsed and nothing", got.State, stated(got.LiveKey))
		}
		f.standsAs(t, own.ID, f.issueNamed(t, third))
	})
}

// An open finding matched another way withdraws an answer at the next pass, and
// the same finding closed withdraws nothing. A match through another source, or
// under another name, is one way.
func TestOnlyAnOpenFindingMatchedAnotherWayWithdraws(t *testing.T) {
	eachKind(t, each, func(t *testing.T, f *fixture, c standingCase) {
		decision := c.proposed(t)
		rows, _ := f.answeredIssues(t, decision)
		in := f.build(t, f.product, "2026.12")
		for _, issue := range []int64{c.first, c.rest} {
			id := f.throughSource(t, in, issue, c.component, c.place, "another-source", access.Public)
			update := f.db.DB.NewUpdate().Table("finding").Set(`"matched_names" = ?`, "acme:another").Where(`"id" = ?`, id)
			if issue == c.first {
				update = update.Set(`"closed_at" = ?`, time.Now().UTC().Truncate(time.Microsecond))
			}
			if _, err := update.Exec(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.store.AnswerBySource(t.Context(), c.in.build); err != nil {
			t.Fatal(err)
		}
		if got := f.rowOf(t, rows[c.first].ID); got.State.Ended() {
			t.Errorf("a closed finding left the answer %q, want standing", got.State)
		}
		if got := f.rowOf(t, rows[c.rest].ID); got.State != triage.LapsedState {
			t.Errorf("an open finding left the answer %q, want lapsed", got.State)
		}
	})
}

// elsewhere is a build of a product holding nothing.
func (f *fixture) elsewhere(t *testing.T) build {
	t.Helper()
	other, err := catalog.NewStore(f.db.DB).DeclareProduct(t.Context(), "elsewhere", "Elsewhere")
	if err != nil {
		t.Fatal(err)
	}
	return f.build(t, other.ID, "main")
}

// scanJoining is a scan of this build reporting an issue under both names,
// applied on this handle.
func scanJoining(ctx context.Context, db *bun.DB, in build, one, other string) (finding.Applied, error) {
	store := finding.NewStore(db)
	run, err := store.Begin(ctx, finding.Run{BuildID: in.build, Scanner: "grype", RanHere: true})
	if err != nil {
		return finding.Applied{}, err
	}
	return store.Apply(ctx, in.build, run.ID, []finding.Reported{{
		Issue:     finding.Named{Identifier: one, Aliases: []string{other}, Severity: "high"},
		Component: graph.Described{Purl: "pkg:generic/elsewhere@1", Name: "elsewhere", Version: "1"},
	}})
}

// A pass or an approval answering an issue and a merge joining it to a recorded
// flaw, at once, leave no answer: neither reads what the other writes, and the
// correction's stamp makes one of them go again. Each lands inside the other,
// for a merge on its own and for one a scan of another product applies.
func TestAPassAndAMergeAtOnceLeaveNoAnswerToARecordedFlaw(t *testing.T) {
	const published, flaw = "CVE-2026-93001", "GHSA-AAAA-9300-0001"
	for _, order := range []struct {
		name, read, write string
		mergeLands        bool
		scan, approval    bool
	}{
		{name: "merge inside the pass", read: "source_correction", write: "decision_occurrence", mergeLands: true},
		{name: "pass inside the merge", read: "source_correction", write: "decision_stamp"},
		{name: "scan inside the pass", read: "source_correction", write: "decision_occurrence", mergeLands: true, scan: true},
		{name: "pass inside the scan", read: "source_correction", write: "decision_stamp", scan: true},
		{name: "scan inside the approval", read: "source_correction", write: "decision_occurrence", mergeLands: true, scan: true, approval: true},
		{name: "approval inside the scan", read: "source_correction", write: "decision_stamp", scan: true, approval: true},
	} {
		t.Run(order.name, func(t *testing.T) {
			eachKind(t, servers, func(t *testing.T, f *fixture, c standingCase) {
				decision := c.proposed(t)
				agree := func(ctx context.Context, db *bun.DB) error {
					return agreeTo(ctx, triage.NewStore(db), f.reviewer, decision, "")
				}
				if !order.approval {
					if err := agree(t.Context(), f.db.DB); err != nil {
						t.Fatal(err)
					}
				}
				issue := f.kernelIssue(t, published, "kernel/sched/core.c")
				c.covers(issue)
				if order.approval {
					if _, err := f.store.AnswerBySource(t.Context(), c.in.build); err != nil {
						t.Fatal(err)
					}
				}
				f.flawAt(t, c, f.kernelIssue(t, flaw))
				theirs := f.elsewhere(t)

				answer := func(ctx context.Context, db *bun.DB) error {
					if order.approval {
						return agree(ctx, db)
					}
					_, err := triage.NewStore(db).AnswerBySource(ctx, c.in.build)
					return err
				}
				merge := func(ctx context.Context, db *bun.DB) error {
					if !order.scan {
						return joining(ctx, db, published, flaw)
					}
					_, err := scanJoining(ctx, db, theirs, published, flaw)
					return err
				}
				outer, inner := merge, answer
				if order.mergeLands {
					outer, inner = answer, merge
				}
				hooked, rival := dbtest.RivalAfterRead(t, f.db, order.read, order.write, 5*time.Second,
					func() error { return inner(context.Background(), f.db.DB) })
				// An approval whose rows moved under it is refused, to be read again.
				allowed := func(err error, answers bool) bool {
					return err == nil || order.approval && answers && refusal.In(err)
				}
				if err := outer(t.Context(), hooked); !allowed(err, order.mergeLands) {
					t.Fatal(err)
				}
				if err := rival(); !allowed(err, !order.mergeLands) {
					t.Fatalf("the rival: %v", err)
				}
				live, err := f.db.DB.NewSelect().TableExpr(finding.DecisionOccurrences).
					Where(`"de"."decision_id" = ?`, decision).Where(`"dv"."issue_id" = ?`, issue).
					Where(`"de"."live_key" IS NOT NULL`).Count(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if live != 0 {
					t.Errorf("%d answers stand about an issue recorded as a flaw", live)
				}
			})
		})
	}
}

// A scan whose first attempt loses the race for a correction's stamp reports an
// answer it withdrew once, whatever the attempt rolled back had read.
func TestAScanGoingAgainReportsAnAnswerWithdrawnOnce(t *testing.T) {
	const published, flaw = "CVE-2026-93001", "GHSA-AAAA-9300-0001"
	eachKind(t, servers, func(t *testing.T, f *fixture, c standingCase) {
		issue := f.kernelIssue(t, published, "kernel/sched/core.c")
		c.covers(issue)
		decision := c.proposed(t)
		rows, _ := f.answeredIssues(t, decision)
		f.flawAt(t, c, f.kernelIssue(t, flaw))
		theirs := f.elsewhere(t)
		held, err := finding.DecisionStamps(t.Context(), f.db.DB, []int64{decision})
		if err != nil {
			t.Fatal(err)
		}
		hooked, rival := dbtest.RivalAfterRead(t, f.db, "source_correction", "decision_stamp", 5*time.Second,
			func() error { return finding.Restamp(context.Background(), f.db.DB, decision, held[decision]) })
		applied, err := scanJoining(t.Context(), hooked, theirs, published, flaw)
		if err != nil {
			t.Fatal(err)
		}
		if err := rival(); err != nil {
			t.Fatal(err)
		}
		want := []finding.AnswerWithdrawn{{DecisionOccurrenceID: rows[issue].ID, Because: finding.WithdrawnByMatch}}
		if !slices.Equal(applied.Withdrawn, want) {
			t.Errorf("the scan reports %+v withdrawn, want %+v", applied.Withdrawn, want)
		}
	})
}
