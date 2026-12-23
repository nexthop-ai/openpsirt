// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triage_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

// The issue a correction answers and the name it is read as once merged.
const (
	answeredAs = "GHSA-AAAA-9400-0001"
	readAs     = "CVE-2026-94001"
)

// attacked records an incident through an issue, on this handle.
func (f *fixture) attacked(ctx context.Context, db *bun.DB, issue int64) (*triage.Incident, triage.Undone, error) {
	return triage.NewStore(db).RecordIncident(ctx, f.triager, f.product, issue,
		time.Now().UTC().Add(-time.Hour), "A customer sent packet captures.")
}

// apart is an open finding of an issue at a place no correction covers, so the
// issue is there to record an incident through.
func (f *fixture) apart(t *testing.T, issue int64) {
	t.Helper()
	f.throughSource(t, f.build(t, f.product, "apart"), issue, f.component(t, "elsewhere", "1"), "place-apart", "", access.Public)
}

// issueNamed is the issue an identifier is read as.
func (f *fixture) issueNamed(t *testing.T, name string) int64 {
	t.Helper()
	id, err := finding.NewVulnerabilities(f.db.DB).ByName(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// approvedOrRefused is an approval's answer, where a refusal says to read again.
func approvedOrRefused(err error) error {
	if refusal.In(err) {
		return nil
	}
	return err
}

// Whatever left an answer live beside a standing incident, an approval leaves
// the answer out and the next pass withdraws it for the incident, about the
// issue it is read as, while the correction's other answer stands. Clearing the
// incident gives nothing back.
func TestAnAnswerBesideAStandingIncidentIsLeftOutAndWithdrawn(t *testing.T) {
	for _, way := range []struct {
		name    string
		reaches func(t *testing.T, f *fixture, decision, issue int64) *triage.Incident
	}{
		// What a merge in a release that never asked leaves: the incident
		// stands under the issue kept, the answer under the one absorbed.
		{"left by an earlier release", func(t *testing.T, f *fixture, _, answered int64) *triage.Incident {
			f.kernelIssue(t, readAs)
			if err := joining(t.Context(), f.db.DB, readAs, answeredAs); err != nil {
				t.Fatal(err)
			}
			kept, now := f.issueNamed(t, readAs), time.Now().UTC().Truncate(time.Microsecond)
			if kept == answered {
				t.Fatal("the answer is filed under the issue kept, so reading it as another is not tested")
			}
			record := &triage.Incident{VulnerabilityID: kept, LiveVulnerabilityID: &kept, ProductID: f.product,
				KnownAt: now, RecordedAt: now, RecordedBy: f.proposer, Grounds: "Packet captures."}
			if _, err := f.db.DB.NewInsert().Model(record).Exec(t.Context()); err != nil {
				t.Fatal(err)
			}
			return record
		}},
		{"brought back by a revision", func(t *testing.T, f *fixture, decision, issue int64) *triage.Incident {
			rows, _ := f.answeredIssues(t, decision)
			f.outOfForce(t, rows[issue].ID)
			record, _, err := f.attacked(t.Context(), f.db.DB, issue)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.store.Revise(t.Context(), f.triager, decision, "Read again."); err != nil {
				t.Fatal(err)
			}
			return record
		}},
	} {
		t.Run(way.name, func(t *testing.T) {
			eachKind(t, each, func(t *testing.T, f *fixture, c standingCase) {
				issue := f.kernelIssue(t, answeredAs, "kernel/sched/core.c")
				c.covers(issue)
				decision := c.proposed(t)
				rows, _ := f.answeredIssues(t, decision)
				if err := agreeTo(t.Context(), f.store, f.reviewer, decision, ""); err != nil {
					t.Fatal(err)
				}
				record := way.reaches(t, f, decision, issue)
				if _, err := f.store.Revise(t.Context(), f.triager, decision, "Read once more."); err != nil {
					t.Fatal(err)
				}
				if err := agreeTo(t.Context(), f.store, f.reviewer, decision, ""); err != nil {
					t.Fatal(err)
				}
				if got := f.rowOf(t, rows[issue].ID); got.State != triage.Proposed {
					t.Errorf("the answer beside an incident is %q after agreeing, want waiting", got.State)
				}
				if got := f.rowOf(t, rows[c.rest].ID); got.State != triage.Approved {
					t.Errorf("another answer is %q after agreeing, want approved", got.State)
				}
				if err := agreeTo(t.Context(), f.store, f.reviewer, decision, ""); !errors.Is(err, triage.ErrNoLongerAnswers) {
					t.Errorf("agreeing with only that answer left gave %v, want that nothing waiting holds", err)
				}
				f.withdrawnForTheIncident(t, c, decision, rows[issue].ID)
				if got := f.rowOf(t, rows[c.rest].ID); got.State != triage.Approved {
					t.Errorf("another answer is %q after the pass, want approved", got.State)
				}

				if err := f.store.ClearIncident(t.Context(), f.triager, record.ID, "Another deployment's."); err != nil {
					t.Fatal(err)
				}
				pass, err := f.store.AnswerBySource(t.Context(), c.in.build)
				if err != nil {
					t.Fatal(err)
				}
				if got := f.rowOf(t, rows[issue].ID); pass.Answered != 0 || got.State != triage.LapsedState {
					t.Errorf("clearing the incident answered %d and left the answer %q, want none and lapsed",
						pass.Answered, got.State)
				}
			})
		})
	}
}

// withdrawnForTheIncident runs a pass and expects it to withdraw this answer
// alone, for an incident, telling whoever proposed it so.
func (f *fixture) withdrawnForTheIncident(t *testing.T, c standingCase, decision, row int64) {
	t.Helper()
	pass, err := f.store.AnswerBySource(t.Context(), c.in.build)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.rowOf(t, row); got.State != triage.LapsedState {
		t.Errorf("the answer beside an incident is %q after a pass, want lapsed", got.State)
	}
	if told := pass.Withdrawn.Told; pass.Withdrawn.Rows != 1 || len(told) != 1 ||
		told[0].SourceWithdrawn != triage.WithdrawnByIncident || told[0].PersonID != f.proposer {
		t.Errorf("the pass withdrew %d and told %+v, want one, by the incident", pass.Withdrawn.Rows, told)
	}
	answers, err := f.store.SourceAnswers(t.Context(), []int64{row})
	if err != nil {
		t.Fatal(err)
	}
	if answers[row].Because != triage.WithdrawnByIncident {
		t.Errorf("the answer to correction %d reads as withdrawn by %q, want the incident", decision, answers[row].Because)
	}
}

// Re-affirming an answer whose issue an incident stands through waits for a
// second person.
func TestALapsedAnswerBesideAnIncidentTakesNoAgreementAlong(t *testing.T) {
	eachKind(t, each, func(t *testing.T, f *fixture, c standingCase) {
		decision := c.proposed(t)
		if err := agreeTo(t.Context(), f.store, f.reviewer, decision, ""); err != nil {
			t.Fatal(err)
		}
		rows, _ := f.answeredIssues(t, decision)
		row := rows[c.first]
		f.outOfForce(t, row.ID)
		if _, _, err := f.attacked(t.Context(), f.db.DB, c.first); err != nil {
			t.Fatal(err)
		}
		made, err := f.store.Reaffirm(t.Context(), f.triager, triage.Reaffirmation{PreviousID: row.ID,
			Occurrence: triage.Occurrence{ProductID: row.ProductID, VulnerabilityID: c.first,
				OccurrenceIdentity: row.OccurrenceIdentity, Visibility: row.Visibility,
				ComponentUpstream: stated(row.ComponentUpstreamVersion), ConsumerUpstream: stated(row.ConsumerUpstreamVersion)},
			Reasoning: "Still so.", By: f.proposer})
		if err != nil {
			t.Fatal(err)
		}
		if made.State != triage.Proposed {
			t.Errorf("re-affirmed as %q, want waiting", made.State)
		}
	})
}

// A pass or an approval and an incident recorded at once leave no answer about
// the issue in force: the incident restamps every correction standing in the
// product, one it withdrew nothing of included. Each lands inside the other.
func TestAnIncidentBesideAPassOrAnApprovalLeavesNoAnswer(t *testing.T) {
	for _, order := range []struct {
		name, write          string
		incidentIn, approval bool
	}{
		{"incident inside the pass", "decision_occurrence", true, false},
		{"pass inside the incident", "decision_stamp", false, false},
		{"incident inside the approval", "decision_occurrence", true, true},
		{"approval inside the incident", "decision_stamp", false, true},
	} {
		t.Run(order.name, func(t *testing.T) {
			eachKind(t, servers, func(t *testing.T, f *fixture, c standingCase) {
				decision := c.proposed(t)
				issue := f.kernelIssue(t, answeredAs, "kernel/sched/core.c")
				agree := func(ctx context.Context, db *bun.DB) error {
					return agreeTo(ctx, triage.NewStore(db), f.reviewer, decision, "")
				}
				answer := func(ctx context.Context, db *bun.DB) error {
					_, err := triage.NewStore(db).AnswerBySource(ctx, c.in.build)
					return err
				}
				c.covers(issue)
				if order.approval {
					if err := answer(t.Context(), f.db.DB); err != nil {
						t.Fatal(err)
					}
					answer = func(ctx context.Context, db *bun.DB) error { return approvedOrRefused(agree(ctx, db)) }
				} else if err := agree(t.Context(), f.db.DB); err != nil {
					t.Fatal(err)
				}
				record := func(ctx context.Context, db *bun.DB) error {
					_, _, err := f.attacked(ctx, db, issue)
					return err
				}
				outer, inner := record, answer
				if order.incidentIn {
					outer, inner = answer, record
				}
				hooked, rival := dbtest.RivalAfterRead(t, f.db, "source_correction", order.write, 5*time.Second,
					func() error { return inner(context.Background(), f.db.DB) })
				if err := outer(t.Context(), hooked); err != nil {
					t.Fatal(err)
				}
				if err := rival(); err != nil {
					t.Fatalf("the rival: %v", err)
				}
				live, err := f.db.DB.NewSelect().TableExpr(finding.DecisionOccurrences).
					Where(`"de"."decision_id" = ?`, decision).Where(`"dv"."issue_id" = ?`, issue).
					Where(`"de"."live_key" IS NOT NULL`).Count(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if live != 0 {
					t.Errorf("%d answers stand about an issue an incident stands through", live)
				}
			})
		})
	}
}

// A correction proposed while a merge brings an incident onto an issue it
// answers is seen by neither. Agreeing to it leaves the answer out, and the next
// pass withdraws it.
func TestACorrectionProposedBesideAMergeBringingAnIncidentIsNotAgreedTo(t *testing.T) {
	eachKind(t, servers, func(t *testing.T, f *fixture, c standingCase) {
		issue := f.kernelIssue(t, answeredAs, "kernel/sched/core.c")
		c.covers(issue)
		other := f.kernelIssue(t, readAs)
		f.apart(t, other)
		if _, _, err := f.attacked(t.Context(), f.db.DB, other); err != nil {
			t.Fatal(err)
		}
		hooked, rival := dbtest.RivalAfterRead(t, f.db, "incident", "decision_occurrence", 5*time.Second,
			func() error { return joining(context.Background(), f.db.DB, readAs, answeredAs) })
		f.store = triage.NewStore(hooked)
		decision := c.proposed(t)
		f.store = triage.NewStore(f.db.DB)
		if err := rival(); err != nil {
			t.Fatalf("the merge: %v", err)
		}
		rows, _ := f.answeredIssues(t, decision)
		row, answered := rows[issue]
		if !answered {
			t.Fatal("the proposal saw the merge, so nothing was tested")
		}
		if err := agreeTo(t.Context(), f.store, f.reviewer, decision, ""); err != nil {
			t.Fatal(err)
		}
		if got := f.rowOf(t, row.ID); got.State != triage.Proposed {
			t.Errorf("the answer is %q after agreeing, want waiting", got.State)
		}
		f.withdrawnForTheIncident(t, c, decision, row.ID)
	})
}
