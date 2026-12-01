// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triage_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

// The reads that start from a decision's occurrences and reach the findings
// they cover: its page, the queue, the description of its rows, the record and
// the count an approval stores. Each matches a decision occurrence to a finding
// by the issue it is read as and its occurrence identity, held by one table.

func TestADecisionFiledUnderANameThatMergedReadsAlikeFromTheDecisionSide(t *testing.T) {
	// The decision is moved under a second name, which is then merged into
	// the issue its findings hold. Every read from the decision side answers
	// as it did under the issue itself.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		libfoo := f.component(t, "libfoo", "1.2.3")
		released := f.build(t, f.product, "2026.03")
		f.finds(t, released, libfoo, "place-of-libfoo", access.Public)
		f.finds(t, f.build(t, f.product, "2026.06"), libfoo, "place-of-libfoo", access.Public)
		decision := f.proposes(t, f.triager, f.occurrenceIn(f.product, "place-of-libfoo", access.Public))

		read := func() string {
			t.Helper()
			whole, err := f.store.Whole(ctx, f.reviewer, decision.DecisionID)
			if err != nil {
				t.Fatal(err)
			}
			rows := f.rowsOf(t, decision.DecisionID)
			described, err := f.store.Describe(ctx, f.reviewer, rows)
			if err != nil {
				t.Fatal(err)
			}
			var builds []int64
			for _, one := range described {
				builds = append(builds, one.BuildID)
			}
			slices.Sort(builds)
			decided, _ := f.auditedDecisions(t, f.reviewer, triage.Filter{})
			components := -1
			for _, row := range decided {
				if row.Decision.ID == decision.DecisionID {
					components = row.Components
				}
			}
			audited, _, err := f.store.Audit(ctx, f.reviewer,
				triage.Filter{Component: "libfoo", BuildID: released.build}, time.Time{}, time.Time{}, 50, 0)
			if err != nil {
				t.Fatal(err)
			}
			return fmt.Sprintf("reach %d in %v; queued %v, %v on its release; described in builds %v; %d components; %d audited",
				whole.Reach.Findings, whole.Builds, f.listed(t, f.reviewer, triage.QueueFilter{}),
				f.listed(t, f.reviewer, triage.QueueFilter{BranchOrTag: "2026.03"}),
				builds, components, len(audited))
		}
		before := read()
		if want := fmt.Sprintf("reach 2 in [2026.03 · broadcom 2026.06 · broadcom]; queued [%d], [%d] on its release; "+
			"described in builds [%d]; 1 components; 1 audited", decision.DecisionID, decision.DecisionID, released.build); before != want {
			t.Fatalf("under the issue itself the decision reads %q, want %q", before, want)
		}

		second := f.secondIssue(t)
		if _, err := f.db.DB.NewUpdate().Table("vulnerability").Set(`"issue_id" = ?`, f.issue).
			Where(`"id" = ?`, second).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.DB.NewUpdate().Table("decision_occurrence").Set(`"vulnerability_id" = ?`, second).
			Where(`"decision_id" = ?`, decision.DecisionID).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		if after := read(); after != before {
			t.Errorf("filed under a name that merged, the decision reads %q, want %q", after, before)
		}

		if err := agreeTo(ctx, f.store, f.reviewer, decision.DecisionID, ""); err != nil {
			t.Fatal(err)
		}
		var covered int
		if err := f.db.DB.NewSelect().Table("decision_approval").Column("covered").
			Where(`"decision_id" = ?`, decision.DecisionID).Scan(ctx, &covered); err != nil {
			t.Fatal(err)
		}
		if covered != 2 {
			t.Errorf("the approval records %d findings covered, want 2", covered)
		}
	})
}
