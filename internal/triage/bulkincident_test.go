// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triage_test

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

// selection is one issue at one component in one build, which is what an act
// over many issues is made of, with the issue sitting there.
//
// A branch rather than the fixture's tag, because a tag is built once and
// nothing may be put off on one: the deferral is the case this is about.
func (f *fixture) selection(t *testing.T) triage.BulkDecisionAt {
	t.Helper()
	in := f.build(t, f.product, "2026.03")
	if _, err := f.db.DB.NewUpdate().TableExpr(`"branch_or_tag"`).
		Set(`"kind" = ?`, catalog.Branch).
		Where(`"id" = (SELECT "b"."branch_or_tag_id" FROM "build" AS "b" WHERE "b"."id" = ?)`, in.build).
		Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	libfoo := f.component(t, "libfoo", "1.2.3")
	f.finds(t, in, libfoo, "place-of-libfoo", access.Public)
	return triage.BulkDecisionAt{
		BuildID: in.build, ComponentID: libfoo, VulnerabilityIDs: []int64{f.issue},
	}
}

// selected is the one occurrence selection opens, as a decision names it.
func (f *fixture) selected() triage.Occurrence {
	return triage.Occurrence{
		ProductID: f.product, VulnerabilityID: f.issue,
		OccurrenceIdentity: "place-of-libfoo", Visibility: access.Public,
		ComponentUpstream: "1.2.3",
	}
}

// recorded keeps a record that the fixture's product was exploited through its
// issue, over whatever the test has already put there.
func (f *fixture) recorded(t *testing.T) (*triage.Incident, triage.Undone) {
	t.Helper()
	record, undone, err := f.store.RecordIncident(t.Context(), f.triager,
		f.product, f.issue, knownAt,
		"A customer sent packet captures of the management socket.")
	if err != nil {
		t.Fatal(err)
	}
	return record, undone
}

// wontFix is a decision over a selection that sets its issues aside, and needs a
// second person.
func (f *fixture) wontFix() triage.Proposal {
	return triage.Proposal{
		Outcome:   triage.WontFix,
		Reasoning: "Every one of these is in a driver this image never loads.",
		By:        f.proposer, NeedsApproval: true,
	}
}

func TestAnActOverManyIssuesCannotSetAsideOneThisProductWasAttackedThrough(t *testing.T) {
	// A standing incident is a deadline somebody may be answering to, and one
	// sentence over a selection is not how that leaves anybody's list. Each
	// outcome that sets a finding aside or puts it off is refused, and each is
	// an outcome a person may record against that one finding by itself.
	for _, outcome := range []triage.Outcome{triage.WontFix, triage.Deferred} {
		t.Run(string(outcome), func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				at := f.selection(t)
				f.recorded(t)

				decision := f.wontFix()
				decision.Outcome = outcome
				if outcome == triage.Deferred {
					soon := time.Now().UTC().Add(24 * time.Hour)
					decision.DeferredUntil = &soon
				}
				_, recorded, _, err := f.store.BulkDecision(t.Context(), f.triager, at, decision,
					triage.DefaultBounds())
				if !errors.Is(err, triage.ErrBulkOverIncident) {
					t.Fatalf("a %s over a selection reaching an attacked issue answered %v",
						outcome, err)
				}
				if len(recorded) != 0 {
					t.Errorf("the refused act wrote %d rows", len(recorded))
				}
			})
		})
	}
}

func TestAnActOverManyIssuesSayingTheyAffectUsReachesAnAttackedOne(t *testing.T) {
	// The other side of the rule. Saying an issue applies sets nothing aside,
	// and refusing it would make an attack a reason a selection cannot be
	// answered at all.
	each(t, func(t *testing.T, f *fixture) {
		at := f.selection(t)
		f.recorded(t)

		_, recorded, _, err := f.store.BulkDecision(t.Context(), f.triager, at, triage.Proposal{
			Outcome: triage.Affected, Reasoning: "All of these apply.", By: f.proposer,
		}, triage.DefaultBounds())
		if err != nil {
			t.Fatalf("saying a selection applies answered %v", err)
		}
		if len(recorded) != 1 {
			t.Errorf("%d rows recorded, want the one occurrence", len(recorded))
		}
	})
}

func TestAnActOverManyIssuesWaitingWhenARecordArrivesCannotBeAgreedTo(t *testing.T) {
	// Approving writes no decision occurrence, so the refusal at submission is not
	// reached by it. A selection proposed before the record and agreed to
	// after would set the attacked issue aside by the one path nobody wrote a
	// rule on.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		at := f.selection(t)
		decisionID, _, _, err := f.store.BulkDecision(ctx, f.triager, at, f.wontFix(),
			triage.DefaultBounds())
		if err != nil {
			t.Fatal(err)
		}
		f.recorded(t)

		if err := agreeTo(ctx, f.store, f.reviewer, decisionID, ""); !errors.Is(err,
			triage.ErrBulkOverIncident) {
			t.Fatalf("agreeing to a selection over an attacked issue answered %v", err)
		}
	})
}

func TestAnIncidentReturnsAnAgreedActOverManyIssuesToTheQueue(t *testing.T) {
	// The same rule from the direction where the act came first. The decision
	// stands and whoever wrote it is told; the agreement goes, which is what
	// puts the finding back in front of somebody.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		at := f.selection(t)
		decisionID, recorded, _, err := f.store.BulkDecision(ctx, f.triager, at, f.wontFix(),
			triage.DefaultBounds())
		if err != nil {
			t.Fatal(err)
		}
		if err := agreeTo(ctx, f.store, f.reviewer, decisionID, ""); err != nil {
			t.Fatal(err)
		}
		if state := f.stateOf(t, recorded[0]); state != triage.Approved {
			t.Fatalf("the act is %q before the record, so this tests nothing", state)
		}

		_, undone := f.recorded(t)
		if undone.Rows != 1 {
			t.Errorf("recording this returned %d rows to the queue, want 1", undone.Rows)
		}
		if len(undone.Told) != 1 || undone.Told[0].PersonID != f.proposer {
			t.Errorf("whoever wrote the act was not told: %+v", undone.Told)
		}
		if state := f.stateOf(t, recorded[0]); state != triage.Proposed {
			t.Errorf("the act is %q, want it waiting for a second person again", state)
		}
	})
}

func TestAnIncidentLeavesADeferralAtTheFindingAlone(t *testing.T) {
	// Putting one finding off, at the finding, is a decision somebody made
	// about that finding. It is not contradicted by an attack, and only the
	// act over a selection is what this rule is about.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		f.selection(t)
		soon := time.Now().UTC().Add(24 * time.Hour)
		if _, err := f.store.Propose(ctx, f.triager, triage.Proposal{
			Occurrence: f.selected(), Outcome: triage.Deferred, DeferredUntil: &soon,
			Reasoning: "Not this sprint.", By: f.proposer,
		}); err != nil {
			t.Fatal(err)
		}

		if _, undone := f.recorded(t); undone.Rows != 0 {
			t.Errorf("recording this returned %d rows made at the finding", undone.Rows)
		}
		if standing, _ := f.store.Applying(ctx, f.selected()); standing == nil {
			t.Error("a deferral made at the finding stopped standing")
		}
	})
}

// twoIssues is a selection of the fixture's issue and a second one at the same
// component, each at one occurrence, and the rows an act over it writes
// for each.
func (f *fixture) twoIssues(t *testing.T) triage.BulkDecisionAt {
	t.Helper()
	at := f.selection(t)
	interned, err := finding.NewVulnerabilities(f.db.DB).Intern(t.Context(), []finding.Named{
		{Identifier: "CVE-2026-2", Severity: "high"},
	})
	if err != nil {
		t.Fatal(err)
	}
	second := interned["CVE-2026-2"]
	if _, err := f.db.DB.NewInsert().Model(&finding.Finding{
		BuildID: at.BuildID, Kind: finding.Vulnerable, VulnerabilityID: second,
		Visibility: access.Public, ComponentID: at.ComponentID, OccurrenceIdentity: "place-of-libfoo",
		OpenedAt: time.Now().Truncate(time.Microsecond),
	}).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	at.VulnerabilityIDs = append(at.VulnerabilityIDs, second)
	return at
}

// rowFor is the row an act wrote for one issue.
func (f *fixture) rowFor(t *testing.T, recorded []int64, issue int64) int64 {
	t.Helper()
	for _, id := range recorded {
		var row triage.DecisionOccurrence
		if err := f.db.DB.NewSelect().Model(&row).Where(`"id" = ?`, id).Scan(t.Context()); err != nil {
			t.Fatal(err)
		}
		if row.VulnerabilityID == issue {
			return id
		}
	}
	t.Fatalf("no row was written for issue %d", issue)
	return 0
}

func TestAnApproverMaySetTheAttackedIssueAsideAndAgreeToTheRest(t *testing.T) {
	// One attacked issue in a selection of many does not make the rest
	// unanswerable. What is set aside goes back to its author, and the rule
	// meets it again there.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		at := f.twoIssues(t)
		decisionID, recorded, _, err := f.store.BulkDecision(ctx, f.triager, at, f.wontFix(),
			triage.DefaultBounds())
		if err != nil {
			t.Fatal(err)
		}
		f.recorded(t)

		attacked := f.rowFor(t, recorded, f.issue)
		approved, err := f.store.ApproveDecision(ctx, f.reviewer, decisionID, "", []int64{attacked},
			"This one was attacked; it is answered at its finding.")
		if err != nil {
			t.Fatalf("agreeing to the rest of the selection answered %v", err)
		}
		if approved.Approved != 1 || approved.Returned == nil {
			t.Fatalf("agreed to %d and returned %+v, want one of each", approved.Approved,
				approved.Returned)
		}

		// Stated again by its author and brought back, the attacked row is
		// still a selection's, so agreeing to it is still refused.
		if _, err := f.store.Revise(ctx, f.triager, approved.Returned.ID,
			"Every one of these is in a driver this image never loads, this one included."); err != nil {
			t.Fatal(err)
		}
		if err := agreeTo(ctx, f.store, f.reviewer, approved.Returned.ID, ""); !errors.Is(err,
			triage.ErrBulkOverIncident) {
			t.Fatalf("agreeing to the rows set aside from a selection answered %v", err)
		}
	})
}

func TestReaffirmingALapsedActOverManyIssuesCannotSetAsideAnAttackedOne(t *testing.T) {
	// Re-affirming makes the lapsed decision again as a decision at the finding,
	// carrying the old agreement. It is still the bulk act it came from, and a
	// record kept while it was lapsed took nothing back, because a lapsed row
	// covers nothing.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		at := f.selection(t)
		decisionID, recorded, _, err := f.store.BulkDecision(ctx, f.triager, at, f.wontFix(),
			triage.DefaultBounds())
		if err != nil {
			t.Fatal(err)
		}
		if err := agreeTo(ctx, f.store, f.reviewer, decisionID, ""); err != nil {
			t.Fatal(err)
		}
		// What a lapse writes when the code moves, without a scan to move it.
		if _, err := f.db.DB.NewUpdate().Model((*triage.DecisionOccurrence)(nil)).
			Set(`"state" = ?`, triage.LapsedState).
			Set(`"ended_at" = ?`, time.Now().UTC()).
			Set(`"live_key" = ?`, nil).
			Where(`"id" IN (?)`, bun.List(recorded)).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		f.recorded(t)

		_, err = f.store.ReaffirmDecision(ctx, f.triager, triage.ReaffirmingDecision{
			PreviousDecisionID: decisionID, By: f.proposer,
			Reasoning: "Still in a driver this image never loads.",
			Bounds:    triage.DefaultBounds(),
		})
		if !errors.Is(err, triage.ErrBulkOverIncident) {
			t.Fatalf("re-affirming a lapsed selection over an attacked issue answered %v", err)
		}
	})
}

// outliersIn is the queue's outlier table for one decision, as the reviewer
// reads it.
func (f *fixture) outliersIn(t *testing.T, decisionID int64) *triage.Outliers {
	t.Helper()
	waiting, _, err := f.store.Queue(t.Context(), f.reviewer, triage.QueueFilter{}, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range waiting {
		if row.Decision.ID == decisionID {
			return row.Outliers
		}
	}
	t.Fatalf("decision %d is not in the queue", decisionID)
	return nil
}

func TestTheQueueHandsAnApproverEveryOccurrenceOfAnAttackedIssueToSetAside(t *testing.T) {
	// What the queue offers is what an approver can do. An attacked issue at
	// two occurrences is two rows, and setting aside one leaves the other in what
	// is agreed to, which is refused; the table names both, whatever its
	// severity, and so does the decision the rows go back into.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		at := f.twoIssues(t)
		// A second occurrence for the issue that will be attacked.
		if _, err := f.db.DB.NewInsert().Model(&finding.Finding{
			BuildID: at.BuildID, Kind: finding.Vulnerable, VulnerabilityID: f.issue,
			Visibility: access.Public, ComponentID: at.ComponentID,
			OccurrenceIdentity: "place-of-libfoo-under-libbar",
			OpenedAt:           time.Now().Truncate(time.Microsecond),
		}).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		decisionID, _, _, err := f.store.BulkDecision(ctx, f.triager, at, f.wontFix(),
			triage.DefaultBounds())
		if err != nil {
			t.Fatal(err)
		}
		f.recorded(t)

		// Each issue is asked about once, whatever number of occurrences it is
		// at: a bulk decision over one kernel issue holds a row at each of
		// a hundred thousand occurrences, and a list carrying each is a statement
		// past the size one engine accepts.
		// The same holds for each product: one product is one entry in the
		// list the ratings are read for, and an issue at two occurrences in it is
		// one entry in the list its attacks are read for.
		listed := &issueLists{most: map[string]int{}}
		hooked := &fixture{store: triage.NewStore(bun.NewDB(f.db.DB.DB, f.db.Dialect()).WithQueryHook(listed)),
			reviewer: f.reviewer}
		outliers := hooked.outliersIn(t, decisionID)
		if outliers == nil || outliers.Incident != 1 || len(outliers.Rows) == 0 {
			t.Fatalf("the queue's table for the selection reads %+v", outliers)
		}
		for _, want := range []struct {
			list string
			size int
		}{
			{"vulnerability", 2},
			{"product_id", 1},
			{"live_vulnerability_id", 2},
		} {
			if got := listed.longest(want.list); got != want.size {
				t.Errorf("a selection over two issues in one product asked with a %s list of %d, want %d",
					want.list, got, want.size)
			}
		}
		row := outliers.Rows[0]
		if !row.Incident || len(row.DecisionOccurrenceIDs) != 2 {
			t.Fatalf("the attacked issue's row reads %+v, want both of its occurrences", row)
		}

		approved, err := f.store.ApproveDecision(ctx, f.reviewer, decisionID, "", row.DecisionOccurrenceIDs,
			"Attacked here; answered at its finding.")
		if err != nil {
			t.Fatalf("setting aside what the queue offered and agreeing to the rest answered %v", err)
		}
		if approved.Returned == nil {
			t.Fatal("nothing was set aside")
		}

		// The rows set aside are still a selection, so they carry the table
		// too; without it the only answer to them is rejecting them whole.
		if _, err := f.store.Revise(ctx, f.triager, approved.Returned.ID,
			"Still in a driver this image never loads."); err != nil {
			t.Fatal(err)
		}
		if again := f.outliersIn(t, approved.Returned.ID); again == nil || again.Incident != 1 {
			t.Errorf("the rows set aside from a selection carry the table %+v", again)
		}
	})
}

// issueLists records the longest list of identifiers a statement carries, by
// what the list names: the issues read from the issue table, and every list
// against a column whose name is given in quotes or bare.
type issueLists struct {
	mu   sync.Mutex
	most map[string]int
}

var (
	inList       = regexp.MustCompile(`(?i)\bIN \(([^()]*)\)`)
	columnInList = regexp.MustCompile(`(?i)"?(\w+)"?\s+IN \(([^()]*)\)`)
)

func (l *issueLists) BeforeQuery(ctx context.Context, e *bun.QueryEvent) context.Context {
	// Compared with identifiers quoted the standard way, which is not how the
	// two MySQL-protocol engines quote them.
	query := strings.ReplaceAll(e.Query, "`", `"`)
	l.mu.Lock()
	defer l.mu.Unlock()
	if strings.Contains(query, `FROM "vulnerability" AS "vu"`) {
		for _, m := range inList.FindAllStringSubmatch(query, -1) {
			l.most["vulnerability"] = max(l.most["vulnerability"], len(strings.Split(m[1], ",")))
		}
	}
	for _, m := range columnInList.FindAllStringSubmatch(query, -1) {
		column := strings.ToLower(m[1])
		l.most[column] = max(l.most[column], len(strings.Split(m[2], ",")))
	}
	return ctx
}

func (l *issueLists) AfterQuery(context.Context, *bun.QueryEvent) {}

func (l *issueLists) longest(list string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.most[list]
}

// The queue's table names a fix only where every occurrence it reads names the
// same package, as a list row does: a newer containerd.io at one occurrence
// and the module's own release at the other name none.
func TestTheQueueNamesNoFixWhereOccurrencesNameDifferentPackages(t *testing.T) {
	for _, c := range []struct {
		why                              string
		otherPackage, otherVersion, want string
	}{
		{"one package", "containerd.io", "1.7.28-1", "containerd.io 1.7.28-1"},
		{"a package beside none", "", "0.23.0", ""},
	} {
		t.Run(c.why, func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				ctx := t.Context()
				at := f.selection(t)
				if _, err := f.db.DB.NewInsert().Model(&finding.Finding{
					BuildID: at.BuildID, Kind: finding.Vulnerable, VulnerabilityID: f.issue,
					Visibility: access.Public, ComponentID: at.ComponentID,
					OccurrenceIdentity: "place-of-libfoo-under-runc",
					OpenedAt:           time.Now().Truncate(time.Microsecond),
				}).Exec(ctx); err != nil {
					t.Fatal(err)
				}
				for identity, fix := range map[string][2]string{
					"place-of-libfoo":            {"containerd.io", "1.7.28-1"},
					"place-of-libfoo-under-runc": {c.otherPackage, c.otherVersion},
				} {
					var pkg any
					if fix[0] != "" {
						pkg = fix[0]
					}
					if _, err := f.db.DB.NewUpdate().Model((*finding.Finding)(nil)).
						Set(`"fix_state" = ?`, finding.FixedUpstream).
						Set(`"fixed_in" = ?`, fix[1]).
						Set(`"fixed_package" = ?`, pkg).
						Where(`"occurrence_identity" = ?`, identity).Exec(ctx); err != nil {
						t.Fatal(err)
					}
				}
				decisionID, _, _, err := f.store.BulkDecision(ctx, f.triager, at, f.wontFix(),
					triage.DefaultBounds())
				if err != nil {
					t.Fatal(err)
				}
				outliers := f.outliersIn(t, decisionID)
				if outliers == nil || len(outliers.Rows) != 1 || len(outliers.Rows[0].DecisionOccurrenceIDs) != 2 {
					t.Fatalf("the queue's table reads %+v, want one issue at both occurrences", outliers)
				}
				row := outliers.Rows[0]
				if got := strings.TrimSpace(row.FixedPackage + " " + row.FixedIn); got != c.want {
					t.Errorf("the queue names the fix %q, want %q", got, c.want)
				}
			})
		})
	}
}
