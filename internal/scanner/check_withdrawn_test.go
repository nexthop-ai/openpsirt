// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package scanner_test

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	"github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/queue"
	"github.com/nexthop-ai/openpsirt/internal/scanner"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

// The issue a correction answers, the other name another issue is held under,
// and one only the correction's proposal needs.
const (
	answeredHere = "CVE-2026-0011"
	heldApart    = "GHSA-AAAA-0011-BBBB"
	proposedOn   = "CVE-2026-0012"
)

// correctedBeside is a replaced inventory beside a release of the same product
// where a correction by name answers issues.
type correctedBeside struct {
	*checkFixture
	product, release  int64
	proposer, agreer  access.Subject
	decision, library int64
}

func besideCorrected(t *testing.T, w *fixture.World) *correctedBeside {
	t.Helper()
	ctx := t.Context()
	f := &correctedBeside{checkFixture: replacedInventory(t, w)}
	f.proposer, f.agreer = f.triagers(t)
	names := catalog.NewStore(f.db.DB)
	product, err := names.ProductByName(ctx, "sonic")
	if err != nil {
		t.Fatal(err)
	}
	f.product = product.ID
	tag, err := names.DeclareBranchOrTag(ctx, product.ID, "beside", catalog.Tag, nil)
	if err != nil {
		t.Fatal(err)
	}
	variant, err := names.DeclareVariant(ctx, product.ID, "beside", true)
	if err != nil {
		t.Fatal(err)
	}
	made, err := names.BuildFor(ctx, tag.ID, variant.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.release = made.ID
	if err := f.db.NewSelect().TableExpr(`"component"`).Column("id").
		Where(`"purl" = ?`, libnl.Purl).Limit(1).Scan(ctx, &f.library); err != nil {
		t.Fatal(err)
	}
	f.held(t, proposedOn, finding.Vulnerable, "vendor:libnl", "beside")
	proposed, err := triage.NewStore(f.db.DB).ProposeByName(ctx, f.proposer, triage.NameProposal{ProductID: product.ID,
		Component: libnl.Name, Name: "vendor:libnl", Justification: triage.CodeNotPresent,
		Reasoning: "That is another library.", By: f.proposer.ID})
	if err != nil {
		t.Fatal(err)
	}
	f.decision = proposed.DecisionID
	if _, err := triage.NewStore(f.db.DB).ApproveDecision(ctx, f.agreer, f.decision, "", nil, ""); err != nil {
		t.Fatal(err)
	}
	// Published while the replaced inventory was current, and asked about.
	f.published(t, answeredHere, f.arrived.Add(36*time.Hour))
	return f
}

// held is an open finding of an issue in the release, matched under these names.
func (f *correctedBeside) held(t *testing.T, issue string, kind finding.Kind, names, place string) int64 {
	t.Helper()
	ctx := t.Context()
	interned, err := finding.NewVulnerabilities(f.db.DB).Intern(ctx, []finding.Named{{Identifier: issue, Severity: "high"}})
	if err != nil {
		t.Fatal(err)
	}
	row := &finding.Finding{BuildID: f.release, Kind: kind, VulnerabilityID: interned[issue],
		Visibility: access.Public, ComponentID: f.library, OccurrenceIdentity: place, MatchedNames: names,
		OpenedAt: time.Now().UTC().Truncate(time.Microsecond)}
	if _, err := f.db.NewInsert().Model(row).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	return interned[issue]
}

// answered is a pass over the release.
func (f *correctedBeside) answered(ctx context.Context) error {
	_, err := triage.NewStore(f.db.DB).AnswerBySource(ctx, f.release)
	return err
}

// live is how many answers of the correction stand about an issue.
func (f *correctedBeside) live(t *testing.T, issue int64) int64 {
	t.Helper()
	n, err := f.db.NewSelect().TableExpr(finding.DecisionOccurrences).
		Where(`"de"."decision_id" = ?`, f.decision).Where(`"dv"."issue_id" = ?`, issue).
		Where(`"de"."live_key" IS NOT NULL`).Count(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// heard is what a check told people.
type heard struct {
	withdrawn []triage.ForPerson
	displaced []finding.Displaced
}

// checkedOn runs the check of the first inventory on this handle, collecting
// what it tells.
func (f *correctedBeside) checkedOn(t *testing.T, handle *bun.DB, told *heard, reported ...finding.Reported) *scanner.Checking {
	t.Helper()
	if _, err := f.queue.Add(t.Context(), queue.Check, strconv.FormatInt(f.old, 10)); err != nil {
		t.Fatal(err)
	}
	hooked := *f.db
	hooked.DB = handle
	checking, err := scanner.NewRunner(&hooked, f.queue, &dated{at: time.Now().UTC(), reported: reported},
		slog.New(slog.DiscardHandler), "test").
		Telling(func(_ context.Context, some []triage.ForPerson) { told.withdrawn = append(told.withdrawn, some...) }).
		TellingSuperseded(func(_ context.Context, some []finding.Displaced) { told.displaced = append(told.displaced, some...) }).
		Check(t.Context())
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	return checking
}

// A pass answering an issue in one release while a check of another inventory
// joins it to a recorded flaw leaves no answer, and an answer the check's first
// attempt withdrew and rolled back is told once.
func TestAPassAndAReplacedCheckAtOnceLeaveNoAnswerToARecordedFlaw(t *testing.T) {
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		f := besideCorrected(t, w)
		issue := f.held(t, answeredHere, finding.Vulnerable, "vendor:libnl", "first")
		if err := f.answered(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.held(t, answeredHere, finding.Vulnerable, "vendor:libnl", "second")
		f.held(t, heldApart, finding.Entered, "", "first")
		f.held(t, heldApart, finding.Entered, "", "second")
		hooked, rival := dbtest.RivalAfterRead(t, f.db, "source_correction", "decision_stamp", 5*time.Second,
			func() error { return f.answered(context.Background()) })
		var told heard
		if f.checkedOn(t, hooked, &told, named(answeredHere, libnl, heldApart)) == nil {
			t.Fatal("nothing was checked")
		}
		if err := rival(); err != nil {
			t.Fatalf("the pass: %v", err)
		}
		if n := f.live(t, issue); n != 0 {
			t.Errorf("%d answers stand about an issue recorded as a flaw", n)
		}
		// One or both, as the pass commits after the check or before it.
		withdrawn, err := f.db.NewSelect().TableExpr(finding.DecisionOccurrences).
			Join(`JOIN "source_answer" AS "sa" ON "sa"."decision_occurrence_id" = "de"."id"`).
			Where(`"dv"."issue_id" = ?`, issue).Where(`"sa"."withdrawn_at" IS NOT NULL`).Count(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var rows int64
		for _, one := range told.withdrawn {
			rows += int64(one.Rows)
		}
		if withdrawn == 0 || rows != withdrawn {
			t.Errorf("the check told of %d answers withdrawn, want each of the %d once: %+v", rows, withdrawn, told.withdrawn)
		}
	})
}

// A check tells whoever proposed an answer its merge withdrew, once and why,
// and of a record the merge displaced.
func TestACheckTellsWhatItsMergesTookOutOfForce(t *testing.T) {
	const oneAttack, otherAttack = "CVE-2026-0013", "GHSA-AAAA-0013-BBBB"
	joined := func(c graph.Described) []finding.Reported {
		return []finding.Reported{named(answeredHere, c, heldApart), named(oneAttack, c, otherAttack)}
	}
	for _, c := range []struct {
		name     string
		because  triage.SourceWithdrawal
		reported []finding.Reported
	}{
		{"by its reports, over a match", triage.WithdrawnByMatch, joined(libnl)},
		{"by its reports, over an incident", triage.WithdrawnByIncident, joined(libnl)},
	} {
		t.Run(c.name, func(t *testing.T) {
			fixture.Each(t, func(t *testing.T, w *fixture.World) {
				ctx := t.Context()
				f := besideCorrected(t, w)
				store := triage.NewStore(f.db.DB)
				known := time.Now().UTC().Add(-72 * time.Hour).Truncate(time.Second)
				attacked := func(issue int64, at time.Time) {
					t.Helper()
					if _, _, err := store.RecordIncident(ctx, f.proposer, f.product, issue, at, "Packet captures."); err != nil {
						t.Fatal(err)
					}
				}
				issue := f.held(t, answeredHere, finding.Vulnerable, "vendor:libnl", "first")
				if err := f.answered(ctx); err != nil {
					t.Fatal(err)
				}
				if c.because == triage.WithdrawnByIncident {
					attacked(f.held(t, heldApart, finding.Vulnerable, "", "apart"), known)
				} else {
					f.held(t, heldApart, finding.Entered, "", "first")
				}
				f.published(t, oneAttack, f.arrived.Add(36*time.Hour))
				attacked(f.held(t, oneAttack, finding.Vulnerable, "", "apart"), known)
				attacked(f.held(t, otherAttack, finding.Vulnerable, "", "beside"), known.Add(time.Hour))

				var told heard
				if f.checkedOn(t, f.db.DB, &told, c.reported...) == nil {
					t.Fatal("nothing was checked")
				}
				if n := f.live(t, issue); n != 0 {
					t.Errorf("%d answers stand about the issue the check joined", n)
				}
				if len(told.withdrawn) != 1 || told.withdrawn[0].Rows != 1 || told.withdrawn[0].PersonID != f.proposer.ID ||
					told.withdrawn[0].SourceWithdrawn != c.because {
					t.Errorf("the check told %+v, want the proposer once, by the %s", told.withdrawn, c.because)
				}
				if len(told.displaced) != 1 || told.displaced[0].Kind != finding.DisplacedIncident {
					t.Errorf("the check told of %+v displaced, want the older incident once", told.displaced)
				}
				// The check that comes back finds them merged and tells nobody again.
				told = heard{}
				f.checkedOn(t, f.db.DB, &told, c.reported...)
				if len(told.withdrawn)+len(told.displaced) != 0 {
					t.Errorf("a second check told %+v, want nobody", told)
				}
			})
		})
	}
}

// afterNames runs a rival to its end after the first statement reading the names
// issues are filed under.
type afterNames struct {
	rival  func() error
	once   sync.Once
	landed error
	fired  bool
}

func (h *afterNames) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context { return ctx }

func (h *afterNames) AfterQuery(_ context.Context, e *bun.QueryEvent) {
	query := strings.ReplaceAll(e.Query, "`", `"`)
	if !strings.HasPrefix(query, "SELECT") || !strings.Contains(query, `FROM "vulnerability_alias"`) {
		return
	}
	h.once.Do(func() { h.fired, h.landed = true, h.rival() })
}

// A check filing an issue whose names another writer gave to two held issues
// since it read them merges the two, and tells whoever proposed the answer that
// withdrew, once, whether filing the issue or the check itself merged them.
func TestACheckFilingAnIssueTellsWhatItsMergeWithdrew(t *testing.T) {
	const filed, alsoFiled = "CVE-2026-0077", "GHSA-AAAA-0077-BBBB"
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		f := besideCorrected(t, w)
		if f.db.Stats().MaxOpenConnections == 1 {
			t.Skip("one connection: nothing lands between the check's read and its write")
		}
		issue := f.held(t, answeredHere, finding.Vulnerable, "vendor:libnl", "first")
		if err := f.answered(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.held(t, heldApart, finding.Entered, "", "first")
		hook := &afterNames{rival: func() error {
			_, err := finding.NewVulnerabilities(f.db.DB).Intern(context.Background(), []finding.Named{
				{Identifier: answeredHere, Aliases: []string{filed}}, {Identifier: heldApart, Aliases: []string{alsoFiled}}})
			return err
		}}
		var told heard
		f.checkedOn(t, f.db.WithQueryHook(hook), &told, named(filed, libnl, alsoFiled))
		if !hook.fired || hook.landed != nil {
			t.Fatalf("the rival ran %v: %v", hook.fired, hook.landed)
		}
		if n := f.live(t, issue); n != 0 {
			t.Errorf("%d answers stand about an issue recorded as a flaw", n)
		}
		if len(told.withdrawn) != 1 || told.withdrawn[0].Rows != 1 {
			t.Errorf("the check told %+v, want the proposer once", told.withdrawn)
		}
	})
}
