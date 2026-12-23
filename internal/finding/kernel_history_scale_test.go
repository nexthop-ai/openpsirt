// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build measure

package finding_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	world "github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

// The shape of a deployment whose kernel has a long history: every build of a
// branch carries the kernel under a few consumers, the scanner's answer about
// the kernel moves every night, and decisions stand at the kernel's
// occurrences. A kernel occurrence identity then holds every issue, in every
// build, open and closed.
const (
	// kernelHistoryBuilds is how many variants of the branch the product holds.
	kernelHistoryBuilds = 22
	// historyNights is how many scans each build receives after its first.
	historyNights = 4
	// historyKernelIssues is how many issues the kernel carries, each
	// covered by the one decision standing at the kernel's occurrence.
	historyKernelIssues = 6_000
	// historyKernelConsumers is how many consumers pull the kernel in, each
	// its own occurrence identity.
	historyKernelConsumers = 1
	// historyFlap is the share of the kernel's issues, one in this many,
	// that a night leaves out and the next restores: each restored issue is a
	// new finding beside the closed one.
	historyFlap = 4
	// historyCopies is how many times the kernel's closed findings are
	// written again after the scans, standing for months of nights: each
	// copy is a closed finding at the same occurrence, issue and build.
	historyCopies = 12
)

// findingColumns is every column of a finding but its identifier, for copying
// findings into another build and writing closed ones again.
const findingColumns = `"build_id", "kind", "visibility", "vulnerability_id", "component_id", "consumer_id",
	"occurrence_identity", "fix_state", "fixed_in", "fixed_at", "suppressed_by", "urgency",
	"urgency_exploited", "urgency_incident", "exploited_learned_at", "urgency_shipped", "arrived_from",
	"moved_to", "assigned_to", "assigned_at", "assigned_by_rule", "matched", "matched_from", "matched_in",
	"matched_range", "disclose_at", "opened_at", "opened_run_id", "closed_at", "due_at", "closed_run_id",
	"closed_by", "closed_note", "closed_because", "rated_at", "unaffected_by", "stated_by", "claimed_by",
	"matched_through", "matched_names"`

// The findings list of one build under the decision filters, the count beside
// it, and the same lists across the product and across products, with one
// decision standing at every kernel occurrence of one build, and the kernel
// excluded, which is what a person reading what is left beside a kernel asks.
func TestMeasureDecisionsBesideAKernelHistory(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		w := world.New(t, db)
		product := w.Product
		store := finding.NewStore(db.DB)
		scans := ingest.NewStore(db.DB)

		versionOf := func(int) string { return "1.0" }
		snap := shape(versionOf)
		kernel := at("kernel", "6.1")
		snap.Components = append(snap.Components, kernel)
		for c := range historyKernelConsumers {
			snap.Dependencies = append(snap.Dependencies,
				graph.Dependency{Parent: snap.Components[1+c], Child: kernel})
		}
		report := func(night int) []finding.Reported {
			out := reports(versionOf, 0)
			for i := range historyKernelIssues {
				if night > 0 && i%historyFlap == night%historyFlap {
					continue
				}
				out = append(out, finding.Reported{
					Issue:     finding.Named{Identifier: fmt.Sprintf("CVE-2025-%05d", i), Severity: "medium"},
					Component: kernel,
				})
			}
			return out
		}

		builds := []*catalog.Build{w.Build}
		for b := 1; b < kernelHistoryBuilds; b++ {
			builds = append(builds, w.BuildFor(w.Branch, w.DeclareVariant(product, fmt.Sprintf("variant-%02d", b), true)))
		}
		// The first build is scanned night by night. Every other build holds a
		// copy of its findings, open and closed, which is what a variant of
		// the same image scanned on the same nights holds.
		seeded := time.Now()
		first := builds[0]
		for night := 0; night <= historyNights; night++ {
			scan, _, err := scans.Record(ctx, ingest.Arriving{
				BuildID: first.ID, ContentHash: fmt.Sprintf("history-%d", night),
				BuiltAt: time.Now().UTC(), ParserVersion: "measure",
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := world.ApplyGraph(ctx, db.DB, first.ID, scan.ID, snap); err != nil {
				t.Fatal(err)
			}
			run, err := store.Begin(ctx, finding.Run{
				BuildID: first.ID, Scanner: "measure",
				ScannerVersion: "0", DatabaseVersion: "0", RanHere: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Apply(ctx, first.ID, run.ID, report(night)); err != nil {
				t.Fatal(err)
			}
			if err := store.Finish(ctx, run.ID, "0", "0", "", nil); err != nil {
				t.Fatal(err)
			}
		}
		// Each build closes at its own moment, and each copy of the kernel's
		// closed findings closes a week before the one after it, as nights of
		// scans of several variants do. A copy closed at the moment it copies
		// leaves the closing time four values in a table of two million, and
		// MySQL's and MariaDB's sampled statistics then see nothing an index
		// carrying it narrows.
		var closings []time.Time
		if err := db.DB.NewSelect().TableExpr(`"finding" AS "f"`).ColumnExpr(`DISTINCT "f"."closed_at"`).
			Where(`"f"."build_id" = ?`, first.ID).Where(`"f"."closed_at" IS NOT NULL`).
			Scan(ctx, &closings); err != nil {
			t.Fatal(err)
		}
		var kernelID int64
		if err := db.DB.NewSelect().TableExpr(`"component" AS "c"`).ColumnExpr(`"c"."id"`).
			Where(`"c"."name" = ?`, "kernel").Scan(ctx, &kernelID); err != nil {
			t.Fatal(err)
		}
		copied := strings.Replace(findingColumns, `"build_id"`, `?`, 1)
		closedAs := strings.NewReplacer(`"build_id"`, `?`, `"opened_at"`, `?`, `"closed_at"`, `?`).Replace(findingColumns)
		for b, build := range builds {
			if b > 0 {
				if _, err := db.DB.NewRaw(`INSERT INTO "finding" (`+findingColumns+`) SELECT `+copied+
					` FROM "finding" WHERE "build_id" = ? AND "closed_at" IS NULL`, build.ID, first.ID).Exec(ctx); err != nil {
					t.Fatal(err)
				}
			}
			for _, closing := range closings {
				for copy := 0; copy <= historyCopies; copy++ {
					if b == 0 && copy == 0 {
						continue
					}
					at := closing.Add(time.Duration(b)*time.Minute).AddDate(0, 0, -7*copy)
					source := `"build_id" = ? AND "closed_at" = ?`
					args := []any{build.ID, at.Add(-24 * time.Hour), at, first.ID, closing}
					if copy > 0 {
						source += ` AND "component_id" = ?`
						args = append(args, kernelID)
					}
					if _, err := db.DB.NewRaw(`INSERT INTO "finding" (`+findingColumns+`) SELECT `+closedAs+
						` FROM "finding" WHERE `+source, args...).Exec(ctx); err != nil {
						t.Fatal(err)
					}
				}
			}
		}

		person, err := access.NewStore(db.DB).Ensure(ctx, "triager", "A triager", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		triager := access.NewPerson(person.ID, "triager", false,
			map[int64][]access.Role{product.ID: {access.PublicTriage, access.PrivateTriage}}, 0)
		decisions := triage.NewStore(db.DB)
		decided := 0
		plan := func(component string) int64 {
			t.Helper()
			done, err := decisions.PlanUpgrade(ctx, triager, triage.Upgrade{
				ProductID: product.ID, Component: component, To: "9.9",
				By: time.Now().UTC().AddDate(0, 0, 30), Builds: []int64{w.Build.ID},
				Reasoning: "Measuring the lists beside a kernel's history.",
			})
			if err != nil {
				t.Fatal(err)
			}
			decided += done.Occurrences
			return done.DecisionID
		}
		kernelDecision := plan("kernel")

		var counted struct {
			Findings int `bun:"findings"`
			Open     int `bun:"open"`
			Kernel   int `bun:"kernel"`
		}
		if err := db.DB.NewSelect().TableExpr(`"finding" AS "f"`).
			ColumnExpr(`COUNT(*) AS "findings"`).
			ColumnExpr(`SUM(CASE WHEN "f"."closed_at" IS NULL THEN 1 ELSE 0 END) AS "open"`).
			ColumnExpr(`MAX("k"."n") AS "kernel"`).
			Join(`CROSS JOIN (SELECT COUNT(*) AS "n" FROM "finding" AS "kf"
				WHERE "kf"."occurrence_identity" = (SELECT MIN("ko"."occurrence_identity") FROM "finding" AS "ko"
				JOIN "component" AS "kc" ON "kc"."id" = "ko"."component_id" WHERE "kc"."name" = ?)) AS "k"`, "kernel").
			Scan(ctx, &counted); err != nil {
			t.Fatal(err)
		}
		t.Logf("%d builds, %d nights after the first, closed kernel findings written %d times more: %d findings, %d open, %d at one kernel occurrence identity; "+
			"%d decision occurrences; seeded in %s", len(builds), historyNights, historyCopies, counted.Findings, counted.Open,
			counted.Kernel, decided, time.Since(seeded).Round(time.Second))
		dbtest.SettleStatistics(t, db)

		slow := &slowStatements{t: t, over: 5 * time.Second, dir: os.Getenv("OPENPSIRT_TEST_MEASURE_SLOW")}
		db = dbtest.Hooked(db, slow)
		store = finding.NewStore(db.DB)
		reader := access.NewPerson(person.ID+1, "a reader", false, map[int64][]access.Role{
			product.ID: {access.PublicRead, access.PrivateRead},
		}, 0)

		// Each read is bounded. MySQL and MariaDB keep running a statement
		// whose client is gone, so a reading taken beside one is not a
		// reading of its own statement, and the rest are reported unmeasured.
		abandoned := false
		measure := func(name string, read func(context.Context) (int, error)) {
			t.Helper()
			if abandoned {
				t.Logf("%-36s not measured: a statement past the bound may still be running", name)
				return
			}
			within, cancel := context.WithTimeout(ctx, 3*time.Minute)
			defer cancel()
			at := time.Now()
			n, err := read(within)
			took := time.Since(at)
			switch {
			case within.Err() != nil:
				abandoned = true
				t.Logf("%-36s no answer within %s", name, took.Round(time.Second))
			case err != nil:
				t.Fatalf("%s: %v", name, err)
			default:
				t.Logf("%-36s %9s (%d)", name, took.Round(time.Millisecond), n)
			}
		}
		undecided := []finding.DecisionStanding{finding.StandingUndecided}
		one := finding.Scope{ProductID: &product.ID, BranchOrTagID: &w.Branch.ID, VariantID: &w.Customer.ID}
		every := finding.Scope{ProductID: &product.ID}
		for _, asked := range []struct {
			name   string
			scope  finding.Scope
			filter finding.Filter
		}{
			{"one build, no filter", one, finding.Filter{}},
			{"one build, undecided", one, finding.Filter{States: undecided}},
			{"one build, undecided, no kernel", one, finding.Filter{States: undecided, Exclude: []string{"kernel"}}},
			{"one build, agreed", one, finding.Filter{States: []finding.DecisionStanding{finding.StandingAgreed}}},
			{"every build, undecided, no kernel", every, finding.Filter{States: undecided, Exclude: []string{"kernel"}}},
		} {
			measure(asked.name, func(within context.Context) (int, error) {
				_, n, err := store.Groups(within, reader, asked.scope, 50, 0, asked.filter)
				return n, err
			})
		}
		measure("hidden beside it", func(within context.Context) (int, error) {
			return store.Hidden(within, reader, one, finding.Filter{
				States: undecided, Exclude: []string{"kernel"},
				MinimumSeverity: finding.MinimumSeverity{Word: "high"},
			})
		})
		measure("across products, undecided", func(within context.Context) (int, error) {
			_, n, err := store.Anywhere(within, reader, 50, 0, finding.Filter{States: undecided})
			return n, err
		})
		measure("how it stands", func(within context.Context) (int, error) {
			builds, _, err := store.HowItStands(within, reader, product.ID)
			return len(builds), err
		})
		measure("the kernel decision's page", func(within context.Context) (int, error) {
			whole, err := triage.NewStore(db.DB).Whole(within, triager, kernelDecision)
			if err != nil {
				return 0, err
			}
			return whole.Reach.Findings, nil
		})
		measure("remediation", func(within context.Context) (int, error) {
			_, err := store.Remediation(within, reader, every, time.Now().UTC().AddDate(0, 0, -90), time.Now().UTC())
			return 0, err
		})
	})
}
