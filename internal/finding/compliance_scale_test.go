// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build measure

package finding_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	world "github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/sbom/sbomtest"
)

// The shape of a deployment whose history outweighs what is open: every build
// a variant of one branch, each holding the same open work, and behind it the
// work of generations of versions since replaced, closed, about fifteen
// closed findings to every open one. Each piece of work is at
// historyOccurrences occurrences in a build: the package's own, and the rest
// through as many other packages that consume it.
const (
	historyBuilds      = 22
	historyComponents  = 1000
	historyOccurrences = 1
	historyOpenIssues  = 2
	historyGenerations = 15
	historyDeferred    = 100
)

func TestMeasureComplianceOverHistory(t *testing.T) {
	doc := sbomtest.FullSizeImage(t)
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		w := world.New(t, db)
		store := finding.NewStore(db.DB)
		now := time.Now().UTC().Truncate(time.Microsecond)
		days := func(n int) time.Time { return now.Add(time.Duration(n) * 24 * time.Hour) }

		scan, _, err := ingest.NewStore(db.DB).Record(ctx, ingest.Arriving{
			BuildID: w.Build.ID, ContentHash: "measure", BuiltAt: days(-400), ParserVersion: "measure",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := world.ApplyGraph(ctx, db.DB, w.Build.ID, scan.ID,
			doc.Snapshot(graph.Described{Name: "sonic", Version: "1.0"})); err != nil {
			t.Fatal(err)
		}
		var components []struct {
			ID       int64  `bun:"id"`
			Identity string `bun:"identity"`
			Version  string `bun:"version"`
		}
		if err := db.DB.NewSelect().TableExpr(`"component" AS "c"`).
			ColumnExpr(`"c"."id", "c"."identity"`).
			ColumnExpr(finding.ComponentUpstreamExpr+` AS "version"`).
			Where(`"c"."purl" <> ''`).OrderExpr(`"c"."id"`).
			Scan(ctx, &components); err != nil {
			t.Fatal(err)
		}
		if len(components) < historyComponents+historyOccurrences {
			t.Fatalf("the image holds %d packages, want %d, so this is not the shape it models",
				len(components), historyComponents+historyOccurrences)
		}
		// consumer is the package the kth occurrence of a piece of work at
		// component c is reached through, drawn from those holding no work,
		// with an identity of its own; the first occurrence is the package's
		// own, reached through nothing.
		consumers := components[historyComponents:]
		consumer := func(c, k int) (*int64, string, string) {
			if k == 0 {
				return nil, components[c].Identity, ""
			}
			through := consumers[(c*historyOccurrences+k)%len(consumers)]
			occurrence := sha256.Sum256([]byte(fmt.Sprintf("%s/%s", components[c].Identity, through.Identity)))
			return &through.ID, hex.EncodeToString(occurrence[:]), through.Version
		}

		// Issues open at every component, and two more for each generation
		// behind them, closed.
		var names []finding.Named
		for i := range historyOpenIssues + 2*historyGenerations {
			names = append(names, finding.Named{Identifier: fmt.Sprintf("CVE-2029-%05d", i),
				Severity: []string{"critical", "high", "medium", "low"}[i%4]})
		}
		interned, err := finding.NewVulnerabilities(db.DB).Intern(ctx, names)
		if err != nil {
			t.Fatal(err)
		}

		builds := []int64{w.Build.ID}
		for b := 1; b < historyBuilds; b++ {
			variant := w.DeclareVariant(w.Product, fmt.Sprintf("variant-%02d", b), true)
			builds = append(builds, w.BuildFor(w.Branch, variant).ID)
		}
		seeded := time.Now()
		total := 0
		for _, build := range builds {
			run, err := store.Begin(ctx, finding.Run{BuildID: build, Scanner: "measure", RanHere: true})
			if err != nil {
				t.Fatal(err)
			}
			var rows []finding.Finding
			add := func(issue int, c int, opened time.Time, due, closed *time.Time) {
				for k := range historyOccurrences {
					through, occurrence, _ := consumer(c, k)
					row := finding.Finding{BuildID: build, Kind: finding.Vulnerable, Visibility: access.Public,
						VulnerabilityID: interned[names[issue].Identifier], ComponentID: components[c].ID,
						ConsumerID: through, OccurrenceIdentity: occurrence, OpenedAt: opened,
						OpenedRunID: &run.ID, DueAt: due}
					if closed != nil {
						row.ClosedAt, row.ClosedRunID, row.ClosedBecause = closed, &run.ID, finding.Upgraded
					}
					rows = append(rows, row)
				}
			}
			for c := range historyComponents {
				for issue := range historyOpenIssues {
					due := days(20)
					if c%2 == 0 {
						due = days(-5)
					}
					add(issue, c, days(-25), &due, nil)
				}
			}
			// A generation opened twenty days before the next. A third closed
			// late, and one in five carried no deadline.
			for g := range historyGenerations {
				opened := days(-20 * (g + 2))
				due := opened.Add(30 * 24 * time.Hour)
				closed := opened.Add(10 * 24 * time.Hour)
				if g%3 == 0 {
					closed = opened.Add(40 * 24 * time.Hour)
				}
				for c := range historyComponents {
					for issue := historyOpenIssues + 2*g; issue < historyOpenIssues+2+2*g; issue++ {
						if g%5 == 4 {
							add(issue, c, opened, nil, &closed)
						} else {
							add(issue, c, opened, &due, &closed)
						}
					}
				}
			}
			if err := database.InBatchesUnkeyed(ctx, db.DB, rows); err != nil {
				t.Fatal(err)
			}
			total += len(rows)
		}

		// Standing deferrals at the first occurrence of some of the open work
		// of the first issue, one decision covering each.
		var decision int64
		if _, err := db.DB.NewInsert().Model(&map[string]any{
			"kind": "finding", "proposed_by": w.Person.ID, "proposed_at": now, "outcome": finding.OutcomeDeferred,
			"deferred_until": days(60),
		}).TableExpr(`"decision"`).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		if err := db.DB.NewSelect().TableExpr(`"decision"`).ColumnExpr(`MAX("id")`).
			Scan(ctx, &decision); err != nil {
			t.Fatal(err)
		}
		var occurrences []map[string]any
		for c := range historyDeferred {
			_, occurrence, through := consumer(c, 0)
			occurrences = append(occurrences, map[string]any{
				"decision_id": decision, "product_id": w.Product.ID,
				"vulnerability_id":    interned[names[0].Identifier],
				"occurrence_identity": occurrence, "visibility": "public", "state": "approved",
				"needs_approval": false, "proposed_by": w.Person.ID, "proposed_at": now,
				"component_upstream_version": components[c].Version, "consumer_upstream_version": through,
				"live_key": fmt.Sprintf("measure-%d", c),
			})
		}
		for _, row := range occurrences {
			if _, err := db.DB.NewInsert().Model(&row).TableExpr(`"decision_occurrence"`).Exec(ctx); err != nil {
				t.Fatal(err)
			}
		}
		dbtest.SettleStatistics(t, db)
		t.Logf("%s: %d builds, %d findings, %d open; seeded in %v", db.Server.Engine, len(builds), total,
			len(builds)*historyOpenIssues*historyComponents*historyOccurrences, time.Since(seeded).Round(time.Second))

		who := access.NewPerson(1, "a reader", false,
			map[int64][]access.Role{w.Product.ID: {access.PublicRead}}, 0)
		everywhere := finding.Scope{ProductID: &w.Product.ID}
		for _, c := range []struct {
			name  string
			since time.Time
		}{{"lifetime", time.Time{}}, {"last 90 days", days(-90)}} {
			var took []time.Duration
			var rates []finding.Rate
			for range 6 {
				started := time.Now()
				rates, err = store.Compliance(ctx, who, everywhere, c.since, time.Time{})
				if err != nil {
					t.Fatal(err)
				}
				took = append(took, time.Since(started))
			}
			took = took[1:]
			slices.Sort(took)
			t.Logf("%s: compliance, %s: median of %d reads %v; %+v", db.Server.Engine, c.name, len(took),
				took[len(took)/2].Round(time.Millisecond), rates)
		}
	})
}
