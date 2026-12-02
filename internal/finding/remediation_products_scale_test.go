// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build measure

package finding_test

import (
	"fmt"
	"slices"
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
)

const (
	// smallProducts small products of productBuilds builds each, beside one
	// product holding twenty times the findings of a small one.
	smallProducts = 200
	productBuilds = 5
	// productPackages packages, each holding productIssues issues in a small
	// build, drawn from productIssueCount shared by every product.
	productPackages   = 40
	productIssues     = 10
	productIssueCount = 2000
)

// Remediation over 30 days for one small product, the large one and the
// whole deployment, where the issues closing in the window sit in every
// product: half of each build's findings closed by an upgrade in the window,
// on issues closed everywhere, and half open on others.
func TestMeasureRemediationAcrossManyProducts(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		w := world.New(t, db)
		now := time.Now().UTC().Truncate(time.Microsecond)
		day := 24 * time.Hour
		seeded := time.Now()

		root := graph.Described{Name: "small", Version: "1.0"}
		snap := graph.Snapshot{Root: root}
		for i := range productPackages {
			c := graph.Described{Name: fmt.Sprintf("pkg-%02d", i), Version: "1.0",
				Purl: fmt.Sprintf("pkg:deb/debian/pkg-%02d@1.0", i)}
			snap.Components = append(snap.Components, c)
			snap.Dependencies = append(snap.Dependencies, graph.Dependency{Parent: root, Child: c})
		}
		scan, _, err := ingest.NewStore(db.DB).Record(ctx, ingest.Arriving{
			BuildID: w.Build.ID, ContentHash: "many", BuiltAt: now.Add(-60 * day), ParserVersion: "measure",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := world.ApplyGraph(ctx, db.DB, w.Build.ID, scan.ID, snap); err != nil {
			t.Fatal(err)
		}
		var components []struct {
			ID       int64  `bun:"id"`
			Identity string `bun:"identity"`
		}
		if err := db.DB.NewSelect().TableExpr(`"component" AS "c"`).ColumnExpr(`"c"."id", "c"."identity"`).
			Where(`"c"."purl" <> ''`).OrderExpr(`"c"."id"`).Scan(ctx, &components); err != nil {
			t.Fatal(err)
		}
		var names []finding.Named
		for i := range productIssueCount {
			names = append(names, finding.Named{Identifier: fmt.Sprintf("CVE-2031-%06d", i), Severity: "high"})
		}
		interned, err := finding.NewVulnerabilities(db.DB).Intern(ctx, names)
		if err != nil {
			t.Fatal(err)
		}

		type product struct {
			p      *catalog.Product
			builds []int64
			issues int
		}
		products := []product{{p: w.Product, builds: []int64{w.Build.ID}, issues: productIssues * 20}}
		for b := 1; b < productBuilds; b++ {
			products[0].builds = append(products[0].builds,
				w.BuildFor(w.Branch, w.DeclareVariant(w.Product, fmt.Sprintf("variant-%d", b), true)).ID)
		}
		for n := range smallProducts {
			p := w.DeclareProduct(fmt.Sprintf("small-%03d", n), fmt.Sprintf("Small %03d", n))
			branch := w.DeclareBranchOrTag(p, "main", catalog.Branch, nil)
			one := product{p: p, issues: productIssues}
			for b := range productBuilds {
				one.builds = append(one.builds,
					w.BuildFor(branch, w.DeclareVariant(p, fmt.Sprintf("variant-%d", b), true)).ID)
			}
			products = append(products, one)
		}

		store := finding.NewStore(db.DB)
		total := 0
		for n, p := range products {
			for b, build := range p.builds {
				run, err := store.Begin(ctx, finding.Run{BuildID: build, Scanner: "measure", RanHere: true})
				if err != nil {
					t.Fatal(err)
				}
				later, err := store.Begin(ctx, finding.Run{BuildID: build, Scanner: "measure", RanHere: true})
				if err != nil {
					t.Fatal(err)
				}
				var rows []finding.Finding
				for c, comp := range components {
					for j := range p.issues {
						f := finding.Finding{
							BuildID: build, Kind: finding.Vulnerable, Visibility: access.Public,
							VulnerabilityID:    interned[names[(n*37+c*11+j)%(productIssueCount/2)].Identifier],
							ComponentID:        comp.ID,
							OccurrenceIdentity: comp.Identity,
							OpenedRunID:        &run.ID,
							OpenedAt:           now.Add(-time.Duration(60+b) * day),
						}
						if j%2 == 0 {
							closed := now.Add(-time.Duration(1+(c+j)%29) * day)
							f.ClosedAt, f.ClosedRunID, f.ClosedBecause = &closed, &later.ID, finding.Upgraded
						} else {
							// Open, on the other half of the issues, so the
							// closed half is fixed everywhere.
							f.VulnerabilityID = interned[names[productIssueCount/2+(n*37+c*11+j)%(productIssueCount/2)].Identifier]
						}
						rows = append(rows, f)
					}
				}
				if err := database.InBatches(ctx, db.DB, rows); err != nil {
					t.Fatal(err)
				}
				total += len(rows)
				for _, r := range []int64{run.ID, later.ID} {
					if err := store.Finish(ctx, r, "0", "0", "", nil); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		dbtest.SettleStatistics(t, db)
		t.Logf("%s: %d products, %d findings; seeded in %s", db.Server.Engine, len(products), total,
			time.Since(seeded).Round(time.Second))

		roles := map[int64][]access.Role{}
		for _, p := range products {
			roles[p.p.ID] = []access.Role{access.PublicRead}
		}
		who := access.NewPerson(1, "a reader of every product", false, roles, 0)
		small, large := products[1].p.ID, products[0].p.ID
		for _, asked := range []struct {
			name  string
			scope finding.Scope
		}{
			{"one small product", finding.Scope{ProductID: &small}},
			{"the large product", finding.Scope{ProductID: &large}},
			{"every product", finding.Scope{}},
		} {
			var took []time.Duration
			var fixed int
			for range 6 {
				started := time.Now()
				got, err := store.Remediation(ctx, who, asked.scope, now.Add(-30*day), now)
				if err != nil {
					t.Fatal(err)
				}
				took = append(took, time.Since(started))
				fixed = got.Fixed
			}
			took = took[1:]
			slices.Sort(took)
			t.Logf("%s: remediation, %-18s %9s (%d fixed)", db.Server.Engine, asked.name,
				took[len(took)/2].Round(time.Millisecond), fixed)
		}
	})
}
