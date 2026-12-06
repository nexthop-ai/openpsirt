// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build measure

// What a scan run's start and an upload's apply cost over the estate of
// chartperf_measure_test.go, already seeded into the database
// OPENPSIRT_TEST_CHARTS_URL names (design-docs/analytics-measurements.md
// § The upload a run read). An upload is applied to a build of its
// own, alternating between the image and the image a version back, and a run
// started after each, which is the first to read it; a run is then started
// again on the estate's largest build, a rescan. Each is timed ten times after
// one unmeasured, and the median printed. With OPENPSIRT_TEST_UPGRADE=1, a
// database v0.16.x built is upgraded first, and the upgrade timed.
package httpapi_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database/migrate"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	world "github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/sbom/sbomtest"
)

// rsComponents is how long each start took to read the components.
var rsComponents []time.Duration

// rsStart is what a run's start reads and writes before the scanner runs:
// the components, and the run, naming the upload it read.
func rsStart(ctx context.Context, t *testing.T, store *finding.Store, components *graph.Store, build int64) {
	t.Helper()
	before, err := store.Holding(ctx, build)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if _, err := components.CurrentComponents(ctx, build); err != nil {
		t.Fatal(err)
	}
	rsComponents = append(rsComponents, time.Since(began))
	after, err := store.Holding(ctx, build)
	if err != nil {
		t.Fatal(err)
	}
	var read *int64
	if before != nil && after != nil && *before == *after {
		read = before
	}
	if _, err := store.Begin(ctx, finding.Run{BuildID: build, Scanner: "measure", RanHere: true, Read: read}); err != nil {
		t.Fatal(err)
	}
}

func TestMeasureTheRunStartAndUpload(t *testing.T) {
	url := os.Getenv("OPENPSIRT_TEST_CHARTS_URL")
	if url == "" {
		t.Skip("OPENPSIRT_TEST_CHARTS_URL names no database of the measurement's own")
	}
	db := dbtest.Open(t, url)
	ctx := t.Context()
	engine := db.Server.Engine
	if os.Getenv("OPENPSIRT_TEST_UPGRADE") == "1" {
		var runs int
		if err := db.DB.NewRaw(`SELECT COUNT(*) FROM "scan_run"`).Scan(ctx, &runs); err != nil {
			t.Fatal(err)
		}
		began := time.Now()
		if err := migrate.Up(ctx, db, slog.New(slog.NewTextHandler(io.Discard, nil)), 0); err != nil {
			t.Fatal(err)
		}
		fmt.Printf("RESULT\t%s\tupgrade over %d runs\t%.1f\n", engine, runs,
			float64(time.Since(began).Microseconds())/1000)
	}
	cat := catalog.NewStore(db.DB)
	store := finding.NewStore(db.DB)
	components := graph.NewStore(db.DB)
	uploads := ingest.NewStore(db.DB)

	var estate struct {
		Build   int64 `bun:"id"`
		Branch  int64 `bun:"branch_or_tag_id"`
		Product int64 `bun:"product_id"`
	}
	if err := db.DB.NewRaw(`SELECT "b"."id", "b"."branch_or_tag_id", "v"."product_id" FROM "build" AS "b"
		JOIN "variant" AS "v" ON "v"."id" = "b"."variant_id" ORDER BY "b"."id" LIMIT 1`).Scan(ctx, &estate); err != nil {
		t.Fatal(err)
	}
	variant, err := cat.DeclareVariant(ctx, estate.Product, fmt.Sprintf("measure-%d", time.Now().UnixNano()), true)
	if err != nil {
		t.Fatal(err)
	}
	own, err := cat.BuildFor(ctx, estate.Branch, variant.ID)
	if err != nil {
		t.Fatal(err)
	}
	snap := sbomtest.FullSizeImage(t).Snapshot(graph.Described{Name: "sonic", Version: "1.0"})
	older := func(c graph.Described) graph.Described {
		if c.Purl == "" {
			return c
		}
		was := c
		was.Version = "0." + c.Version
		was.Purl = strings.Replace(c.Purl, "@"+c.Version, "@"+was.Version, 1)
		return was
	}
	earlier := graph.Snapshot{Root: snap.Root}
	for _, c := range snap.Components {
		earlier.Components = append(earlier.Components, older(c))
	}
	for _, d := range snap.Dependencies {
		earlier.Dependencies = append(earlier.Dependencies,
			graph.Dependency{Parent: older(d.Parent), Child: older(d.Child), Kind: d.Kind})
	}

	const runs = 10
	var applied, first, rescan, added []time.Duration
	// What the start adds to reading the components and writing the run: the
	// upload held, read twice, and whether a run read it before.
	for i := range runs + 1 {
		began := time.Now()
		for range 2 {
			if _, err := store.Holding(ctx, estate.Build); err != nil {
				t.Fatal(err)
			}
		}
		held, err := store.Holding(ctx, estate.Build)
		if err != nil || held == nil {
			t.Fatal(err)
		}
		// The two questions Begin asks, as it asks them.
		if _, err := db.DB.NewSelect().TableExpr(`"scan_run" AS "r"`).
			Where(`"r"."scan_id" = ?`, *held).
			Where(`("r"."failure" IS NULL OR "r"."failure" = '')`).Exists(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := db.DB.NewSelect().TableExpr(`"scan_run" AS "r"`).
			Where(`"r"."build_id" = ?`, estate.Build).
			Where(`"r"."started_at" >= (SELECT "sc"."received_at" FROM "scan" AS "sc" WHERE "sc"."id" = ?)`, *held).
			Where(`"r"."upload_recorded" = ?`, false).
			Where(`"r"."checked_scan_id" IS NULL`).Exists(ctx); err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			added = append(added, time.Since(began))
		}
	}
	now := time.Now().UTC()
	for i := range runs + 1 {
		held := []graph.Snapshot{earlier, snap}[i%2]
		began := time.Now()
		scan, _, err := uploads.Record(ctx, ingest.Arriving{
			BuildID: own.ID, ContentHash: fmt.Sprintf("measure-%d-%d", now.UnixNano(), i),
			BuiltAt: now.Add(-time.Duration(runs+2-i) * time.Minute), ParserVersion: "measure",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := world.ApplyGraph(ctx, db.DB, own.ID, scan.ID, held); err != nil {
			t.Fatal(err)
		}
		if err := uploads.Made(ctx, scan.ID, len(held.Components), len(held.Components), ""); err != nil {
			t.Fatal(err)
		}
		tookApply := time.Since(began)
		began = time.Now()
		rsStart(ctx, t, store, components, own.ID)
		tookFirst := time.Since(began)
		began = time.Now()
		rsStart(ctx, t, store, components, estate.Build)
		tookRescan := time.Since(began)
		if i > 0 {
			applied, first, rescan = append(applied, tookApply), append(first, tookFirst), append(rescan, tookRescan)
		}
	}
	fmt.Printf("RESULT\t%s\tcomponents read, every start\t%.1f\n", engine, float64(cpMedian(rsComponents).Microseconds())/1000)
	for _, m := range []struct {
		name string
		took []time.Duration
	}{{"upload applied", applied}, {"run start, first to read", first}, {"run start, rescan", rescan}, {"run start, what it adds", added}} {
		fmt.Printf("RESULT\t%s\t%s\t%.1f\n", engine, m.name, float64(cpMedian(m.took).Microseconds())/1000)
	}
}
