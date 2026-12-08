// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build measure

// What listing a product's package namespaces costs over a build of a real
// image.
//
// Behind a build tag because it is a measurement and not a gate. `make
// measure` runs it.
package ingest_test

import (
	"slices"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	world "github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/sbom/sbomtest"
)

func TestMeasureListingAProductsPackageNamespaces(t *testing.T) {
	doc := sbomtest.FullSizeImage(t)
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		w := world.New(t, db)
		uploads := ingest.NewStore(db.DB)
		snap := doc.Snapshot(graph.Described{Name: "sonic", Version: "1.0"})
		scan, _, err := uploads.Record(ctx, ingest.Arriving{
			BuildID: w.Build.ID, ContentHash: "full-size", BuiltAt: time.Now().UTC(),
			ParserVersion: "measure",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := world.ApplyGraph(ctx, db.DB, w.Build.ID, scan.ID, snap); err != nil {
			t.Fatal(err)
		}
		if err := uploads.Made(ctx, scan.ID, len(snap.Components), len(snap.Components), ""); err != nil {
			t.Fatal(err)
		}

		admin := access.NewPerson(1, "an administrator", true, nil, 0)
		const reads = 5
		var took []time.Duration
		var listed []ingest.PackageNamespace
		for range reads + 1 {
			start := time.Now()
			if listed, err = uploads.PackageNamespaces(ctx, admin, w.Product.ID); err != nil {
				t.Fatal(err)
			}
			took = append(took, time.Since(start))
		}
		if len(listed) == 0 {
			t.Fatal("the image lists no package namespace, so this measured nothing")
		}
		took = took[1:]
		slices.Sort(took)
		packages := 0
		for _, one := range listed {
			packages += one.Components
		}
		t.Logf("%d components, %d in %d namespaces: median %v, slowest %v",
			len(snap.Components), packages, len(listed), took[len(took)/2], took[len(took)-1])
	})
}
