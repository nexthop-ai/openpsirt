// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build measure

// What the vendors and licenses of one build cost to read and to write, at the
// size of a switch image and among many such builds.
package graph_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	fixtures "github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/sbom/sbomtest"
)

// imagesHeld is how many builds hold the image beside the one read.
const imagesHeld = 30

func TestMeasureTheLicensesOfABuild(t *testing.T) {
	doc := sbomtest.FullSizeImage(t)
	each(t, func(t *testing.T, f *fixture) {
		snap := flat(doc.Snapshot(root).Components...)
		timed := func(what string, do func()) {
			var took []time.Duration
			for range 9 {
				at := time.Now()
				do()
				took = append(took, time.Since(at))
			}
			slices.Sort(took)
			t.Logf("%s: median %.1f ms, slowest %.1f ms", what,
				float64(took[4].Microseconds())/1000, float64(took[8].Microseconds())/1000)
		}
		read := func(state string) {
			var build *graph.LabeledBuild
			timed(state+", the build read", func() { build, _ = f.shipped(t, f.buildID) })
			timed(state+", listed, narrowed and grouped", func() {
				asked := graph.LabeledFilter{NotNames: []string{"lib"}}
				build.Components(asked, graph.ByLicense, false)
				build.Groups(asked, graph.ByLicense, "")
				build.Groups(asked, graph.ByVendor, "")
			})
			stated := build.Groups(graph.LabeledFilter{}, graph.ByLicense, "")
			timed(state+", every license read against the SPDX list", func() {
				for _, group := range stated {
					group.Label.SPDX()
				}
			})
			timed(state+", grouped by SPDX license, narrowed to one inside", func() {
				build.Groups(graph.LabeledFilter{Holds: []string{"GPL-3.0"}}, graph.BySPDX, "")
			})
			t.Logf("%s: %+v, %d licenses", state, build.Counts(), len(stated))
		}

		f.apply(t, f.buildID, snap)
		read("one build, just loaded")
		dbtest.Analyze(t, f.db)
		read("one build, analyzed")
		for i := range imagesHeld {
			release := f.world.DeclareBranchOrTag(f.world.Product, fmt.Sprintf("v%d", i), catalog.Tag, nil)
			f.apply(t, f.world.BuildFor(release, f.world.Customer).ID, snap)
		}
		read(fmt.Sprintf("%d builds, just loaded", imagesHeld+1))
		dbtest.Analyze(t, f.db)
		read(fmt.Sprintf("%d builds, analyzed", imagesHeld+1))

		at := time.Now()
		f.apply(t, f.buildID, snap)
		t.Logf("an unchanged inventory applied: %d ms", time.Since(at).Milliseconds())
		f.unrecord(t, "")
		scan := f.scan(t)
		at = time.Now()
		if _, err := fixtures.ApplyGraph(t.Context(), f.db, f.buildID, scan, snap); err != nil {
			t.Fatal(err)
		}
		t.Logf("the same inventory applied to nodes with nothing recorded: %d ms", time.Since(at).Milliseconds())
	})
}
