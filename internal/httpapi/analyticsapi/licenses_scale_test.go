// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build measure

// What the licenses of a full-size image cost through the API: the list, its
// groups and its files.
package analyticsapi_test

import (
	"net/http"
	"path"
	"slices"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
	"github.com/nexthop-ai/openpsirt/internal/sbom/sbomtest"
)

func TestMeasureTheLicensesOfABuildOverHTTP(t *testing.T) {
	held := sbomtest.FullSizeImage(t).Snapshot(httpapitest.SeededRoot)
	snap := graph.Snapshot{Root: httpapitest.SeededRoot, Components: held.Components}
	for _, d := range held.Components {
		snap.Dependencies = append(snap.Dependencies, graph.Dependency{Parent: httpapitest.SeededRoot, Child: d})
	}
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.Scan(t, "component-licenses", snap, nil)
		for _, address := range []string{
			licensesAt + "?limit=200",
			licenseGroupsAt + "?by=license&limit=200",
			licenseGroupsAt + "?by=vendor&limit=200",
			licensesAt + ".xlsx",
			licensesAt + ".csv",
			licensesAt + ".json",
			licenseGroupsAt + "?by=spdx_license&limit=200",
			licensesAt + "?limit=200&license_contains=GPL-3.0",
		} {
			var took []time.Duration
			size, status := 0, 0
			for range 9 {
				at := time.Now()
				answered := httpapitest.AsPerson(t, r, "reader", http.MethodGet, address, "")
				took = append(took, time.Since(at))
				size, status = answered.Body.Len(), answered.Code
			}
			slices.Sort(took)
			t.Logf("%d %s: median %.1f ms, slowest %.1f ms, %d KB", status, path.Base(address),
				float64(took[4].Microseconds())/1000, float64(took[8].Microseconds())/1000, size/1024)
		}
	})
}
