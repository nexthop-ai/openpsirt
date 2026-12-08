// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// scannedThroughAPackage ships a Debian package and the Python package it
// installs, and reports one issue against both, in a product naming no
// package its own.
func scannedThroughAPackage(t *testing.T, r *httpapitest.Reach) {
	t.Helper()
	if got := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/products/mine/own-packages",
		`{"prefixes":[]}`); got.Code != http.StatusNoContent {
		t.Fatalf("naming no own packages answered %d: %s", got.Code, got.Body.String())
	}
	deb := graph.Described{Purl: "pkg:deb/debian/python3-urllib3@2.3.0-3", Name: "python3-urllib3", Version: "2.3.0-3"}
	pypi := graph.Described{Purl: "pkg:pypi/urllib3@2.3.0", Name: "urllib3", Version: "2.3.0"}
	issue := finding.Named{Identifier: "CVE-2025-66471", Severity: "high"}
	r.Scan(t, "installed", graph.Snapshot{
		Root:       httpapitest.SeededRoot,
		Components: []graph.Described{deb, pypi},
		Dependencies: []graph.Dependency{
			{Parent: httpapitest.SeededRoot, Child: deb},
			{Parent: deb, Child: pypi},
		},
	}, []finding.Reported{
		{Issue: issue, Component: deb, FixState: finding.Unscheduled},
		{Issue: issue, Component: pypi, FixState: finding.FixedUpstream, FixedIn: "2.5.0"},
	})
}

func TestAChartCountsAnIssueAtItsInstallingPackageOnce(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		scannedThroughAPackage(t, r)
		got := ask(t, r, "private", `{"text":"SELECT fix_state, COUNT(DISTINCT issue) AS issues, `+
			`COUNT(*) AS findings FROM open_findings GROUP BY fix_state ORDER BY fix_state"}`)
		if want := []string{"unscheduled 1 1"}; !slices.Equal(got.rowsAsText(), want) {
			t.Errorf("the chart counted %q, want %q", got.rowsAsText(), want)
		}
	})
}

func TestTheFindingsListSaysWhatItCountsAtThePackage(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		scannedThroughAPackage(t, r)
		type listed struct {
			Total     int `json:"total"`
			AtPackage int `json:"at_package"`
		}
		for _, each := range []struct {
			who, query  string
			total, left int
		}{
			{"private", "", 1, 1},
			{"private", "?fix_state=at_package", 1, 0},
			{"private", "anywhere", 1, 1},
			{"private", "anywhere?fix_state=at_package", 1, 0},
			// A count is a disclosure with the details removed.
			{"outsider", "", 0, 0},
			{"outsider", "anywhere", 0, 0},
		} {
			var got listed
			path := "/v1/products/mine/findings" + each.query
			if rest, across := strings.CutPrefix(each.query, "anywhere"); across {
				path = "/v1/findings" + rest
			}
			if answered := httpapitest.AsPerson(t, r, each.who, http.MethodGet, path, ""); answered.Code == http.StatusOK {
				httpapitest.Read(t, r, each.who, path, &got)
			}
			if got.Total != each.total || got.AtPackage != each.left {
				t.Errorf("%s asking %q was told %d listed and %d at the package, want %d and %d",
					each.who, each.query, got.Total, got.AtPackage, each.total, each.left)
			}
		}
	})
}
