// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package assignapi

import "testing"

// Two upgrades to one version of two packages are two rows, so the file names
// the package beside the version, under its own column.
func TestThePlannedUpgradeFileNamesThePackageToTake(t *testing.T) {
	cells := plannedUpgradeCells(PlannedUpgradeItemBody{
		Upstream: "golang.org/x/net", From: "v0.20.0", To: "1.7.28-1", Package: "containerd.io",
		Components: []string{"golang.org/x/net"}, Issues: 1, Occurrences: 1,
	}, true)
	if len(cells) != len(plannedUpgradeColumns) {
		t.Fatalf("a row holds %d cells under %d columns", len(cells), len(plannedUpgradeColumns))
	}
	read := map[string]string{}
	for i, column := range plannedUpgradeColumns {
		read[column] = cells[i]
	}
	if read["to"] != "1.7.28-1" || read["package"] != "containerd.io" {
		t.Errorf("the row reads to %q, package %q; want 1.7.28-1 of containerd.io", read["to"], read["package"])
	}
	own := plannedUpgradeCells(PlannedUpgradeItemBody{Upstream: "zlib", From: "1.2.11", To: "1.2.12"}, true)
	if own[3] != "" {
		t.Errorf("an upgrade to the component's own version names the package %q", own[3])
	}
}
