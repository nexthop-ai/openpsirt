// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

import (
	"context"

	"github.com/uptrace/bun"
)

// findingV0180 is v0.18.0's declaration of the finding table, and the indexes
// it makes.
//
// The baseline's, with the package whose newer version is the fix to take.
func findingV0180(t *columnTypes) []string {
	declared := findingBaseline(t)
	made, _, err := pick(declared, "finding")
	if err != nil {
		panic(err)
	}
	widened := withColumn(made, `"fixed_in"         `+t.free+` NULL,`,
		`-- The package whose version fixed_in is, where the fix to take
			-- is a newer version of the operating system package that
			-- installed the component rather than one of the component's
			-- own. Stored rather than read back from the graph: which
			-- package installed a component is worked out by walking the
			-- build's whole graph.
			"fixed_package"    `+t.free+` NULL,`)
	for i, stmt := range declared {
		if stmt == made {
			declared[i] = widened
		}
	}
	return declared
}

// findingFixedPackageV0180 adds the package to take, absent on every finding
// before v0.18.0: no fix to take was a package's.
func findingFixedPackageV0180(ctx context.Context, tx bun.Tx) error {
	u, err := upgraderIn(ctx, tx)
	if err != nil {
		return err
	}
	present, err := u.hasColumn("finding", "fixed_package")
	if err != nil || present {
		return err
	}
	return u.change(findingV0180(u.t), change{table: "finding", add: []added{{column: "fixed_package"}}})
}
