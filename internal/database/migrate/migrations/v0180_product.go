// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

import (
	"context"

	"github.com/uptrace/bun"
)

// productV0180 is v0.18.0's declaration of the product table.
//
// The baseline's, with the package identifier prefixes naming the product's
// own operating system packages.
func productV0180(t *columnTypes) []string {
	made, indexes, err := pick(catalogBaseline(t), "product")
	if err != nil {
		panic(err)
	}
	made = withColumn(made, `"publishes"      `+t.boolean+` DEFAULT FALSE NOT NULL,`,
		`-- The package identifier prefixes naming the product's own
			-- operating system packages, one to a line: built here, so a
			-- component one installs is judged on its own rather than
			-- through it. Empty names none, so every operating system
			-- package is built elsewhere; null is unset, and nothing is
			-- judged through a package.
			"own_packages"   `+t.text+` NULL,`)
	return append([]string{made}, indexes...)
}

// productOwnPackagesV0180 adds the product's own package prefixes, unset on
// every product before v0.18.0, so the upgrade judges nothing differently.
func productOwnPackagesV0180(ctx context.Context, tx bun.Tx) error {
	u, err := upgraderIn(ctx, tx)
	if err != nil {
		return err
	}
	present, err := u.hasColumn("product", "own_packages")
	if err != nil || present {
		return err
	}
	return u.change(productV0180(u.t), change{table: "product", add: []added{{column: "own_packages"}}})
}
