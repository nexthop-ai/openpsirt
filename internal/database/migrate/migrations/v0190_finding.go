// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

import (
	"context"

	"github.com/uptrace/bun"
)

// findingV0190 is v0.19.0's declaration of the finding table, and the indexes
// it makes.
//
// v0.18.0's, with the names a finding was matched under.
func findingV0190(t *columnTypes) []string {
	declared := findingV0180(t)
	made, _, err := pick(declared, "finding")
	if err != nil {
		panic(err)
	}
	widened := withColumn(made, `"matched_through"  `+t.name+` NULL,`,
		`-- The other names the vulnerability database files the
			-- component's product under that this was matched under, one a
			-- line in byte order, each a CPE's vendor and product in lower
			-- case. Null where its own name was enough, or the match was
			-- made another way. Free text, because one repository can have
			-- dozens of names.
			"matched_names"    `+t.text+` NULL,`)
	for i, stmt := range declared {
		if stmt == made {
			declared[i] = widened
		}
	}
	return declared
}

// findingMatchedNamesV0190 adds the names a finding was matched under, absent
// on every finding before v0.19.0: a component was matched under its own name
// alone.
func findingMatchedNamesV0190(ctx context.Context, tx bun.Tx) error {
	u, err := upgraderIn(ctx, tx)
	if err != nil {
		return err
	}
	present, err := u.hasColumn("finding", "matched_names")
	if err != nil || present {
		return err
	}
	return u.change(findingV0190(u.t), change{table: "finding", add: []added{{column: "matched_names"}}})
}
