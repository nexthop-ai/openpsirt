// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

import (
	"context"

	"github.com/uptrace/bun"
)

// graphNodeV0180 is v0.18.0's declaration of the graph node table.
//
// The baseline's, with the apt repository a build stated a Debian package was
// installed from.
func graphNodeV0180(t *columnTypes) []string {
	made, indexes, err := pick(graphNodeBaseline(t), "graph_node")
	if err != nil {
		panic(err)
	}
	made = withColumn(made, `"repository"       `+t.free+` NULL,`,
		`-- The apt repository this build stated a Debian package was
			-- installed from, without credentials: its base address, and
			-- its suite and component as suite/component, with the
			-- architecture after a space where it was stated. The
			-- upstream-currency pass reads the repository's index for the
			-- newest version of the package.
			"apt_repository"   `+t.free+` NULL,
			"apt_suite"        `+t.free+` NULL,`)
	return append([]string{made}, indexes...)
}

// graphNodeAptV0180 adds the apt repository a node states, absent on every
// node before v0.18.0: nothing it held said where a package came from.
func graphNodeAptV0180(ctx context.Context, tx bun.Tx) error {
	u, err := upgraderIn(ctx, tx)
	if err != nil {
		return err
	}
	// Each column is added where it is missing: MySQL and MariaDB commit each
	// ALTER, so a start stopping between the two leaves the first behind.
	var add []added
	for _, column := range []string{"apt_repository", "apt_suite"} {
		present, err := u.hasColumn("graph_node", column)
		if err != nil {
			return err
		}
		if !present {
			add = append(add, added{column: column})
		}
	}
	if len(add) == 0 {
		return nil
	}
	return u.change(graphNodeV0180(u.t), change{table: "graph_node", add: add})
}
