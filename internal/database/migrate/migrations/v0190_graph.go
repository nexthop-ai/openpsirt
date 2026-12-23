// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

import (
	"context"
	"strings"

	"github.com/uptrace/bun"
)

// graphNodeV0190 is v0.19.0's declaration of the graph node table.
//
// v0.18.0's, with who the build stated supplied the component, and the
// license it stated for it.
func graphNodeV0190(t *columnTypes) []string {
	made, indexes, err := pick(graphNodeV0180(t), "graph_node")
	if err != nil {
		panic(err)
	}
	made = withColumn(made, `"apt_suite"        `+t.free+` NULL,`,
		`-- Who this build stated supplied the component, and the
			-- license it stated for it, as the producer wrote them. The
			-- component row is shared by every product shipping the
			-- package, and what one states is not what another does. Empty
			-- where the inventory stated none. Null on a node written
			-- before they were kept, where what the inventory stated is
			-- not known.
			"supplier"         `+t.free+` NULL,
			"license"          `+t.free+` NULL,`)
	return append([]string{made}, indexes...)
}

// componentV0190 is v0.19.0's declaration of the component table.
//
// The baseline's, without the supplier and the license: they held whichever
// product's inventory stated one first, for every product.
func componentV0190(t *columnTypes) []string {
	declared := componentBaseline(t)
	made, indexes, err := pick(declared, "component")
	if err != nil {
		panic(err)
	}
	from := strings.Index(made, "-- Who the producer said supplied it")
	to := strings.Index(made, "-- What the inventory says the component is")
	if from < 0 || to < from {
		panic("the component declaration has no supplier and license to leave out")
	}
	return append([]string{made[:from] + made[to:]}, indexes...)
}

// nodeLabelsV0190 adds what a build states of a component's supplier and
// license to its node, not known on every node before v0.19.0, and drops both
// from the component row.
//
// Nothing is carried across. A row says what one inventory stated and not
// whose, so a build given the row's would show a license another product
// stated as its own.
func nodeLabelsV0190(ctx context.Context, tx bun.Tx) error {
	u, err := upgraderIn(ctx, tx)
	if err != nil {
		return err
	}
	// Each column is asked about by itself: MySQL and MariaDB commit each
	// ALTER, so a start can stop between any two.
	node := change{table: "graph_node"}
	row := change{table: "component"}
	for _, column := range []string{"supplier", "license"} {
		held, err := u.hasColumn("graph_node", column)
		if err != nil {
			return err
		}
		if !held {
			node.add = append(node.add, added{column: column})
		}
		shared, err := u.hasColumn("component", column)
		if err != nil {
			return err
		}
		if shared {
			row.drop = append(row.drop, column)
		}
	}
	if len(node.add) > 0 {
		if err := u.change(graphNodeV0190(u.t), node); err != nil {
			return err
		}
	}
	if len(row.drop) == 0 {
		return nil
	}
	return u.change(componentV0190(u.t), row)
}
