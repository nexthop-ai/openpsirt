// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"context"
	"fmt"
	"strings"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/bound"
	"github.com/nexthop-ai/openpsirt/internal/database"
)

// labels is who a build's inventory says supplied a component, and the
// license it states for it, as the producer wrote them. Each is empty where
// the inventory stated none.
type labels struct {
	supplier, license string
}

// labels is what a description states, as a node holds it.
func (d Described) labels() labels {
	return labels{
		supplier: bound.HeadRunes(strings.TrimSpace(d.Supplier), statedWidth),
		license:  bound.HeadRunes(strings.TrimSpace(d.License), statedWidth),
	}
}

// heldBy is whether a node already holds these. One written before they were
// kept holds neither, which no statement equals, an empty one included.
func (l labels) heldBy(node Node) bool {
	return node.Supplier != nil && *node.Supplier == l.supplier &&
		node.License != nil && *node.License == l.license
}

// relabel writes what a build states onto its nodes, grouped by what is
// stated. A build whose nodes hold none yet has every one of them written, and
// grouped, that is a statement for each distinct pair instead of one for each
// component.
func relabel(ctx context.Context, tx bun.IDB, stated map[labels][]int64) error {
	for says, ids := range stated {
		err := database.IDsInBatches(ctx, ids, func(ctx context.Context, batch []int64) error {
			_, err := tx.NewUpdate().Model((*Node)(nil)).
				Set(`"supplier" = ?`, says.supplier).
				Set(`"license" = ?`, says.license).
				Where(`"id" IN (?)`, bun.List(batch)).Exec(ctx)
			return err
		})
		if err != nil {
			return fmt.Errorf("record who supplied %d components and their license: %w", len(ids), err)
		}
	}
	return nil
}

// RelabelWithin records who supplied each component of a build, and its
// license, from the inventory the build already shows, onto nodes written
// before they were kept.
//
// Nothing else moves: no node opens or closes, and a component the inventory
// states and the build does not hold is passed over. The caller holds the
// build and has made sure the snapshot is the one it shows.
func RelabelWithin(ctx context.Context, tx bun.IDB, buildID int64, snap Snapshot) error {
	asStored := snap.storing(imagesByName(snap.Components))
	stated := map[string]labels{}
	var identities []string
	for _, d := range snap.Components {
		stored := asStored(d)
		identity := stored.Identity()
		if _, already := stated[identity]; already {
			continue
		}
		stated[identity] = stored.labels()
		identities = append(identities, identity)
	}
	ids, err := NewComponents(tx).byIdentities(ctx, identities)
	if err != nil {
		return err
	}
	byComponent := make(map[int64]labels, len(ids))
	for identity, id := range ids {
		byComponent[id] = stated[identity]
	}

	var open []Node
	if err := tx.NewSelect().Model(&open).
		Column("id", "component_id", "is_root", "supplier", "license").
		Where(`"build_id" = ?`, buildID).
		Where(`"closed_scan_id" IS NULL`).
		Scan(ctx); err != nil {
		return fmt.Errorf("read what the build holds: %w", err)
	}
	relabeled := map[labels][]int64{}
	for _, node := range open {
		says, ok := byComponent[node.ComponentID]
		if node.IsRoot {
			// The product states neither. Recorded whatever the document calls
			// it, because the root is what says the build has been done.
			says, ok = labels{}, true
		}
		if ok && !says.heldBy(node) {
			relabeled[says] = append(relabeled[says], node.ID)
		}
	}
	return relabel(ctx, tx, relabeled)
}
