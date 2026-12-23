// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"crypto/rand"
	"fmt"
	"strconv"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/queue"
	"github.com/nexthop-ai/openpsirt/internal/sbom"
)

// unlabeled narrows builds, aliased "b", to those holding a graph written
// before a node kept what its build stated of a vendor and a license.
//
// The root is asked for all of them. An apply writes every node it leaves
// open, the root included, and a build has one open root, found by its index
// without walking the build.
func unlabeled(q *bun.SelectQuery) *bun.SelectQuery {
	return q.TableExpr(`"build" AS "b"`).
		Join(`JOIN "graph_node" AS "n" ON "n"."build_id" = "b"."id"`).
		Where(`"n"."is_root" = ?`, true).
		Where(`"n"."closed_scan_id" IS NULL`).
		Where(`"n"."license" IS NULL`)
}

// queueUnlabeled asks for the inventory each unlabeled build shows to be read
// again, where it is still held.
//
// A tag's is, and a tag is seldom sent another: without this a release already
// shipped never says what it is licensed under. A branch's was let go once it
// was read, and the branch's next upload records it.
func (r *Reader) queueUnlabeled(ctx context.Context) (int, error) {
	var scans []int64
	if err := unlabeled(r.db.NewSelect()).
		Join(`JOIN "scan_document" AS "sd" ON "sd"."scan_id" = "b"."last_scan_id"`).
		ColumnExpr(`DISTINCT "b"."last_scan_id"`).
		Where(`"sd"."kind" = ?`, InventoryKind).
		Where(`"sd"."discarded_at" IS NULL`).
		Scan(ctx, &scans); err != nil {
		return 0, fmt.Errorf("read which builds have no vendor or license recorded: %w", err)
	}
	for i, scanID := range scans {
		if err := database.InTransaction(ctx, r.db.DB, func(ctx context.Context, tx bun.Tx) error {
			return r.queue.AddUnlessWaitingTx(ctx, tx, queue.Parse, strconv.FormatInt(scanID, 10))
		}); err != nil {
			return i, fmt.Errorf("ask for scan %d to be read again: %w", scanID, err)
		}
	}
	return len(scans), nil
}

// relabel records the vendors and licenses of a scan the build already shows,
// where its nodes hold none.
//
// Nothing is opened, closed or queued, and a failure is the caller's to log:
// the scan was applied, and is not one that failed.
func (r *Reader) relabel(ctx context.Context, scan *Scan, build *catalog.Placement) error {
	if waiting, err := unlabeled(r.db.NewSelect()).
		Where(`"b"."id" = ?`, scan.BuildID).Exists(ctx); err != nil || !waiting {
		return err
	}
	documents := NewDocuments(r.db.DB)
	held, err := documents.List(ctx, scan.ID)
	if err != nil {
		return err
	}
	for i := range held {
		if held[i].Kind != InventoryKind {
			continue
		}
		doc, err := sbom.Read(documents.Open(ctx, &held[i]), r.limits)
		if err != nil {
			return err
		}
		snapshot := doc.Snapshot(graph.Described{Name: build.Product})
		return database.InTransaction(ctx, r.db.DB, func(ctx context.Context, tx bun.Tx) error {
			// The build is taken as an apply takes it, and asked again what it
			// shows: a newer scan applied while this one was parsed has
			// recorded its own.
			if _, err := tx.NewUpdate().Table("build").
				Set(`"taken_by" = ?`, rand.Text()).
				Where(`"id" = ?`, scan.BuildID).Exec(ctx); err != nil {
				return fmt.Errorf("take the build: %w", err)
			}
			last, err := lastApplied(ctx, tx, scan.BuildID)
			if err != nil || last != scan.ID {
				return err
			}
			return graph.RelabelWithin(ctx, tx, scan.BuildID, snapshot)
		})
	}
	// A branch's, let go once it was read.
	return nil
}
