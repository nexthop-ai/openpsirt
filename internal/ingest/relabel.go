// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"crypto/rand"
	"errors"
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

// labelsLimit is how many inventories wait to be read again at once. The rest
// are asked for as those are read.
const labelsLimit = 50

// queueUnlabeled asks for the inventory each unlabeled build shows to be read
// again where it is still held, the newest first, and says how many it asked
// for and whether any is left to ask for.
//
// A tag's is held, and a tag is seldom sent another: without this a release
// already shipped never says what it is licensed under. A branch's was let go
// once it was read, and the branch's next upload records it.
//
// An inventory is asked for once, whatever came of it. One nothing can read
// leaves its build unlabeled, and asked for again it would be read for ever;
// its failed job is an administrator's to put back.
func (r *Reader) queueUnlabeled(ctx context.Context) (asked int, left bool, err error) {
	var scans []int64
	if err := unlabeled(r.db.NewSelect()).
		Join(`JOIN "scan_document" AS "sd" ON "sd"."scan_id" = "b"."last_scan_id"`).
		ColumnExpr(`DISTINCT "b"."last_scan_id"`).
		Where(`"sd"."kind" = ?`, InventoryKind).
		Where(`"sd"."discarded_at" IS NULL`).
		OrderExpr(`"b"."last_scan_id" DESC`).
		Scan(ctx, &scans); err != nil {
		return 0, false, fmt.Errorf("read which builds have no vendor or license recorded: %w", err)
	}
	if len(scans) == 0 {
		return 0, false, nil
	}
	// Compared here: a job's reference is text and a scan's identifier a
	// number, and no conversion between them is spelled alike on every engine.
	var jobs []queue.Job
	if err := r.db.NewSelect().Model(&jobs).
		Column("reference", "state").
		Where(`"kind" = ?`, queue.Label).Scan(ctx); err != nil {
		return 0, false, fmt.Errorf("read which inventories were asked for: %w", err)
	}
	known, waiting := make(map[string]bool, len(jobs)), 0
	for _, job := range jobs {
		known[job.Reference] = true
		if job.State == queue.Pending || job.State == queue.Running {
			waiting++
		}
	}
	for _, scanID := range scans {
		reference := strconv.FormatInt(scanID, 10)
		if known[reference] {
			continue
		}
		if waiting+asked >= labelsLimit {
			return asked, true, nil
		}
		err := database.InTransaction(ctx, r.db.DB, func(ctx context.Context, tx bun.Tx) error {
			return r.queue.AddUnlessWaitingTx(ctx, tx, queue.Label, reference)
		})
		if errors.Is(err, queue.ErrBacklogFull) {
			return asked, true, nil
		}
		if err != nil {
			return asked, true, fmt.Errorf("ask for scan %d to be read again: %w", scanID, err)
		}
		asked++
	}
	return asked, false, nil
}

// labeler is a reader's work between uploads: the vendors and licenses of the
// builds holding none.
type labeler struct {
	*Reader
	// all says every such build has been asked for. Every inventory applied
	// records its own, so none appears after that.
	all bool
}

// once records one build's vendors and licenses, and asks for more builds
// where none is waiting, reporting whether there is more to do.
func (l *labeler) once(ctx context.Context) (bool, error) {
	if worked, err := l.label(ctx); worked || err != nil {
		return worked, err
	}
	if l.all {
		return false, nil
	}
	asked, left, err := l.queueUnlabeled(ctx)
	if err != nil {
		return false, err
	}
	l.all = !left
	if asked > 0 {
		l.logger.Info("reading inventories again for their vendors and licenses", "builds", asked)
	}
	return asked > 0, nil
}

// label claims one inventory to read again and records what it states,
// reporting whether there was one.
//
// A failure is the job's alone, tried again by the queue. The scan was applied
// and its receipt stands, so nothing is recorded against either.
func (r *Reader) label(ctx context.Context) (bool, error) {
	job, err := r.queue.Claim(ctx, r.name, queue.Label)
	if err != nil || job == nil {
		return false, err
	}
	working, release := r.queue.Holding(ctx, job.ID, r.name, r.logger)
	err = r.relabel(working, job.Reference)
	taken := release()
	ending := r.queue.Settle(ctx, job, r.name, "scan", r.logger, err, taken, nil)
	return true, ending.Err
}

// relabel records the vendors and licenses of a scan the build already shows,
// where its nodes hold none. Nothing is opened, closed or queued.
func (r *Reader) relabel(ctx context.Context, reference string) error {
	scanID, err := strconv.ParseInt(reference, 10, 64)
	if err != nil {
		return fmt.Errorf("job names %q, which is not a scan: %w", reference, err)
	}
	scan, err := NewStore(r.db.DB).ByID(ctx, scanID)
	if err != nil {
		return fmt.Errorf("record the vendors and licenses of scan %d: %w", scanID, err)
	}
	if waiting, err := unlabeled(r.db.NewSelect()).
		Where(`"b"."id" = ?`, scan.BuildID).Exists(ctx); err != nil || !waiting {
		return err
	}
	build, err := catalog.NewStore(r.db.DB).Describe(ctx, scan.BuildID)
	if err != nil {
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
			return fmt.Errorf("record the vendors and licenses of scan %d: %w", scanID, err)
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
	// Let go since it was asked for, by the build's next inventory.
	return nil
}
