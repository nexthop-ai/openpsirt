// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/catalog"
)

// DB is the handle the store writes through, for queries a test makes that
// this package does not wrap.
func (s *Store) DB() bun.IDB { return s.db }

// BeforeApplying runs fn between a scan's parse and the transaction applying
// it, which is where a newer scan can arrive.
func (r *Reader) BeforeApplying(fn func()) *Reader {
	r.beforeApply = fn
	return r
}

// Relabel is the record of one scan's vendors and licenses, as a job for a
// scan its build already shows reaches it.
func (r *Reader) Relabel(ctx context.Context, scanID int64) error {
	scan, err := NewStore(r.db.DB).ByID(ctx, scanID)
	if err != nil {
		return err
	}
	return r.relabel(ctx, scan, &catalog.Placement{Product: "sonic"})
}
