// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"strconv"

	"github.com/uptrace/bun"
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

// Relabel is the record of one scan's vendors and licenses, as its job makes
// it.
func (r *Reader) Relabel(ctx context.Context, scanID int64) error {
	return r.relabel(ctx, strconv.FormatInt(scanID, 10))
}

// LabelsLimit is how many inventories wait to be read again at once.
const LabelsLimit = labelsLimit

// Labeling is one step of the work a reader does with no upload to read, held
// across steps as Run holds it, reporting whether there is more to do.
func (r *Reader) Labeling() func(context.Context) (bool, error) {
	labels := labeler{Reader: r}
	return labels.once
}

// Labels takes those steps until there is no more to do.
func (r *Reader) Labels(ctx context.Context) error {
	step := r.Labeling()
	for {
		if more, err := step(ctx); err != nil || !more {
			return err
		}
	}
}
