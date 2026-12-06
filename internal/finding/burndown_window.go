// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
)

// mostMovedIssues is the most issues a window's moves are read by, one batch:
// past it, one read of every issue costs less than the batches. On the chart
// estate a list of 30 days read in batches of up to five took 1,318 ms on
// PostgreSQL and 2,431 on MariaDB, against 932 and 1,901 read whole.
const mostMovedIssues = database.BatchSize

// movedWindow is the moments a list of moves is asked over: after one,
// through another.
type movedWindow struct {
	after, through time.Time
}

// BurndownMovesIn is BurndownRows told only the moves of the days from one
// through another, both included. The walk starts at the first of them, or
// at since where that is later, and reads only the issues whose state can
// change in the window, so the read is the window's, never the selection's
// whole history. Each move it tells on those days is one the whole burndown
// tells on them; the points' other counts leave out the issues not read.
//
// Started later, the walk tells the same moves: an issue's state at the start
// is read from the moments open then, and whether a move in is new or a
// return, a first scan, or a departure done is read from the issue's own
// findings, runs and dismissals, whenever the walk starts. An issue's state
// changes only where one of its findings opens or closes, or a dismissal
// starts or stops holding one: a fixed version becoming known changes the
// floor and moves nothing.
func (s *Store) BurndownMovesIn(ctx context.Context, subject access.Subject, scope Scope, since time.Time,
	least string, within Within, from, through time.Time) (*Burndown, *BurnRows, error) {
	rec := &burnRecorder{}
	window := &movedWindow{
		after:   from.UTC().Truncate(24 * time.Hour),
		through: through.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour),
	}
	if since.Before(window.after) {
		since = window.after
	}
	b, err := s.burndown(ctx, subject, scope, since, least, within, false, rec, window)
	if err != nil {
		return nil, nil, err
	}
	return b, &rec.out, nil
}

// movedIssues is every issue whose state at a component can change inside a
// window: one with a finding in the selection opened or closed in it, or one
// a dismissal holding a moment of it starts or stops in it. More than that is
// harmless, since an issue read and not moved tells no move in the window.
//
// The openings and closings are read from the group index's range of moments
// open at or after the window's start, which holds both columns, without
// grouping or joining anything to them.
func (s *Store) movedIssues(ctx context.Context, narrow trendNarrowing, builds []int64, since time.Time,
	window movedWindow, answered map[momentKey]heldSpans) ([]int64, error) {
	after := window.after
	if after.Before(since) {
		after = since
	}
	var issues []int64
	if len(builds) > 0 && window.through.After(after) {
		q := s.db.NewSelect().
			TableExpr(`"finding" AS "f"`).
			Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
			Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
			ColumnExpr(`"f"."build_id" AS "build_id", "f"."vulnerability_id" AS "vulnerability_id"`).
			Where(`"f"."build_id" IN (?)`, bun.List(builds)).
			// Grouped by build first, as the group index leads, so the read is
			// that index's range of each build; a DISTINCT over the issue alone
			// read SQLite's issue index whole, 1.7 s against 0.15.
			GroupExpr(`"f"."build_id", "f"."vulnerability_id"`)
		q, err := narrow(ctx, q, `("f"."closed_at" IS NULL OR "f"."closed_at" > ?) AND `+
			`(("f"."opened_at" > ? AND "f"."opened_at" <= ?) OR "f"."closed_at" <= ?)`,
			after, after, window.through, window.through)
		if err != nil {
			return nil, err
		}
		var read []struct {
			BuildID         int64 `bun:"build_id"`
			VulnerabilityID int64 `bun:"vulnerability_id"`
		}
		if err := q.Scan(ctx, &read); err != nil {
			return nil, fmt.Errorf("read the issues that moved in the window: %w", err)
		}
		for _, r := range read {
			issues = append(issues, r.VulnerabilityID)
		}
	}
	inside := func(at time.Time) bool { return at.After(after) && !at.After(window.through) }
	for key, spans := range answered {
		for _, span := range spans {
			if inside(span.from) || span.to != nil && inside(*span.to) {
				issues = append(issues, key.vulnerability)
				break
			}
		}
	}
	slices.Sort(issues)
	issues = slices.Compact(issues)
	switch {
	case len(issues) > mostMovedIssues:
		// Read in batches, more issues cost more than one read of all.
		return nil, nil
	case issues == nil:
		// Empty, never nil, which asks for every issue.
		return []int64{}, nil
	}
	return issues, nil
}
