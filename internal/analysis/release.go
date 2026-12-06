// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analysis

import (
	"context"
	"fmt"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/series"
	"github.com/nexthop-ai/openpsirt/internal/weakness"
)

// Release is the code findings one tagged release holds now, one frozen point
// on a line of releases.
type Release struct {
	// BranchOrTag is the name an address gives the tag, and Shown the one a
	// person reads.
	BranchOrTag, Shown string
	// Cut is when the release went out, where somebody said, and when it was
	// declared otherwise. It orders the releases; the axis is the sequence.
	Cut time.Time
	// NotFixed is the code findings on its builds nobody closed as fixed,
	// whatever was decided about them, and ByTier the split, every tier
	// named.
	NotFixed int
	ByTier   map[string]int
	// Open, Dismissed, NotSecurity and NoLongerDetected are those of them in
	// that state on a build of the release: open, dismissed by a decision or
	// a suppression rule, decided not a security issue, and unseen by a
	// comparable run. A code finding on two builds in two states counts in
	// both, as the queue counts it.
	Open, Dismissed, NotSecurity, NoLongerDetected int
	// Told is each code finding counted, where asked for: its occurrence, the
	// tier it is counted at, the states it stands in and its newest finding
	// on the release's builds.
	Told []ReleaseTold
}

// ReleaseTold is one code finding a release counts.
type ReleaseTold struct {
	Occurrence string
	Tier       string
	States     []State
	Finding    int64
}

// ByRelease is the code findings each tagged release of the product holds
// now, oldest release first, the newest limit of them (REQ-54), and whether
// older releases were left out.
//
// A tag is one frozen point, so its code findings are answered today, as the
// queue answers them on its builds, and never drawn as a line between
// releases. A release is a point once a run of a series in the scope was
// applied to one of its builds, so a release with nothing open is a point at
// zero and a release never analyzed is absent. Counted by occurrence, once
// however many of the release's builds hold it.
//
// Refused to anybody who does not read security testing material in the
// product, before any name in the scope is resolved.
func ByRelease(ctx context.Context, db bun.IDB, subject access.Subject, scope Scope,
	limit int) ([]Release, bool, error) {
	return byRelease(ctx, db, subject, scope, limit, false)
}

// ByReleaseRows is ByRelease with each code finding a release counts told
// in its Told, by the same pass, so a list read from it and the count it
// opens cannot disagree.
func ByReleaseRows(ctx context.Context, db bun.IDB, subject access.Subject, scope Scope,
	limit int) ([]Release, bool, error) {
	return byRelease(ctx, db, subject, scope, limit, true)
}

func byRelease(ctx context.Context, db bun.IDB, subject access.Subject, scope Scope,
	limit int, told bool) ([]Release, bool, error) {

	// A release line is the tags; a branch named would narrow it to nothing.
	scope.BranchOrTagID = nil
	scope, visible, err := scope.oneProduct(ctx, db, subject, "count the code findings of each release")
	if err != nil {
		return nil, false, err
	}

	named, namedArgs := kind.SecurityTestingStatistics.Where(`"se"."kind"`)
	analyzed := db.NewSelect().TableExpr(`"build" AS "t"`).
		Join(`JOIN "series_run" AS "sr" ON "sr"."build_id" = "t"."id"`).
		Join(`JOIN "series" AS "se" ON "se"."id" = "sr"."series_id"`).
		ColumnExpr(`1`).
		Where(`"t"."branch_or_tag_id" = "bt"."id"`).
		Where(`"sr"."status" = ?`, series.Applied).
		Where(named, namedArgs...)
	analyzed = scope.runsIn(analyzed)
	var tags []struct {
		ID    int64     `bun:"id"`
		Name  string    `bun:"name"`
		Shown string    `bun:"shown"`
		Cut   time.Time `bun:"cut"`
	}
	// The day it went out, where somebody said, and the day it was declared
	// otherwise, as the release line of vulnerabilities orders them.
	if err := db.NewSelect().TableExpr(`"branch_or_tag" AS "bt"`).
		ColumnExpr(`"bt"."id", "bt"."name", `+catalog.ShownExpr("bt")+` AS "shown"`).
		ColumnExpr(`COALESCE("bt"."released_on", "bt"."created_at") AS "cut"`).
		Where(`"bt"."product_id" = ?`, scope.ProductID).
		Where(`"bt"."kind" = ?`, catalog.Tag).
		Where(`EXISTS (?)`, analyzed).
		OrderExpr(`"cut", "bt"."name"`).
		Scan(ctx, &tags); err != nil {
		return nil, false, fmt.Errorf("read the analyzed releases of product %d: %w", scope.ProductID, err)
	}
	// The most recent, where there are more than a chart carries: the
	// releases somebody compares are the recent ones.
	cut := false
	if limit = database.APlot.Of(limit); len(tags) > limit {
		tags, cut = tags[len(tags)-limit:], true
	}
	out := make([]Release, len(tags))
	index := map[int64]int{}
	ids := make([]int64, len(tags))
	for i, tag := range tags {
		out[i] = Release{BranchOrTag: tag.Name, Shown: tag.Shown, Cut: tag.Cut, ByTier: map[string]int{}}
		for _, tier := range weakness.Tiers() {
			out[i].ByTier[tier.Name()] = 0
		}
		index[tag.ID] = i
		ids[i] = tag.ID
	}
	if len(tags) == 0 {
		return out, cut, nil
	}

	// The queue's own rows, in each state, so a release's counts are the
	// lists the queue gives for its builds.
	var rows []struct {
		BranchOrTagID int64  `bun:"branch_or_tag_id"`
		Occurrence    string `bun:"occurrence_identity"`
		Stands        State  `bun:"stands"`
		Tier          int    `bun:"tier"`
		Newest        int64  `bun:"newest"`
	}
	if err := db.NewSelect().TableExpr(`(?) AS "l"`, codeFindingFindings(db, subject, scope, visible, notFixed).Apply(scope.stood(db))).
		ColumnExpr(`"l"."branch_or_tag_id", "l"."occurrence_identity", "l"."stands", MAX("l"."tier") AS "tier"`).
		ColumnExpr(`MAX("l"."id") AS "newest"`).
		Where(`"l"."branch_or_tag_id" IN (?)`, bun.List(ids)).
		GroupExpr(`"l"."branch_or_tag_id", "l"."occurrence_identity", "l"."stands"`).
		Scan(ctx, &rows); err != nil {
		return nil, false, fmt.Errorf("count the code findings of each release of product %d: %w", scope.ProductID, err)
	}
	type held struct {
		tier   int
		states map[State]bool
		newest int64
	}
	per := make([]map[string]*held, len(out))
	for i := range per {
		per[i] = map[string]*held{}
	}
	for _, row := range rows {
		i := index[row.BranchOrTagID]
		one := per[i][row.Occurrence]
		if one == nil {
			one = &held{states: map[State]bool{}}
			per[i][row.Occurrence] = one
		}
		one.tier = max(one.tier, row.Tier)
		one.states[row.Stands] = true
		one.newest = max(one.newest, row.Newest)
	}
	for i, occurrences := range per {
		for occurrence, one := range occurrences {
			if told {
				t := ReleaseTold{Occurrence: occurrence, Tier: weakness.Tier(one.tier).Name(), Finding: one.newest}
				for _, state := range States() {
					if one.states[state] {
						t.States = append(t.States, state)
					}
				}
				out[i].Told = append(out[i].Told, t)
			}
			out[i].NotFixed++
			out[i].ByTier[weakness.Tier(one.tier).Name()]++
			if one.states[Open] {
				out[i].Open++
			}
			if one.states[Dismissed] {
				out[i].Dismissed++
			}
			if one.states[NotSecurity] {
				out[i].NotSecurity++
			}
			if one.states[NoLongerDetected] {
				out[i].NoLongerDetected++
			}
		}
	}
	return out, cut, nil
}
