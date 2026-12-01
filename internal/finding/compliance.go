// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/rating"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// Rate is how much of one severity's work met its deadline.
//
// Three numbers rather than two, and the third is the whole point. A rate that
// counts an approved deferral as a failure punishes the deliberate act the
// deferral mechanism exists to make possible, and within a quarter people stop
// deferring and start letting things run late silently. So a deferral is its
// own column: not a success, not a failure, and visible.
type Rate struct {
	Severity string
	// Closed is how many closed with a deadline to be judged against, Met how
	// many closed before it, and Late how many did not.
	Closed int
	Met    int
	Late   int
	// Deferred is how many of the ones still open carry a standing deferral,
	// which is somebody having moved the date deliberately rather than having
	// missed it.
	Deferred int
	// Overdue is how many are still open, past their deadline, with no
	// deferral standing — plainly late, which is the number the rate is
	// usually being asked about.
	Overdue int
	// Open is what Deferred and Overdue are a share of. Without it the two
	// were numerators with no denominator, so "eleven overdue" could not be
	// read as a proportion of anything — which is what a rate is.
	Open int
}

// Compliance is what proportion of the work met its deadline, by severity.
//
// Arithmetic rather than storage. A closed row keeps the deadline it
// carried, and only *open* rows lose one at end-of-life or below the line — so
// everything this needs is already there, and nothing is precomputed.
// The period bounds what closed in it; what is open is always now. A rate
// asked for last year says how much of the work finished then met its date.
// The open half is a statement about the present whatever period was asked
// for, because reconstructing what stood open on a date gone by is the
// reconstruction the register refuses — deadlines are recomputed when the
// policy moves and dropped below the minimum severity and past end of life, so a deadline
// "as of" a past date is not recoverable.
func (s *Store) Compliance(ctx context.Context, subject access.Subject,
	scope Scope, since, until time.Time) ([]Rate, error) {

	// A product is required, for the reason every list here requires one: an
	// occurrence identity carries no product, so a decision correlated without
	// one would reach decisions made in every product in the deployment.
	productID, visible, buildIDs, err := s.inScope(ctx, subject, scope, &Filter{})
	if err != nil {
		return nil, err
	}
	if len(buildIDs) == 0 {
		return nil, nil
	}

	now := s.now().UTC()
	var rows []struct {
		Severity string `bun:"band"`
		Closed   int    `bun:"closed"`
		Met      int    `bun:"met"`
		Deferred int    `bun:"deferred"`
		Overdue  int    `bun:"overdue"`
		Open     int    `bun:"still_open"`
	}
	// The period, as the two halves of a condition on when a row closed. An
	// unbounded side is left out rather than bound to a moment that stands
	// for forever, so a rate asked for nothing in particular is the rate over
	// everything held.
	// Nil rather than empty while nothing bounds it: the query builder warns
	// about arguments handed to a fragment with no placeholder.
	within, bounds := "", []any(nil)
	if !since.IsZero() {
		within, bounds = ` AND "f"."closed_at" >= ?`, append(bounds, since)
	}
	if !until.IsZero() {
		within, bounds = within+` AND "f"."closed_at" < ?`, append(bounds, until)
	}
	kinds, kindArgs := kind.Statistics.Where(`"f"."kind"`)
	// counted is the findings the rate is about, as conditions on finding AS
	// f. A finding that was never present, or one a supplier stated is not
	// affected, met or missed nothing: its deadline was set while it was
	// believed to be work, and closing it says it never was.
	counted := func(q *bun.SelectQuery) *bun.SelectQuery {
		return q.
			Where(kinds, kindArgs...).
			Where(`"f"."visibility" IN (?)`, bun.List(visible)).
			Where(`COALESCE("f"."closed_because", '') NOT IN (?)`, bun.List(MetNothing()))
	}
	// Grouped to the unit every other screen counts in — one issue at one
	// component — rather than to the row. Counted per row, a kernel flaw at
	// forty-five occurrences was forty-five late things and one late thing on the
	// findings list beside it, and the two numbers carry the same name. The
	// rate is a claim about how much work met its deadline, and the unit of
	// work is what somebody decides about.
	//
	// Grouped on the finding's own columns before the issue and its rating are
	// joined, because a rating is one per issue in a product, so the band is
	// the issue's and the groups are the same. Only rows a figure reads are
	// read: every open one, and a closed one only where it carried a deadline
	// and closed in the period. A closed row with no deadline or outside the
	// period adds nothing to any figure, and is most of a long history.
	occurrences := counted(s.db.NewSelect().TableExpr(`"finding" AS "f"`)).
		ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`"f"."component_id" AS "component_id"`).
		ColumnExpr(`MAX(CASE WHEN "f"."closed_at" IS NOT NULL THEN 1 ELSE 0 END) AS "judged"`).
		ColumnExpr(`MAX(CASE WHEN "f"."closed_at" > "f"."due_at" THEN 1 ELSE 0 END) AS "late"`).
		ColumnExpr(`SUM(CASE WHEN "f"."closed_at" IS NULL THEN 1 ELSE 0 END) AS "still_open"`).
		ColumnExpr(`SUM(CASE WHEN "f"."closed_at" IS NULL AND "f"."due_at" < ? THEN 1 ELSE 0 END) AS "past_due"`, now).
		Where(`"f"."build_id" IN (?)`, bun.List(buildIDs)).
		Where(`("f"."closed_at" IS NULL OR ("f"."due_at" IS NOT NULL`+within+`))`, bounds...).
		GroupExpr(`"f"."vulnerability_id", "f"."component_id"`)

	// The open findings a standing deferral covers, once each however many
	// cover one. It is the test that takes a finding off the clock, narrowed to
	// a deferral: one past its date, or keyed on versions the occurrence no
	// longer holds, stands for nothing.
	//
	// Built from the decision side and joined on the finding, so the question
	// is asked of the deferrals once rather than of every open occurrence in
	// turn: asked per occurrence it is 1.77 million lookups on a production
	// deployment (design-docs/analytics-measurements.md § Deadline compliance). The
	// decision occurrence is outermost through CROSS JOIN ... WHERE, because
	// SQLite left to choose starts from every open finding.
	//
	// Correlated by product as well as by occurrence, because an occurrence
	// identity carries none — without it a deferral made in another product
	// that ships the same component would answer here.
	deferral, deferralArgs := standingDeferral(now)
	deferred := s.db.NewSelect().
		TableExpr(`"decision_occurrence" AS "de"`).
		Join(DecisionOccurrenceIssue).
		Join(`JOIN "decision" AS "cl" ON "cl"."id" = "de"."decision_id"`).
		Join(`CROSS JOIN "finding" AS "f2"`).
		Where(DecisionOccurrenceOf("f2")).
		Join(`JOIN "component" AS "c" ON "c"."id" = "f2"."component_id"`).
		Join(`LEFT JOIN "component" AS "uc" ON "uc"."id" = "f2"."consumer_id"`).
		ColumnExpr(`"f2"."id" AS "finding_id"`).
		Where(`"de"."product_id" = ?`, productID).
		Where(deferral, deferralArgs...).
		Where(`"f2"."closed_at" IS NULL`).
		Where(`"f2"."build_id" IN (?)`, bun.List(buildIDs)).
		GroupExpr(`"f2"."id"`)
	covering := counted(s.db.NewSelect().
		TableExpr(`(?) AS "deferrals"`, deferred).
		Join(`JOIN "finding" AS "f" ON "f"."id" = "deferrals"."finding_id"`)).
		ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`"f"."component_id" AS "component_id"`).
		ColumnExpr(`COUNT(*) AS "covered"`).
		ColumnExpr(`SUM(CASE WHEN "f"."due_at" < ? THEN 1 ELSE 0 END) AS "past_due"`, now).
		GroupExpr(`"f"."vulnerability_id", "f"."component_id"`)

	// Each of the four, read about a group rather than about a row.
	// Closed when no occurrence is still open and at least one of them carried a
	// deadline to be judged against; met when none of those was late;
	// deferred when every open occurrence is covered by one, because a deferral
	// over some of a group leaves the rest running; overdue when anything
	// open is past its date and not covered.
	err = s.db.NewSelect().
		TableExpr(`(?) AS "grouped"`, occurrences).
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "grouped"."vulnerability_id"`).
		Join(rating.Here, productID).
		Join(`LEFT JOIN (?) AS "covering" ON "covering"."vulnerability_id" = "grouped"."vulnerability_id"`+
			` AND "covering"."component_id" = "grouped"."component_id"`, covering).
		ColumnExpr(rating.BandExpr+` AS "band"`).
		ColumnExpr(`SUM(CASE WHEN "grouped"."still_open" = 0 AND "grouped"."judged" > 0 `+
			`THEN 1 ELSE 0 END) AS "closed"`).
		ColumnExpr(`SUM(CASE WHEN "grouped"."still_open" = 0 AND "grouped"."judged" > 0 `+
			`AND "grouped"."late" = 0 THEN 1 ELSE 0 END) AS "met"`).
		ColumnExpr(`SUM(CASE WHEN "grouped"."still_open" > 0 `+
			`AND COALESCE("covering"."covered", 0) = "grouped"."still_open" THEN 1 ELSE 0 END) AS "deferred"`).
		ColumnExpr(`SUM(CASE WHEN "grouped"."past_due" > COALESCE("covering"."past_due", 0) `+
			`THEN 1 ELSE 0 END) AS "overdue"`).
		ColumnExpr(`SUM(CASE WHEN "grouped"."still_open" > 0 THEN 1 ELSE 0 END) AS "still_open"`).
		GroupExpr(rating.BandExpr).
		Scan(ctx, &rows)
	if err != nil {
		return nil, fmt.Errorf("read how much met its deadline: %w", err)
	}

	// In the order the words rank, worst first, and every band present even
	// where it is empty: a rate table with rows missing reads as a rate table
	// that has been narrowed.
	by := map[string]Rate{}
	for _, row := range rows {
		by[row.Severity] = Rate{
			Severity: row.Severity, Closed: row.Closed, Met: row.Met,
			Late: row.Closed - row.Met, Deferred: row.Deferred, Overdue: row.Overdue,
			Open: row.Open,
		}
	}
	out := make([]Rate, 0, len(ranked))
	for i := len(ranked) - 1; i >= 0; i-- {
		word := ranked[i]
		one, held := by[word]
		if !held {
			one = Rate{Severity: word}
		}
		out = append(out, one)
	}
	return out, nil
}

// Since is a moment a filter compares against, or none where nothing was
// asked. Here rather than in the interface so that "a date" means one thing.
func Since(at string) (*time.Time, error) {
	if at == "" {
		return nil, nil
	}
	when, err := time.Parse(time.DateOnly, at)
	if err != nil {
		return nil, refusal.Errorf("%q is not a date, written as 2026-03-31", at)
	}
	return &when, nil
}
