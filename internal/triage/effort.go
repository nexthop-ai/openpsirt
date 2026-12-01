// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triage

import (
	"context"
	"fmt"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
)

// Spent is what the work went into, for one component in one product.
//
// The destination of the effort, not the amount of it. Every other figure here
// counts the backlog — what is open, what is overdue, how long things wait.
// None of them answers the question a manager asks at a planning meeting:
// what did the last quarter actually go into. Read from the record, because
// the record is where the acts are: a decision argued is a piece of work
// somebody did, whatever it concluded.
type Spent struct {
	Product     string `bun:"product"`
	ProductName string `bun:"product_name"`
	Component   string `bun:"component"`
	// Decisions is how many arguments were made — the unit a person works in,
	// one act however many rows it wrote — and Occurrences how many occurrences
	// those reached. The pair is the point: ten decisions over ten occurrences and
	// one decision over a thousand are different afternoons.
	Decisions   int `bun:"claims"`
	Occurrences int `bun:"decisions"`
	// People is how many different people argued about it. One person's
	// component and a whole team's are different situations, and a list
	// carrying only the volume hides which it is.
	People int `bun:"people"`
	// Promised, Dismissed and Deferred are what came out of those decisions,
	// counted as decisions for the same reason: what a component's time went
	// into is as much the shape of the answers as the volume of them. Forty
	// arguments that produced forty dismissals and forty that produced forty
	// upgrades are different quarters.
	Promised  int `bun:"promised"`
	Dismissed int `bun:"dismissed"`
	Deferred  int `bun:"deferred"`
	// Total is how many rows the question has before the limit, carried on
	// every row by the statement that reads the page.
	Total int `bun:"total"`
}

// Effort is what the work went into over a period, worst first.
//
// Counted over the decisions rather than over the rows they wrote, for the
// reason the review queue is: a decision is one person's act, and counting its
// rows measures how far a component fans out through an image rather than
// anybody's afternoon.
func (s *Store) Effort(ctx context.Context, subject access.Subject, only Measuring,
	since, until time.Time, limit, offset int) ([]Spent, int, error) {

	// Not merely empty: "here is nothing" and "you cannot ask" are different
	// statements, and this is the second.
	if subject.Kind != access.Person {
		return nil, 0, access.Denied("read where the work went")
	}
	if until.IsZero() {
		until = s.now().UTC()
	}
	// An absent start is the beginning, which is what a period's zero side
	// means: a default substituted here is a figure over a window nobody
	// asked for, under a response saying the period ran from the beginning.
	limit = database.AList.Of(limit)

	// The joins, the narrowing and the grouping on their own, so the page and
	// the count ask the same question.
	// The findings a component name is read off are the ones in the
	// decision's own product that this reader may read: an occurrence is a pair of
	// names with no product in it, so it matches the same pair in every
	// product, and a name read off a finding the reader may not read is the
	// disclosure.
	readableHere, readableArgs := readableFindingsOn(subject, "pf", `"de"."product_id"`)
	if readableHere == "" {
		readableHere = "1 = 1"
	}
	kinds, onArgs := kindsOf(kind.Statistics, "pf")
	onArgs = append(onArgs, readableArgs...)
	grouped := func() *bun.SelectQuery {
		// Narrowed outside the table of decision occurrences, as the measures
		// are, because the conditions are shared.
		q := finding.FromDecisionOccurrences(s.db.NewSelect(), func(de *bun.SelectQuery) *bun.SelectQuery { return de }).
			Join(`JOIN "product" AS "p" ON "p"."id" = "de"."product_id"`).
			// The argument, which is where an outcome lives.
			Join(`JOIN "decision" AS "cl" ON "cl"."id" = "de"."decision_id"`).
			// The decision's subject, reached through the findings at the
			// occurrence — the same correlation the record's own component filter
			// makes. A decision about something since removed matches nothing and
			// keeps its row, which is what a report about where the time went has
			// to keep.
			//
			// Joined rather than asked as a subquery in the select list. The
			// same expression in the list and in the grouping is refused outright
			// by MySQL and MariaDB under ONLY_FULL_GROUP_BY, because it reads
			// columns the grouping does not carry.
			//
			// An occurrence sits in as many builds as hold it, so this multiplies the
			// rows. Every figure below counts distinct identifiers for that
			// reason: what is being counted is acts, and an act is one row of the
			// decision_occurrence table however many builds share the occurrence it names.
			Join(`LEFT JOIN "finding" AS "pf" ON `+finding.DecidedOccurrenceOf("pf")+`
			AND "pf"."build_id" IN (SELECT "et"."id" FROM "build" AS "et"
				JOIN "branch_or_tag" AS "es" ON "es"."id" = "et"."branch_or_tag_id"
				WHERE "es"."product_id" = "de"."product_id")
			AND `+kinds+` AND `+readableHere, onArgs...).
			Join(`LEFT JOIN "component" AS "pc" ON "pc"."id" = "pf"."component_id"`).
			Where(`"de"."proposed_at" < ?`, until).
			GroupExpr(`"de"."product_id", COALESCE("pc"."name", '')`)
		return only.narrow(readableBy(from(q, `"de"."proposed_at"`, since), subject, "de"))
	}

	var rows []Spent
	q := grouped().
		ColumnExpr(`MIN("p"."name") AS "product"`).
		ColumnExpr(`MIN(`+catalog.ShownExpr("p")+`) AS "product_name"`).
		ColumnExpr(`COALESCE("pc"."name", '') AS "component"`).
		ColumnExpr(`COUNT(DISTINCT "de"."decision_id") AS "claims"`).
		ColumnExpr(`COUNT(DISTINCT "de"."id") AS "decisions"`).
		ColumnExpr(`COUNT(DISTINCT "de"."proposed_by") AS "people"`).
		// The upgrades that came out of them, each counted as decisions: the
		// outcome is the decision's, and counting its rows would weigh a decision
		// by how far its component happens to fan out.
		ColumnExpr(`COUNT(DISTINCT CASE WHEN "cl"."outcome" IN (?) THEN "de"."decision_id" END)`+
			` AS "promised"`, bun.List([]Outcome{UpgradeNeeded, PatchNeeded})).
		ColumnExpr(`COUNT(DISTINCT CASE WHEN "cl"."outcome" IN (?) THEN "de"."decision_id" END)`+
			` AS "dismissed"`, bun.List(OutcomesDismissing())).
		ColumnExpr(`COUNT(DISTINCT CASE WHEN "cl"."outcome" = ? THEN "de"."decision_id" END)`+
			` AS "deferred"`, Deferred).
		// How many rows the question has, counted over the grouped result
		// and before the limit. A total taken off the page reads a list cut
		// at the limit as complete.
		ColumnExpr(`COUNT(*) OVER () AS "total"`).
		// Ended on the group's own key, so the order is total: one component
		// in two products with equal counts ties on everything before it, and
		// an order that ties lets an engine's top-N sort repeat one row and
		// skip the other across pages.
		OrderExpr(`"claims" DESC, "decisions" DESC, "component", "de"."product_id"`).
		Limit(int64(limit)).Offset(int64(offset))
	if err := q.Scan(ctx, &rows); err != nil {
		return nil, 0, fmt.Errorf("read where the work went: %w", err)
	}
	if len(rows) > 0 {
		return rows, rows[0].Total, nil
	}
	if offset == 0 {
		return rows, 0, nil
	}
	// A page past the end carries no row to read the count off.
	total, err := s.db.NewSelect().
		TableExpr(`(?) AS "grouped"`, grouped().ColumnExpr(`"de"."product_id"`)).
		Count(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("count where the work went: %w", err)
	}
	return rows, int(total), nil
}
