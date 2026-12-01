// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"strings"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
)

// The decision state of a group, counted per occurrence.
//
// Four counts over our decision occurrences in one product, at each
// occurrence and at the versions that occurrence holds now. An occurrence
// with two decisions is one occurrence, and the number of occurrences is
// exactly what the state words compare against, so a count never joins the
// decision occurrences straight into the rows it counts.
//
// Two shapes ask it, and the conditions are the same in both:
//
//   - decidedAs, a correlated EXISTS per occurrence, for a page of groups,
//     which reads a few hundred occurrences.
//   - decisionsAtOccurrences, one row per decided occurrence built once from
//     the decision side and joined on the finding, for a count over every
//     open occurrence in a product. The match from a decision occurrence to
//     the findings it covers is decisionsOutward, which the state filter's
//     table is built on too.
//
// The EXISTS runs once per occurrence it is asked of, which is nothing on a
// page and 367,000 probes for a product's totals: 2.1 s a statement on
// PostgreSQL, against 0.2 s for the joined table, which starts from the
// decision occurrences rather than from the findings.
//
// Written once, because spelled again at every site the conditions drift: a
// row requiring a live key for "waiting" where the filter does not puts a
// decision proposed and then withdrawn in the filter's waiting bucket, with no
// state word on the row that comes back.

// decisionState is one of those counts: the column it lands in, the condition
// that recognizes it, and the words that condition binds.
//
// Carried together so a caller cannot take the fragment and leave the value
// behind, which is the same reason Filter.product answers with both.
type decisionState struct {
	alias     string
	condition string
	args      []any
}

// The four states a row is counted in. Lapsed is counted whether or not the
// decision still stands, because a lapse is what happened to it; the other three
// require the live key, because a decision that no longer stands is not waiting,
// is not agreed, and is not with its author.
//
// Waiting is a proposal that needs a second person. A proposal that needs
// nobody is in force, and counts with the agreed ones.
var (
	decisionWaiting = decisionState{"waiting_here",
		` AND "de"."state" = ? AND "de"."needs_approval" = ? AND "de"."live_key" IS NOT NULL`,
		[]any{StateProposed, true}}
	decisionApproved = func() decisionState {
		inForce, args := InForce()
		return decisionState{"approved_here", " AND " + inForce + ` AND "de"."live_key" IS NOT NULL`, args}
	}()
	decisionLapsed = decisionState{"lapsed_here",
		` AND "de"."state" = ?`, []any{StateLapsed}}
	decisionSentBack = decisionState{"sent_back_here",
		` AND "de"."state" = ? AND "de"."live_key" IS NOT NULL AND "de"."sent_back_at" IS NOT NULL`,
		[]any{StateProposed}}
)

// decisionCounts appends one column per state to q.
//
// The product is the only thing that differs between callers — a bound number
// inside one product, and the row's own column across them — so it arrives the
// way Filter.product answers it, as a fragment with the arguments it needs.
func decisionCounts(q *bun.SelectQuery, product string, args []any, states ...decisionState) *bun.SelectQuery {
	for _, state := range states {
		bound := append(append([]any{}, args...), state.args...)
		q = q.ColumnExpr(decidedAs(product, state), bound...)
	}
	return q
}

// standsAs is the same question asked of one occurrence rather than counted
// over a group: does a decision in this state cover this finding.
//
// The row's count and the filter that selects on it have to be the same
// question, and the sent-back filter had written its own — without the
// product and without the version match — so it matched a decision sent back in
// another product, or one keyed on a version the occurrence no longer holds, and
// returned groups whose own sent-back count was zero.
func standsAs(product string, state decisionState) string {
	// The finding is joined again inside rather than read from the outer
	// query, because the versions the match is keyed on hang off the
	// component and the consumer, and the statements this narrows have joined
	// neither. Every join here is the subquery's own and the only thing read
	// from outside it is the row's identifier, which is the shape the state
	// filter's derived table already uses on all four engines.
	return `EXISTS (SELECT 1 FROM "finding" AS "f2"
			JOIN "component" AS "c" ON "c"."id" = "f2"."component_id"
			LEFT JOIN "component" AS "uc" ON "uc"."id" = "f2"."consumer_id"
			JOIN (` + DecisionOccurrences + `) ON ` + DecisionOccurrenceOf("f2") + `
			JOIN "decision" AS "cl" ON "cl"."id" = "de"."decision_id"
			WHERE "f2"."id" = "f"."id"
			  AND "de"."product_id" = ` + product + `
			  AND ` + coversHere + state.condition + `)`
}

// decidedAs is the one spelling of the count, for the states above and for
// the one question HowItStands asks that none of them covers.
//
// The alias is quoted here rather than carried already quoted, because a name
// assembled from two literals is the one shape the gate over invented names
// cannot see — it reads string literals, and there is no literal holding this
// name. Quoting it at the joint is what puts it back inside a rule something
// checks.
func decidedAs(product string, state decisionState) string {
	return `SUM(CASE WHEN EXISTS (SELECT 1 FROM ` + DecisionOccurrences + `
			JOIN "decision" AS "cl" ON "cl"."id" = "de"."decision_id"
			WHERE ` + DecisionOccurrenceAt(product) + `
			  AND ` + coversHere + state.condition + `) THEN 1 ELSE 0 END) AS "` + state.alias + `"`
}

// decisionsAtOccurrences is one row per open finding in a product that a
// decision of ours there covers, with a column per state saying whether one of
// the decision occurrences covering it is in that state. Joined to a query
// over finding AS f as `LEFT JOIN (?) AS "dd" ON dd.finding_id = f.id` and
// read through occurrencesDecided.
//
// Built on decisionsOutward, the table the state filter is built on. The
// findings it reaches are not held to the product's builds: the decision
// occurrence is, and the join on the finding's identifier drops an occurrence
// in another product that shares the issue and the occurrence identity.
// Holding them as well was measured slower, 1.5 s against 1.1 s with 133,000
// decision occurrences on PostgreSQL.
func decisionsAtOccurrences(q *bun.SelectQuery, productID int64, states ...decisionState) *bun.SelectQuery {
	decided := decisionsOutward(q, keyedDecisions(q).Where(`"dk"."product_id" = ?`, productID))
	for _, state := range states {
		decided = decided.ColumnExpr(`MAX(CASE WHEN `+strings.TrimPrefix(state.condition, " AND ")+
			` THEN 1 ELSE 0 END) AS "`+state.alias+`"`, state.args...)
	}
	return decided
}

// decisionsOutward is every open finding a decision covers, one row per
// finding, reached from the decision side: the decision occurrences keyed
// gives, matched to a finding by issue and occurrence identity, held to the
// versions the occurrence holds now. Callers add a column per thing they ask
// of the decision occurrences, and say which products they belong to in
// keyed.
//
// The one spelling of how a decision reaches the occurrences it covers, shared
// by the overview's counts and the state filter, so a change to the match is
// made once and reaches both.
//
// The decision occurrence is outermost through CROSS JOIN ... WHERE. It is an
// inner join on every engine, and on SQLite it also fixes the order: left to
// choose, SQLite starts from every open finding and reads every decision
// occurrence of its product once per row.
func decisionsOutward(q, keyed *bun.SelectQuery) *bun.SelectQuery {
	kinds, kindArgs := kind.Triage.Where(`"f2"."kind"`)
	return decisionsOver(q, keyed, `"finding" AS "f2"`, true).
		ColumnExpr(`"f2"."id" AS "finding_id"`).
		Where(kinds, kindArgs...).
		GroupExpr(`"f2"."id"`)
}

// decisionsOver is every decision occurrence of keyed reaching a finding read
// from source as "f2", one row per decision occurrence and finding: the
// finding table itself, or a population of findings that already carries its
// own conditions, with the identifier, the issue, the occurrence identity, the
// component and the consumer under their own names. The caller groups it.
//
// open keeps the findings still open, and source then carries "closed_at".
// It is stated ahead of the versions a decision occurrence covers, because
// MySQL tests a merged statement's conditions in the order written, outer ones
// first: a decision occurrence at a kernel's identity finds its issue in every
// build, open and closed, and with the versions compared first each of those
// rows is looked up twice in the component table to be discarded, 8.0 s
// against 3.7 s for the undecided list across products with 4,500 decision
// occurrences and 308 findings at each, measured with one closing time shared
// by every copied finding.
func decisionsOver(q, keyed *bun.SelectQuery, source string, open bool, args ...any) *bun.SelectQuery {
	over := q.NewSelect().
		TableExpr(`(?) AS "de"`, keyed).
		Join(`CROSS JOIN `+source, args...).
		Where(decidedOccurrenceIn(`"de"."issue_id"`, `"de"."occurrence_identity"`, "f2"))
	if open {
		over = over.Where(`"f2"."closed_at" IS NULL`)
	}
	return over.Where(coversAsked)
}

// keyedDecisions is the decision occurrences decisionsOver reads, under the
// alias "dk", with the issue each is read as and its decision's outcome as
// columns of its own: "issue_id" and "outcome". Callers narrow it on "dk",
// "dkv" (the issue it was filed under) and "dkc" (its decision), and join it
// as "de".
//
// One table holding both keys a finding is matched on, so the match is a
// lookup on the finding's index over occurrence identity and issue, or a hash
// over both, whichever order a planner picks. Joined as a decision occurrence
// beside the issue it was filed under, the issue is another table's column,
// and PostgreSQL can read the findings at an occurrence identity before that
// table is joined: a kernel's identity holds every issue in every build, open
// and closed, so each decision occurrence at it reads all of them to keep
// none. Distinct, because a table the planner can flatten into the statement
// is the same two tables again, and every engine keeps a distinct one apart.
// A decision occurrence that differs from another in nothing read here is the
// same answer twice, and every reader asks whether any covers an occurrence.
func keyedDecisions(q *bun.SelectQuery) *bun.SelectQuery {
	return keyedOccurrences(q).
		Join(`JOIN "decision" AS "dkc" ON "dkc"."id" = "dk"."decision_id"`).
		ColumnExpr(`"dk"."state", "dk"."needs_approval", "dk"."sent_back_at", "dk"."live_key"`).
		ColumnExpr(`"dk"."component_upstream_version", "dk"."consumer_upstream_version"`).
		ColumnExpr(`"dkc"."outcome" AS "outcome"`)
}

// keyedOccurrences is keyedDecisions reduced to what places a decision
// occurrence: its product, its occurrence identity and the issue it is read
// as. Callers narrowing it to the decision occurrences in force add no
// column, so an occurrence under two decisions is one row.
func keyedOccurrences(q *bun.SelectQuery) *bun.SelectQuery {
	return q.NewSelect().Distinct().
		TableExpr(`"decision_occurrence" AS "dk"`).
		Join(`JOIN "vulnerability" AS "dkv" ON "dkv"."id" = "dk"."vulnerability_id"`).
		ColumnExpr(`"dk"."product_id", "dk"."occurrence_identity", "dkv"."issue_id" AS "issue_id"`)
}

// FromDecisionOccurrences starts q from KeyedDecisionOccurrences, as the
// table "de".
func FromDecisionOccurrences(q *bun.SelectQuery, keep func(*bun.SelectQuery) *bun.SelectQuery) *bun.SelectQuery {
	return q.TableExpr(`(?) AS "de"`, KeyedDecisionOccurrences(q, keep))
}

// KeyedDecisionOccurrences is the decision occurrences keep holds, as one
// table with every column of a decision occurrence and "issue_id", the issue
// each is read as. keep narrows them under the alias "de", with the issue each
// was filed under as "dv". A statement names the table "de" and matches a
// finding to it through DecidedOccurrenceOf.
//
// The table keyedDecisions is, for a statement that reads a decision
// occurrence's own columns: one table holding both keys a finding is matched
// on, distinct so no engine flattens it back into two. Every column is
// selected, the identifier among them, so no decision occurrence is folded
// into another.
func KeyedDecisionOccurrences(q *bun.SelectQuery, keep func(*bun.SelectQuery) *bun.SelectQuery) *bun.SelectQuery {
	return keep(q.NewSelect().Distinct().
		TableExpr(`"decision_occurrence" AS "de"`).
		Join(DecisionOccurrenceIssue).
		ColumnExpr(`"de".*`).
		ColumnExpr(`"dv"."issue_id" AS "issue_id"`))
}

// DecidedOccurrenceOf is the issue and the occurrence of a decision
// occurrence read through FromDecisionOccurrences being the finding's, under
// the alias finding.
func DecidedOccurrenceOf(finding string) string {
	return decidedOccurrenceIn(`"de"."issue_id"`, `"de"."occurrence_identity"`, finding)
}

// coversAsked is coversHere over the table keyedDecisions gives, with each
// version compared inside an EXISTS on the component's key, rather than read
// from a component joined beside the match.
//
// A planner estimates the match between a decision occurrence and a finding as
// the product of two equalities that are not independent, and where the
// findings are narrowed to the decided issues PostgreSQL estimates it at one
// row. Against that estimate a scan of a small component table costs the same
// as a lookup by key, so a joined component is scanned whole once per decided
// occurrence: 1,570,516 rows read and discarded for 4,081 decided occurrences,
// 290 ms of a 433 ms list with 3,673 decision occurrences and 737 components.
// An EXISTS has no join order. PostgreSQL asks it through the component's key
// where it expects few decided occurrences, and hashes the components once
// where it expects many and they fit in memory; the other engines look the
// component up by its key.
//
// The comparisons are KeyMatches' own, moved inside the EXISTS. An occurrence
// with no consumer holds the empty version, which is what ConsumerUpstreamExpr
// makes of a consumer that is not there, so it is compared as such rather than
// looked up.
var coversAsked = func() string {
	component, consumer := componentMatches, consumerMatches
	covers := strings.NewReplacer(
		component, `EXISTS (SELECT 1 FROM "component" AS "c"
			WHERE "c"."id" = "f2"."component_id" AND `+component+`)`,
		consumer, `(("f2"."consumer_id" IS NULL AND COALESCE("de"."consumer_upstream_version", '') = '')
			OR EXISTS (SELECT 1 FROM "component" AS "uc"
			WHERE "uc"."id" = "f2"."consumer_id" AND `+consumer+`))`,
		`"cl"."outcome"`, `"de"."outcome"`,
	).Replace(coversHere)
	if strings.Count(covers, "EXISTS") != 2 || strings.Contains(covers, `"cl".`) {
		panic("finding: KeyMatches no longer compares the versions coversAsked moves")
	}
	return covers
}()

// occurrencesDecided is how many of a group's occurrences
// decisionsAtOccurrences marks in one state, under the state's own alias. An
// occurrence no decision covers has no row
// in the joined table and counts as none.
func occurrencesDecided(state decisionState) string {
	return `SUM(COALESCE("dd"."` + state.alias + `", 0)) AS "` + state.alias + `"`
}
