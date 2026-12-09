// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"strings"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// onlyReadable narrows a query to what one person may read: the products they
// hold anything on, and within those, the visibilities they read in each.
//
// Both halves, together. The visibility half is written per product and
// admits nothing in a product the asker holds nothing on; the product half
// states that bound outright.
//
// The product half is not always this one, which is why the visibility half
// is callable on its own. A query that has already pinned a single product —
// a build's readiness, one product's releases — has narrowed further than this
// would, and applying a set membership over it would be a second clause saying
// less. Those call inOneProduct, which is the same pairing stated for the case
// where the query brought its own first half. Nothing calls the visibility
// half bare: that is the thing to check when reading one of these, and it is
// the reason the two names exist rather than one function and a comment.
func onlyReadable(q *bun.SelectQuery, subject access.Subject, products []int64, all bool) *bun.SelectQuery {
	if !all {
		q = q.Where(`"st"."product_id" IN (?)`, bun.List(products))
	}
	return onlyVisible(q, subject, products, all)
}

// inOneProduct narrows to what may be read inside a product the query has
// already pinned itself to.
//
// The pairing onlyReadable makes, for a query whose first half is an equality
// rather than a set: it says out loud that the product half has been done,
// which a bare call to the visibility half does not.
func inOneProduct(q *bun.SelectQuery, subject access.Subject, productID int64,
	all bool) *bun.SelectQuery {

	return onlyVisible(q, subject, []int64{productID}, all)
}

// onlyVisible narrows a query to what this subject may read, per product.
//
// Each visibility is its own grant on each product: reading undisclosed
// findings on one product does not make them visible on another, and does not
// make the disclosed ones visible anywhere.
//
// An administrator is not narrowed at all, and the shape makes that easy to
// get backwards: Products() reports "everything" as an empty list with a flag,
// and an empty list rendered as IN (NULL) is never true — so the clause
// collapses to public-only for the one subject who is supposed to see
// everything, and their dashboard, deadline list and trend all under-report
// with nothing saying so.
func onlyVisible(q *bun.SelectQuery, subject access.Subject, products []int64, all bool) *bun.SelectQuery {
	if all {
		return q
	}
	readings := access.Split(products, subject.Reads)
	where, args := access.VisibleWhere(`"st"."product_id"`, `"f"."visibility"`, readings)
	return q.Where(where, args...)
}

// orCarried narrows a query to what this subject may read, or to a disclosed
// row they or a team of theirs hold.
//
// The "what am I dealing with" list alone asks it. An assignment carries a
// disclosed row to whoever holds it, whatever they read: that is what gives a
// bare capability content, and a disclosed finding handed to somebody who
// reads only undisclosed work is theirs to see. An undisclosed row carries no
// further than private reading does. Every other list, count and export
// answers a question about a product, and holding one row in it is not an
// answer to that.
func orCarried(q *bun.SelectQuery, subject access.Subject, products []int64, all bool) *bun.SelectQuery {
	if all {
		return q
	}
	readings := access.Split(products, subject.Reads)
	where, args := access.VisibleWhere(`"st"."product_id"`, `"f"."visibility"`, readings)
	if mine := subject.Mine(); len(mine) > 0 {
		where = "(" + where + ` OR ("f"."assigned_to" IN (?) AND "f"."visibility" = ?))`
		args = append(args, bun.List(mine), access.Public)
	}
	return q.Where(where, args...)
}

// OpenReadable is every open finding a subject may read, as a
// statement over "finding" AS "f", "build" AS "b" and "branch_or_tag" AS "st"
// for a caller that chooses its own columns and grouping. The kinds are the
// ones Statistics reads.
//
// Visibility is applied here, by onlyReadable, so a caller composing a count
// cannot leave it out: a condition it adds only narrows further. It answers
// false, and no statement, for a subject that reads no finding anywhere: a
// non-person, or a person holding nothing, whose product list is empty and
// would render as a membership in nothing.
func (s *Store) OpenReadable(subject access.Subject) (*bun.SelectQuery, bool) {
	products, all := subject.Products()
	if subject.Kind != access.Person || (!all && len(products) == 0) {
		return nil, false
	}
	kinds, kindArgs := kind.Statistics.Where(`"f"."kind"`)
	q := s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		Where(`"f"."closed_at" IS NULL`).
		Where(kinds, kindArgs...).
		Apply(countedHere)
	return onlyReadable(q, subject, products, all), true
}

// OnComponentsNamed is the condition keeping the findings of a statement over
// "finding" AS "f" that are on components of any of these names, at any
// version, or leaving them out: by the name on the component row, or by one a
// build in a product the subject reads stated it under, the meaning a trend's
// and the findings list's component names have. A name ending in `*` chooses
// every name starting with the text before it. The stated names are read
// inside the condition, so the statement it sits in reads nothing before it.
// Each half is one indexed lookup, joined by UNION: an OR across the two
// loses the semijoin. The UNION is read as a derived table, which every engine
// reads once: MySQL 8.4 runs a UNION directly under IN again for each
// finding (design-docs/analytics-measurements.md § Names by their start).
func OnComponentsNamed(db bun.IDB, subject access.Subject, names []string, leave bool) (string, []any) {
	products, all := subject.Products()
	builds := db.NewSelect().TableExpr(`"build" AS "sb"`).ColumnExpr(`"sb"."id"`)
	if !all {
		builds = builds.Join(`JOIN "branch_or_tag" AS "ss" ON "ss"."id" = "sb"."branch_or_tag_id"`).
			Where(`"ss"."product_id" IN (?)`, bun.List(products))
	}
	in := "IN"
	if leave {
		in = "NOT IN"
	}
	held, heldArgs := namesWhere(`"nc"."name_folded"`, names)
	stated, statedArgs := namesWhere(`"nn"."name_folded"`, names)
	args := append(append(heldArgs, builds), statedArgs...)
	return `"f"."component_id" ` + in + ` (SELECT "named"."id" FROM (SELECT "nc"."id" FROM "component" AS "nc"` +
		` WHERE ` + held + ` UNION SELECT "nn"."component_id" FROM "graph_node" AS "nn"` +
		` WHERE "nn"."build_id" IN (?) AND ` + stated + `) AS "named")`, args
}

// namesWhere is the condition on a column of folded names holding one of the
// names somebody typed, or, for a name ending in `*`, starting with the text
// before it. That text is escaped, so a `%`, `_` or `#` in it matches itself
// and the `*` is the one wildcard. The names are never empty.
func namesWhere(column string, names []string) (string, []any) {
	var whole []string
	var either []string
	var args []any
	for _, name := range names {
		folded, start := graph.FoldedStart(name)
		if !start {
			whole = append(whole, folded)
			continue
		}
		either = append(either, column+` LIKE ?`+database.LikeClause)
		args = append(args, database.LikeEscaped(folded)+"%")
	}
	if len(whole) > 0 {
		either = append([]string{column + ` IN (?)`}, either...)
		args = append([]any{bun.List(whole)}, args...)
	}
	return `(` + strings.Join(either, " OR ") + `)`, args
}
