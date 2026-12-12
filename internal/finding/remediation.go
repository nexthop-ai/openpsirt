// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/rating"
)

// Remediation is how fast things are being fixed, and what is aging.
//
// Counted in issues, not in occurrences. One kernel flaw across sixty modules is
// one thing that was fixed, and a mean time to remediate weighted by how far a
// component fans out through an image is a measurement of the dependency graph
// rather than of anybody's work.
type Remediation struct {
	// Fixed and Opened are how many distinct issues closed and opened in the
	// window. Together they say whether the team is keeping pace; separately they
	// are two numbers people quote at each other.
	Fixed  int
	Opened int
	// TimeToFix is the average time an issue closed in this window was open
	// for, by the severity it was rated. Absent where nothing of that rating
	// closed — a zero would read as "fixed instantly".
	TimeToFix map[string]time.Duration
	// FromPublication is the same average measured from each issue's
	// publication date to its last occurrence closing, over the fixed issues
	// with a date. An issue fixed before it was published took no time from
	// publication. Absent where no fixed issue of that rating has a date.
	FromPublication map[string]time.Duration
	// Undated is how many fixed issues of each rating have no publication
	// date and so are in TimeToFix and not in FromPublication. Absent where
	// none.
	Undated map[string]int
	// Aging is what is open now, by how long it has been open. The buckets are
	// the ones people ask in, and the last one is open-ended because "older
	// than ninety days" is the answer that matters and its shape does not.
	Aging []Bucket
}

// Bucket is how many issues have been open for a stretch of time.
type Bucket struct {
	// Label names the stretch, Days is where it starts and Until where it
	// ends, so a caller can order them and ask for the same stretch without
	// parsing the label. Until is zero for the last, which has no end.
	Label string
	Days  int
	Until int
	Open  int
	// BySeverity is the same count cut by how the issues were rated. One
	// number for a bucket says a hundred things are over three months old and
	// not whether any of them matters, which is the question anybody asks
	// next — and a bucket of lows is a different place from a bucket with four
	// criticals in it.
	BySeverity map[string]int
	// Undecided is how many of them nobody has said anything about. The other
	// cut worth having: a hundred old findings that were all argued and
	// dismissed is a tidy record, and a hundred nobody has looked at is a
	// backlog, and the one number cannot tell them apart.
	Undecided int
}

// agingBucket is one stretch what is open is counted into, in days before
// now: from is where it starts and to where it ends, zero for no end.
type agingBucket struct {
	label string
	from  int
	to    int
}

// agingBuckets are the stretches what is open is counted into.
var agingBuckets = []agingBucket{
	{"under a week", 0, 7},
	{"one to four weeks", 7, 28},
	{"one to three months", 28, 90},
	{"over three months", 90, 0},
}

// Stretch is one stretch of days before now that open work is aged into: From
// is where it starts and To where it ends, zero for no end.
type Stretch struct {
	Label    string
	From, To int
}

// AgingStretches are the stretches open work is aged into, so the code
// finding backlog ages in the same stretches as the vulnerability backlog.
func AgingStretches() []Stretch {
	out := make([]Stretch, len(agingBuckets))
	for i, b := range agingBuckets {
		out[i] = Stretch{Label: b.label, From: b.from, To: b.to}
	}
	return out
}

// timed is the condition that a row counts in the remediation figures, with
// its argument: it was open at some point, or it is a check's match on an
// issue with a known date, open from its opening to the replacement. A match
// withdrawn as never exposed counts nowhere, as in what a run opened, and one
// with no known date opens over the widest stretch it could have, so it is in
// no duration figure.
//
// The matches are one uncorrelated set each row is looked up in. Asked of each
// row through correlated EXISTS, PostgreSQL prices each figure past its JIT
// threshold: 1,685 ms against 170 ms at 103,095 findings, most of it
// compiling.
func timed() (string, []any) {
	standing, args := checkStanding("cf")
	return `(` + wasOpen + ` OR "f"."id" IN (SELECT "cf"."id" FROM "scan_run" AS "cr"
		JOIN "finding" AS "cf" ON "cf"."build_id" = "cr"."build_id" AND "cf"."closed_run_id" = "cr"."id"
		JOIN "vulnerability" AS "uv" ON "uv"."id" = "cf"."vulnerability_id"
		JOIN "vulnerability" AS "us" ON "us"."id" = "uv"."issue_id"
		WHERE "cr"."checked_scan_id" IS NOT NULL AND ` + standing + `
		AND NOT (` + undatedAtClosing("cf") + `)))`, args
}

// mostClosingListed is the most issues closing in a scope bound as a list;
// past it, the issues are asked as a subquery. MySQL gives up range access
// for a whole statement once its list of ranges passes the optimizer's
// memory bound, at about 2,000 values, and reads the table.
const mostClosingListed = 1_000

// resolved keeps only what counts as an issue actually going away.
//
// A closure is not a fix unless the issue went with it. A bump that
// carried the issue into the next version closed one row and opened another
// with the same issue in it, and a scanner that silently stopped reporting
// something closed a row and explained nothing. Counting either as a fix
// measures churn and reports it as progress, which is worse than reporting
// nothing: the number moves in the right direction while nothing improves.
//
// `invalid` is not here either, and for a different reason from the other
// two. A record taken back was never a finding, so it is not churn being
// counted as progress — it is nothing at all, and counting it would make the
// fix rate improve every time somebody corrected a filing mistake.
// Bound rather than spliced, and built from Resolving rather than retyped
// beside it: a value in a placeholder is the rule, and a literal here is the
// shape somebody copies to a place where it does matter.
func resolved(q *bun.SelectQuery) *bun.SelectQuery {
	return q.Where(`"f"."closed_because" IN (?)`, bun.List(Resolving()))
}

// Remediation reports how fast issues are being closed and what is aging.
// The period bounds what closed and what opened in it. What is *aging* is a
// statement about now whatever period was asked for: how long something has
// been open is answered by the clock, and reconstructing it as of a date gone
// by is the reconstruction the register refuses for the same reason.
func (s *Store) Remediation(ctx context.Context, subject access.Subject, scope Scope,
	since, until time.Time) (*Remediation, error) {

	// Not merely empty: "here is nothing" and "you cannot ask" are
	// different statements, and this is the second. A person holding
	// nothing is the first, and is answered below.
	if subject.Kind != access.Person {
		return nil, access.Denied("read what remediation is planned")
	}
	products, all := subject.Products()
	if !all && len(products) == 0 {
		return nil, nil
	}
	now := s.now().UTC()
	if until.IsZero() {
		until = now
	}
	// An absent start is the beginning, which is what a zero side of a period
	// means and what the reports beside this one do, so a zero since is left
	// as it is.

	out := &Remediation{TimeToFix: map[string]time.Duration{},
		FromPublication: map[string]time.Duration{}, Undated: map[string]int{}}

	// spans is how long each issue took, averaged per severity band. Averaged
	// over the issue rather than over its rows, because the occurrences are
	// what fans out: an issue counts once, in the window its last occurrence
	// closed by a fix, and only where none of its occurrences is still open. It
	// took from the first of its occurrences to open to the last of them to
	// close.
	//
	// A merge moves every finding to the issue kept and carries the absorbed
	// issue's date where the kept one has none, so a merged issue is timed
	// from the date it holds.
	var spans []struct {
		Rank      int             `bun:"band_rank"`
		Seconds   float64         `bun:"seconds"`
		Published sql.NullFloat64 `bun:"published_seconds"`
		Issues    int             `bun:"issues"`
		Undated   int             `bun:"undated"`
	}
	// The issues with an occurrence closed by a fix in the window, whoever may
	// read it. Every issue counted is among these, so the occurrences of the
	// rest are never read. An occurrence out of the reader's reach can put an
	// issue here, so the window's two ends are checked again on what the reader
	// reads.
	kinds, kindArgs := kind.Statistics.Where(`"f"."kind"`)
	counted, countedArgs := timed()
	closing := s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		ColumnExpr(`"f"."vulnerability_id"`).
		Where(`"f"."closed_at" IS NOT NULL`).
		Where(counted, countedArgs...).
		Where(kinds, kindArgs...).
		Apply(countedHere).
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			if !since.IsZero() {
				q = q.Where(`"f"."closed_at" >= ?`, since)
			}
			return q.Where(`"f"."closed_at" < ?`, until)
		})
	closing = resolved(closing).GroupExpr(`"f"."vulnerability_id"`)
	// A scope narrower than the deployment names its builds, bound as a list:
	// the issues closing there are read build by build. Below 200 builds,
	// MySQL and MariaDB estimate the list by reading the index for each; from
	// 200 to the bound they estimate from sampled statistics, and may pick a
	// worse index, still under the expression join. For one small product
	// among 200, 12 ms on MariaDB where
	// joining the builds on an expression takes 295 ms
	// (design-docs/analytics-measurements.md § Many products).
	inScope := func(q *bun.SelectQuery) *bun.SelectQuery { return q }
	narrowed := false
	if scope.ProductID != nil || scope.BranchOrTagID != nil || scope.VariantID != nil {
		builds, err := s.readableBuilds(ctx, scope, products, all)
		if err != nil {
			return nil, err
		}
		if len(builds) <= database.BatchSize {
			narrowed = true
			inScope = func(q *bun.SelectQuery) *bun.SelectQuery {
				return q.Where(`"f"."build_id" IN (?)`, bun.List(builds))
			}
		}
	}

	closing = inScope(closing)
	closingIn := func(q *bun.SelectQuery) *bun.SelectQuery {
		return q.Where(`"f"."vulnerability_id" IN (?)`, closing)
	}
	if narrowed {
		// Read first and bound as a list: asked as a subquery of each of a
		// small product's occurrences, MySQL looks each one up among every
		// closed occurrence of its issue across the deployment, 176 ms
		// against 13 ms.
		var ids []int64
		if err := closing.Scan(ctx, &ids); err != nil {
			return nil, fmt.Errorf("read the issues closing in scope: %w", err)
		}
		if len(ids) <= mostClosingListed && !s.askClosing {
			// An empty list is written as NULL, which matches nothing.
			closingIn = func(q *bun.SelectQuery) *bun.SelectQuery {
				return q.Where(`"f"."vulnerability_id" IN (?)`, bun.List(ids))
			}
		}
	}

	// One row per issue and product first, because a rating belongs to a
	// product and every narrowing is a condition on an occurrence. Every
	// occurrence of those issues closed by a fix; an issue still open
	// anywhere the reader looks is left out through stillOpen below. An
	// occurrence closed for any other reason is left out: churn carried the
	// issue to an occurrence that is open, and a record taken back was never
	// an occurrence.
	//
	// Over the whole deployment, or past one batch of builds, the build is
	// joined on an expression, so no engine can read the findings build by
	// build through an index: the issues closing in the
	// window are a few thousand, a build's findings a few hundred thousand.
	// InnoDB estimates a build's findings from a sample of index pages, which
	// put 2,017,318 findings in 22 builds at 455 a build; MySQL 8.4 then read
	// every finding of the product through the index and tested each against
	// the issues closing, 147 s against 5.0 s
	// (design-docs/analytics-measurements.md § A twenty-two build estate).
	closed := s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id" + 0`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`"st"."product_id" AS "product_id"`).
		ColumnExpr(`MAX("f"."closed_at") AS "closed_at"`).
		ColumnExpr(`MIN("f"."opened_at") AS "opened_at"`).
		Where(counted, countedArgs...).
		Where(kinds, kindArgs...).
		Apply(countedHere).
		GroupExpr(`"f"."vulnerability_id", "st"."product_id"`)
	closed = closingIn(inScope(scope.Narrow(onlyReadable(resolved(closed), subject, products, all))))

	// An issue open anywhere the reader looks is no fix, so its occurrences
	// are left out before they are grouped. Most issues closing somewhere in a
	// month are open somewhere else: 11,144 issues closed in a month over
	// 8,069,776 findings held 3,278,900 occurrences to group, for 424 fixes.
	// The open occurrences are read through the build, as every list of open
	// work is, and reduced to their issues: PostgreSQL hashes a NOT IN only
	// where it expects the list to fit in working memory, and asked of every
	// open occurrence it searched the list once per row, past 3 minutes.
	stillOpen := s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		ColumnExpr(`"f"."vulnerability_id"`).
		Where(`"f"."closed_at" IS NULL`).
		Where(kinds, kindArgs...).
		Apply(countedHere).
		GroupExpr(`"f"."vulnerability_id"`)
	stillOpen = scope.Narrow(onlyReadable(stillOpen, subject, products, all))
	closed = closed.Where(`"f"."vulnerability_id" NOT IN (?)`, stillOpen)

	// Then one row per issue, in the strictest band any product it closed in
	// gives it, so an issue rated two ways in two products is one fix, in the
	// same unit as what opened. Counted where the last occurrence closed in the
	// window.
	perIssue := s.db.NewSelect().
		TableExpr(`(?) AS "grouped"`, closed).
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "grouped"."vulnerability_id"`).
		Join(rating.For(rating.OnGrouped)).
		ColumnExpr(`MAX(`+rankCase(rating.BandExpr, 0)+`) AS "band_rank"`).
		ColumnExpr(`MAX("grouped"."closed_at") AS "closed_at"`).
		ColumnExpr(`MIN("grouped"."opened_at") AS "opened_at"`).
		ColumnExpr(`MAX("v"."published_at") AS "published_at"`).
		GroupExpr(`"grouped"."vulnerability_id"`).
		Having(`MAX("grouped"."closed_at") < ?`, until)
	if !since.IsZero() {
		perIssue = perIssue.Having(`MAX("grouped"."closed_at") >= ?`, since)
	}

	// The averaging happens over the grouped issues, in a statement of its
	// own, because averaging inside the grouping would average the occurrences.
	if err := s.db.NewSelect().
		TableExpr(`(?) AS "per_issue"`, perIssue).
		ColumnExpr(`"per_issue"."band_rank" AS "band_rank"`).
		ColumnExpr(`COUNT(*) AS "issues"`).
		ColumnExpr(secondsBetween(s.db)+` AS "seconds"`).
		ColumnExpr(secondsSincePublished(s.db)+` AS "published_seconds"`).
		ColumnExpr(`SUM(CASE WHEN "per_issue"."published_at" IS NULL THEN 1 ELSE 0 END) AS "undated"`).
		GroupExpr(`"per_issue"."band_rank"`).
		Scan(ctx, &spans); err != nil {
		return nil, fmt.Errorf("read how long fixes took: %w", err)
	}
	for _, row := range spans {
		out.Fixed += row.Issues
		if row.Issues > 0 {
			out.TimeToFix[wordAt(row.Rank)] = time.Duration(row.Seconds) * time.Second
		}
		if row.Published.Valid {
			out.FromPublication[wordAt(row.Rank)] = time.Duration(row.Published.Float64) * time.Second
		}
		if row.Undated > 0 {
			out.Undated[wordAt(row.Rank)] = row.Undated
		}
	}

	// Everything opened in the same window, as distinct issues, so the two
	// figures are in the same unit and can be read against each other.
	opened := s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		ColumnExpr(`"f"."vulnerability_id"`).
		Where(counted, countedArgs...).
		Where(kinds, kindArgs...).
		Apply(countedHere).
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			if !since.IsZero() {
				q = q.Where(`"f"."opened_at" >= ?`, since)
			}
			return q.Where(`"f"."opened_at" < ?`, until)
		}).
		GroupExpr(`"f"."vulnerability_id"`)
	count, err := s.db.NewSelect().
		TableExpr(`(?) AS "grouped"`, scope.Narrow(onlyReadable(opened, subject, products, all))).Count(ctx)
	if err != nil {
		return nil, fmt.Errorf("count what opened: %w", err)
	}
	out.Opened = int(count)

	aging, err := s.aging(ctx, subject, products, all, scope, now)
	if err != nil {
		return nil, err
	}
	out.Aging = aging
	return out, nil
}

// aging counts what is open now into the buckets, each cut by severity and by
// whether anybody has answered it.
//
// One pass over the open findings rather than three per bucket. Each issue is
// reduced to a flag per bucket saying it has an occurrence there, a flag per
// bucket saying one of those occurrences is unanswered, and the rating it
// carries there; the issues are then counted by which flags and ratings they
// hold, which is a handful of rows however many issues there are. An issue with
// occurrences in two buckets counts in both.
//
// The boundaries are moments computed here and bound, rather than date
// arithmetic in the statement, because a database that does its own date
// arithmetic does it four different ways.
func (s *Store) aging(ctx context.Context, subject access.Subject, products []int64, all bool,
	scope Scope, now time.Time) ([]Bucket, error) {

	// Answered is the same test the deadline list makes: a decision waiting for
	// a second person is not standing, so it answers nothing and the finding
	// is still undecided. Matched on the live key rather than on both
	// versions, because for a figure about a backlog "somebody has said
	// something here" is the question, not "which build of it".
	//
	// Built once from the decision occurrence side and joined on the finding,
	// so the question is asked of the decision occurrences once rather than of
	// every open occurrence in turn. The decision occurrence is outermost
	// through CROSS JOIN ... WHERE, for the reason the state filter gives:
	// SQLite left to choose starts from every open finding. The decision
	// occurrences are keyed as decisionsOver keys them, so the issue and the
	// occurrence identity are one table's columns.
	keyed := keyedOccurrences(s.db.NewSelect()).
		Where(`"dk"."live_key" IS NOT NULL`).
		Where(InForceOn("dk"))
	if !all {
		keyed = keyed.Where(`"dk"."product_id" IN (?)`, bun.List(products))
	}
	answeredKinds, answeredArgs := kind.Statistics.Where(`"f2"."kind"`)
	answered := s.db.NewSelect().
		TableExpr(`(?) AS "de"`, keyed).
		Join(`CROSS JOIN "finding" AS "f2"`).
		Where(decidedOccurrenceIn(`"de"."issue_id"`, `"de"."occurrence_identity"`, "f2")).
		Join(`JOIN "build" AS "b2" ON "b2"."id" = "f2"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "st2" ON "st2"."id" = "b2"."branch_or_tag_id"`).
		ColumnExpr(`"f2"."id" AS "finding_id"`).
		Where(`"de"."product_id" = "st2"."product_id"`).
		Where(`"f2"."closed_at" IS NULL`).
		Where(answeredKinds, answeredArgs...).
		GroupExpr(`"f2"."id"`)

	// One row per issue and product, with the flags. Every narrowing is a
	// condition on an occurrence, so each applies here, before the occurrences
	// are reduced.
	//
	// Each bucket's occurrences are counted, and the answered ones among them
	// counted apart: an issue is undecided in a bucket where the bucket holds
	// more of its occurrences than answered ones. Counted in chunks of
	// builds (chunked), so a chunk's occurrences are ranges of the group index
	// and no table is read; joined to the answered occurrences, every open
	// occurrence was read from the table, a scan of 1,327 MB for 15 builds of
	// a real image. Only builds holding an open finding are read.
	builds, err := s.readableBuilds(ctx, scope, products, all)
	if err != nil {
		return nil, err
	}
	chunks, err := s.chunks(ctx, builds, `"f"."closed_at" IS NULL`)
	if err != nil {
		return nil, err
	}
	kinds, kindArgs := kind.Statistics.Where(`"f"."kind"`)
	inBuckets := func(q *bun.SelectQuery) *bun.SelectQuery {
		q = q.
			Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
			Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
			ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
			ColumnExpr(`"st"."product_id" AS "product_id"`).
			Where(`"f"."closed_at" IS NULL`).
			Where(`"f"."opened_at" <= ?`, now).
			Where(kinds, kindArgs...).
			Apply(countedHere).
			GroupExpr(`"f"."vulnerability_id", "st"."product_id"`)
		for i, bucket := range agingBuckets {
			in, args := bucket.holds(now)
			q = q.ColumnExpr(`SUM(CASE WHEN `+in+` THEN 1 ELSE 0 END) AS "in_`+bucketName(i)+`"`, args...)
		}
		return scope.Narrow(onlyReadable(q, subject, products, all))
	}
	every := perChunk(chunks, func(builds []int64) *bun.SelectQuery {
		return inBuckets(s.db.NewSelect().TableExpr(`"finding" AS "f"`).Where(`"f"."build_id" IN (?)`, bun.List(builds)))
	})
	if every == nil {
		return agingOf(nil)
	}
	answeredHere := inBuckets(s.db.NewSelect().
		TableExpr(`(?) AS "answered"`, answered).
		Join(`JOIN "finding" AS "f" ON "f"."id" = "answered"."finding_id"`))
	summed := s.db.NewSelect().
		TableExpr(`(?) AS "every"`, every).
		ColumnExpr(`"every"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`"every"."product_id" AS "product_id"`).
		GroupExpr(`"every"."vulnerability_id", "every"."product_id"`)
	for i := range agingBuckets {
		name := bucketName(i)
		summed = summed.ColumnExpr(`SUM("every"."in_` + name + `") AS "in_` + name + `"`)
	}
	occurrences := s.db.NewSelect().
		TableExpr(`(?) AS "o"`, summed).
		Join(`LEFT JOIN (?) AS "a" ON "a"."vulnerability_id" = "o"."vulnerability_id" AND "a"."product_id" = "o"."product_id"`,
			answeredHere).
		ColumnExpr(`"o"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`"o"."product_id" AS "product_id"`)
	for i := range agingBuckets {
		name := bucketName(i)
		occurrences = occurrences.
			ColumnExpr(`CASE WHEN "o"."in_` + name + `" > 0 THEN 1 ELSE 0 END AS "open_` + name + `"`).
			ColumnExpr(`CASE WHEN "o"."in_` + name + `" > COALESCE("a"."in_` + name + `", 0) THEN 1 ELSE 0 END` +
				` AS "undecided_` + name + `"`)
	}

	// One row per issue. The rating is joined to the reduced rows, each
	// product's own where it has stated one, and an issue's rating in a
	// bucket is the strictest across the products it is open in there:
	// the highest rank, with a word that ranks nothing below every band.
	issues := s.db.NewSelect().
		TableExpr(`(?) AS "grouped"`, occurrences).
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "grouped"."vulnerability_id"`).
		Join(rating.For(rating.OnGrouped)).
		GroupExpr(`"grouped"."vulnerability_id"`)
	counted := s.db.NewSelect().
		TableExpr(`(?) AS "per_issue"`, issues).
		ColumnExpr(`COUNT(*) AS "issues"`)
	var keys []string
	for i := range agingBuckets {
		name := bucketName(i)
		issues = issues.
			ColumnExpr(`MAX("grouped"."open_` + name + `") AS "open_` + name + `"`).
			ColumnExpr(`MAX("grouped"."undecided_` + name + `") AS "undecided_` + name + `"`).
			ColumnExpr(`MAX(CASE WHEN "grouped"."open_` + name + `" = 1 THEN ` + rankCase(rating.EffectiveExpr, 0) +
				` END) AS "band_` + name + `"`)
		for _, column := range []string{"open_", "undecided_", "band_"} {
			counted = counted.ColumnExpr(`"per_issue"."` + column + name + `" AS "` + column + name + `"`)
			keys = append(keys, `"per_issue"."`+column+name+`"`)
		}
	}
	counted = counted.GroupExpr(strings.Join(keys, ", "))

	// A row of flags is one shape an issue can have across the buckets, and
	// how many issues have it. Scanned by column name into one map per row,
	// because the columns are as many as the buckets.
	rows, err := counted.Rows(ctx)
	if err != nil {
		return nil, fmt.Errorf("count what is aging: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return agingOf(rows)
}

// agingOf is the buckets, counted from the rows of flags the aging statement
// returns; every bucket empty where there are none.
func agingOf(rows *sql.Rows) ([]Bucket, error) {
	out := make([]Bucket, len(agingBuckets))
	for i, bucket := range agingBuckets {
		out[i] = Bucket{Label: bucket.label, Days: bucket.from, Until: bucket.to,
			BySeverity: map[string]int{}}
	}
	if rows == nil {
		return out, nil
	}
	for rows.Next() {
		var (
			issueCount int
			open       = make([]int, len(agingBuckets))
			undecided  = make([]int, len(agingBuckets))
			band       = make([]sql.NullInt64, len(agingBuckets))
			into       = []any{&issueCount}
		)
		for i := range agingBuckets {
			into = append(into, &open[i], &undecided[i], &band[i])
		}
		if err := rows.Scan(into...); err != nil {
			return nil, fmt.Errorf("count what is aging: %w", err)
		}
		for i := range agingBuckets {
			if open[i] == 0 {
				continue
			}
			out[i].Open += issueCount
			out[i].BySeverity[BandOf(wordAt(int(band[i].Int64)))] += issueCount
			if undecided[i] != 0 {
				out[i].Undecided += issueCount
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("count what is aging: %w", err)
	}
	return out, nil
}

// holds is the condition that a finding opened within this bucket, with the
// moments it binds.
func (b agingBucket) holds(now time.Time) (string, []any) {
	older := now.Add(-time.Duration(b.from) * 24 * time.Hour)
	if b.to == 0 {
		return `"f"."opened_at" <= ?`, []any{older}
	}
	return `"f"."opened_at" <= ? AND "f"."opened_at" > ?`,
		[]any{older, now.Add(-time.Duration(b.to) * 24 * time.Hour)}
}

// bucketName is the suffix of a bucket's columns.
func bucketName(i int) string {
	return strconv.Itoa(i)
}

// secondsBetween averages how long an issue was open, through the one place an
// engine is asked how to subtract two moments.
func secondsBetween(db bun.IDB) string {
	return "AVG(" + database.SecondsBetween(db,
		database.Column(db, "per_issue.opened_at"),
		database.Column(db, "per_issue.closed_at")) + ")"
}

// secondsSincePublished averages how long a fixed issue took from its
// publication date to its last occurrence closing, over the issues with a
// date: the average skips the null an undated issue gives. A closing at or
// before publication is no time, because at disclosure nothing was left to fix.
func secondsSincePublished(db bun.IDB) string {
	published := database.Column(db, "per_issue.published_at")
	closed := database.Column(db, "per_issue.closed_at")
	return "AVG(CASE WHEN " + string(published) + " IS NULL THEN NULL WHEN " +
		string(published) + " >= " + string(closed) + " THEN 0 ELSE " +
		database.SecondsBetween(db, published, closed) + " END)"
}
