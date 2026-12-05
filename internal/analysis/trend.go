// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analysis

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/series"
	"github.com/nexthop-ai/openpsirt/internal/weakness"
)

// TrendPoint is the code findings at a moment: those not fixed, split by the
// tier of their rule's weaknesses, by series and by testing method, and those
// opened and fixed in the step it ends.
type TrendPoint struct {
	At       time.Time
	NotFixed int
	Opened   int
	Fixed    int
	// ByTier, BySeries and ByMethod split NotFixed. Every tier and method is
	// named, zero included; a series is named once a code finding of it is
	// counted anywhere in the trend.
	ByTier   map[string]int
	BySeries map[string]int
	ByMethod map[string]int
}

// Change is what a marker on a trend says moved under a series.
type Change string

const (
	// ToolChanged is a run by another tool than the series' run before it
	// on the build.
	ToolChanged Change = "tool"
	// VersionChanged is a run by another version of the same tool.
	VersionChanged Change = "tool-version"
	// RulesChanged is a run with another rule set.
	RulesChanged Change = "rules"
	// NotComparable is a run whose absences are no evidence for a reason
	// other than a change of tool or rules: it failed, did not finish, or
	// covered too little.
	NotComparable Change = "not-comparable"
)

// Changes is every change a marker says, in the order a marker is listed.
func Changes() []Change { return []Change{NotComparable, RulesChanged, ToolChanged, VersionChanged} }

// Marker is runs of one series applied on one day that changed what the
// trend is comparing: each move from a run before to the run applied, or a
// run whose absences are no evidence.
type Marker struct {
	// At is the day the runs were applied, at midnight UTC.
	At time.Time
	// Product is the product the series is in, by the name that addresses
	// it, and Series the series' name.
	Product string
	Series  string
	Change  Change
	// Reason is why the runs were not comparable, on NotComparable alone.
	Reason series.Reason
	// From and To are the tool, the version or the count of rules before
	// and after, empty where a run states none. Empty on NotComparable.
	From, To string
	// Builds is how many builds the change was made on that day.
	Builds int
}

// Trended is code findings over time.
type Trended struct {
	Points  []TrendPoint
	Markers []Marker
	// NoLongerDetected is how many code findings in the scope a comparable
	// run did not see, now: the queue's count of that state. A return after
	// an absence clears it, so it has no history to draw week by week.
	NoLongerDetected int
}

// Trend is the code findings in a scope step by step: how many were not fixed
// at the end of each step, split by tier, series and method, how many were
// opened and fixed in it, the runs that changed the tool, its version or its
// rules or were not comparable, and how many are no longer detected now.
// Plotted on when a run was applied, as the dependency trend is. A step holds
// its start and not its end, so a moment is in one step alone.
//
// A code finding is not fixed from when it opened until a person closes it as
// fixed: absence closes nothing, and a decision answers a code finding
// without closing it. It is counted by occurrence, once however many builds
// in the scope hold it, and not fixed while any of them holds it unfixed.
// Under a build's root it is every code finding of the build, as the queue
// beneath the root lists them.
//
// The tier is the rule's as it is rated now. Refused to anybody who does not
// read security testing material in the product, before any name in the scope
// is resolved. Across products, every product of the scope is one the reader
// reads security testing material in, each counted at its own visibilities: a
// code finding is one product's, so each step is the sum of each product's.
func Trend(ctx context.Context, db bun.IDB, subject access.Subject, scope Scope,
	since time.Time, step time.Duration, steps int) (*Trended, error) {

	// The window reads no name, so it is refused before any is resolved.
	if err := finding.TrendWindow(step, steps); err != nil {
		return nil, err
	}
	scope, visible, err := scope.authorized(ctx, db, subject, "trend the code findings")
	if err != nil {
		return nil, err
	}
	until := since.Add(time.Duration(steps) * step)
	out := &Trended{}
	if out.Points, err = trendPoints(ctx, db, subject, scope, visible, since, step, steps, nil); err != nil {
		return nil, err
	}
	if out.Markers, err = trendMarkers(ctx, db, scope, since, until); err != nil {
		return nil, err
	}
	if out.NoLongerDetected, err = noLongerDetected(ctx, db, subject, scope, visible); err != nil {
		return nil, err
	}
	return out, nil
}

// TrendTold is each code finding a trend's steps count, as the steps count
// it: its occurrence, the splits it is counted in, the steps it is not fixed
// in, and the finding each step reads it by.
type TrendTold struct {
	Occurrence           string
	Series, Method, Tier string
	// Spans is the steps it is not fixed in, each from inclusive to
	// exclusive, touching ones joined: it opens at a span's start, after the
	// first step, and is fixed at its end, before the last.
	Spans [][2]int
	// Findings is its findings in the window, by the steps each is not fixed
	// in, earliest first.
	Findings []TrendFinding
}

// TrendFinding is one finding of a code finding, by the steps it is not
// fixed in.
type TrendFinding struct {
	ID       int64
	From, To int
}

// At is the finding a code finding is read by at a step: the latest opened
// of those not fixed there; zero where none is.
func (t TrendTold) At(step int) int64 {
	var id int64
	for _, f := range t.Findings {
		if f.From <= step && step < f.To {
			id = f.ID
		}
	}
	return id
}

// OpenedAt is the finding whose opening starts a span, and FixedAt the one
// whose fix ends it.
func (t TrendTold) OpenedAt(step int) int64 {
	for _, f := range t.Findings {
		if f.From == step {
			return f.ID
		}
	}
	return 0
}

func (t TrendTold) FixedAt(step int) int64 {
	var id int64
	for _, f := range t.Findings {
		if f.To == step {
			id = f.ID
		}
	}
	return id
}

// TrendRows is Trend's steps over every step, with each code finding they
// count told by the same pass, so a list read from them and the count it
// opens cannot disagree. Refused as Trend is.
func TrendRows(ctx context.Context, db bun.IDB, subject access.Subject, scope Scope,
	since time.Time, step time.Duration, steps int) ([]TrendPoint, []TrendTold, error) {
	if err := finding.TrendWindow(step, steps); err != nil {
		return nil, nil, err
	}
	scope, visible, err := scope.authorized(ctx, db, subject, "trend the code findings")
	if err != nil {
		return nil, nil, err
	}
	told := []TrendTold{}
	points, err := trendPoints(ctx, db, subject, scope, visible, since, step, steps, &told)
	if err != nil {
		return nil, nil, err
	}
	return points, told, nil
}

// trendPoints is the steps of a trend.
//
// Each step is the set of occurrences not fixed at its end, and the flows are
// the difference between one set and the last, so the three numbers agree. A
// code finding closes only as fixed. Each occurrence's steps are spans, read
// in one statement and counted here, because a statement per step is a
// hundred round trips for one answer.
func trendPoints(ctx context.Context, db bun.IDB, subject access.Subject, scope Scope,
	visible []access.Visibility, since time.Time, step time.Duration, steps int, told *[]TrendTold) ([]TrendPoint, error) {

	until := since.Add(time.Duration(steps) * step)
	var rows []struct {
		ID         int64      `bun:"id"`
		Occurrence string     `bun:"occurrence_identity"`
		Kind       kind.Kind  `bun:"kind"`
		SeriesID   int64      `bun:"series_id"`
		Tier       int        `bun:"tier"`
		OpenedAt   time.Time  `bun:"opened_at"`
		ClosedAt   *time.Time `bun:"closed_at"`
	}
	q := statisticsFindings(db, subject, scope, visible).
		ColumnExpr(`"f"."id", "f"."occurrence_identity", "f"."kind", "si"."series_id"`).
		ColumnExpr(`COALESCE("rr"."weakness_tier", 0) AS "tier"`).
		ColumnExpr(`"f"."opened_at", "f"."closed_at"`).
		Where(`"f"."opened_at" < ?`, until).
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			return q.WhereOr(`"f"."closed_at" IS NULL`).WhereOr(`"f"."closed_at" >= ?`, since)
		})
	if err := q.Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("read the code findings of product %d over time: %w", scope.ProductID, err)
	}
	names, err := seriesNames(ctx, db, scope)
	if err != nil {
		return nil, err
	}
	read := make([]stepRow, 0, len(rows))
	for _, row := range rows {
		read = append(read, stepRow{
			id: row.ID, occurrence: row.Occurrence, series: names[row.SeriesID], method: string(methodOf(row.Kind)),
			tier: weakness.Tier(row.Tier).Name(), openedAt: row.OpenedAt, closedAt: row.ClosedAt,
		})
	}
	return stepPoints(read, since, step, steps, told), nil
}

// stepRow is one finding as the trend counts it: its occurrence, the splits
// it is counted in, and when it opened and closed.
type stepRow struct {
	id                               int64
	occurrence, series, method, tier string
	openedAt                         time.Time
	closedAt                         *time.Time
}

// stepPoints is the steps of a trend over its findings. An occurrence is not
// fixed in a step while one of its findings opened before the step's end and
// closed at or after it. Each occurrence counted is told where told is set.
func stepPoints(rows []stepRow, since time.Time, step time.Duration, steps int, told *[]TrendTold) []TrendPoint {
	type occurrence struct {
		series, method, tier string
		// spans is the steps the occurrence is not fixed in, each from
		// inclusive to exclusive, one per finding row.
		spans    [][2]int
		findings []TrendFinding
	}
	// stepOf is the first step ending after a moment, clamped to the window:
	// a step holds its start and not its end.
	stepOf := func(moment time.Time) int {
		d := moment.Sub(since)
		if d < 0 {
			return 0
		}
		return min(int(d/step), steps)
	}
	at := map[string]*occurrence{}
	for _, row := range rows {
		one := at[row.occurrence]
		if one == nil {
			one = &occurrence{series: row.series, method: row.method, tier: row.tier}
			at[row.occurrence] = one
		}
		from, to := stepOf(row.openedAt), steps
		if row.closedAt != nil {
			to = stepOf(*row.closedAt)
		}
		if from < to {
			one.spans = append(one.spans, [2]int{from, to})
			one.findings = append(one.findings, TrendFinding{ID: row.id, From: from, To: to})
		}
	}

	// Each count is kept as its change at each step and summed once, so the
	// work follows the findings and the steps apart, never their product.
	changes := func() []int { return make([]int, steps+1) }
	notFixed, opened, fixed := changes(), changes(), changes()
	byTier, bySeries, byMethod := map[string][]int{}, map[string][]int{}, map[string][]int{}
	for _, tier := range weakness.Tiers() {
		byTier[tier.Name()] = changes()
	}
	for method := range methodKinds {
		byMethod[string(method)] = changes()
	}
	for name, o := range at {
		if len(o.spans) == 0 {
			continue
		}
		if bySeries[o.series] == nil {
			bySeries[o.series] = changes()
		}
		if byTier[o.tier] == nil {
			byTier[o.tier] = changes()
		}
		if byMethod[o.method] == nil {
			byMethod[o.method] = changes()
		}
		// Overlapping and touching spans are one: the occurrence is not fixed
		// throughout, so nothing opens or is fixed between them.
		sort.Slice(o.spans, func(i, j int) bool { return o.spans[i][0] < o.spans[j][0] })
		merged := [][2]int{o.spans[0]}
		for _, s := range o.spans[1:] {
			last := &merged[len(merged)-1]
			if s[0] <= last[1] {
				last[1] = max(last[1], s[1])
				continue
			}
			merged = append(merged, s)
		}
		for _, s := range merged {
			for _, counts := range [][]int{notFixed, byTier[o.tier], bySeries[o.series], byMethod[o.method]} {
				counts[s[0]]++
				counts[s[1]]--
			}
			// The first step has no step before it to differ from.
			if s[0] > 0 {
				opened[s[0]]++
			}
			if s[1] < steps {
				fixed[s[1]]++
			}
		}
		if told != nil {
			sort.SliceStable(o.findings, func(i, j int) bool { return o.findings[i].From < o.findings[j].From })
			*told = append(*told, TrendTold{Occurrence: name, Series: o.series, Method: o.method, Tier: o.tier,
				Spans: merged, Findings: o.findings})
		}
	}

	points := make([]TrendPoint, steps)
	running := func(counts []int, i int) int {
		if i > 0 {
			counts[i] += counts[i-1]
		}
		return counts[i]
	}
	for i := range points {
		p := TrendPoint{
			At:       since.Add(time.Duration(i+1) * step),
			NotFixed: running(notFixed, i), Opened: opened[i], Fixed: fixed[i],
			ByTier: map[string]int{}, BySeries: map[string]int{}, ByMethod: map[string]int{},
		}
		for name, counts := range byTier {
			p.ByTier[name] = running(counts, i)
		}
		for name, counts := range bySeries {
			p.BySeries[name] = running(counts, i)
		}
		for name, counts := range byMethod {
			p.ByMethod[name] = running(counts, i)
		}
		points[i] = p
	}
	return points
}

// statisticsFindings is every finding of the Security testing statistics
// consumer's kinds in the scope that the subject may read, one row per
// finding, with its sighting under "si", its build under "t", its branch or
// tag under "bt" and its rule's rating under "rr", and no columns: each figure
// names its own. A finding closed and a finding opened anew at its occurrence
// are two rows.
//
// The product's own visibilities, and a code finding included in its flaw's
// case (REQ-43); across products, each product's own visibilities. Narrowed
// as the queue narrows, so a figure narrowed alike counts the list it opens.
func statisticsFindings(db bun.IDB, subject access.Subject, scope Scope, visible []access.Visibility) *bun.SelectQuery {
	kinds, kindArgs := kind.SecurityTestingStatistics.Where(`"f"."kind"`)
	readable, readableArgs := scope.readable(subject, visible)
	q := db.NewSelect().TableExpr(`"finding" AS "f"`).
		Join(`JOIN "sighting" AS "si" ON "si"."finding_id" = "f"."id"`).
		Join(`JOIN "build" AS "t" ON "t"."id" = "f"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "bt" ON "bt"."id" = "t"."branch_or_tag_id"`).
		Join(`LEFT JOIN "rule_rating" AS "rr" ON "rr"."vulnerability_id" = "f"."vulnerability_id"`).
		Where(kinds, kindArgs...).
		Where(readable, readableArgs...)
	return scope.narrow(db, scope.inScope(q), kind.SecurityTestingStatistics)
}

// methodOf is the testing method that records findings of a kind.
func methodOf(k kind.Kind) Method {
	for method, recorded := range methodKinds {
		if recorded == k {
			return method
		}
	}
	return ""
}

// seriesNames is the name of every series of the scope's product, or of its
// products across, a security testing figure counts, by identifier.
func seriesNames(ctx context.Context, db bun.IDB, scope Scope) (map[int64]string, error) {
	kinds, kindArgs := kind.SecurityTestingStatistics.Where(`"se"."kind"`)
	inProducts, inProductsArgs := scope.productIn(`"se"."product_id"`)
	var named []struct {
		ID   int64  `bun:"id"`
		Name string `bun:"name"`
	}
	if err := db.NewSelect().TableExpr(`"series" AS "se"`).
		ColumnExpr(`"se"."id", "se"."name"`).
		Where(inProducts, inProductsArgs...).
		Where(kinds, kindArgs...).
		Scan(ctx, &named); err != nil {
		return nil, fmt.Errorf("read the analyzer series of product %d: %w", scope.ProductID, err)
	}
	out := make(map[int64]string, len(named))
	for _, each := range named {
		out[each.ID] = each.Name
	}
	return out, nil
}

// trendMarkers is the runs applied in the range that changed what the trend
// compares, one marker per day, series and change, with how many builds it was
// made on.
//
// A run by another tool, version or rule set than the series' run before it
// on the build is never comparable, so the runs read are the ones that are
// not, each beside the run applied before it on its build. A run's own reason
// names only the first that holds: one that failed and also moved to a new
// version is marked for both.
func trendMarkers(ctx context.Context, db bun.IDB, scope Scope, since, until time.Time) ([]Marker, error) {
	named, namedArgs := kind.SecurityTestingStatistics.Where(`"se"."kind"`)
	inProducts, inProductsArgs := scope.productIn(`"se"."product_id"`)
	var runs []struct {
		Product     string        `bun:"product"`
		Series      string        `bun:"series"`
		BuildID     int64         `bun:"build_id"`
		AppliedAt   time.Time     `bun:"applied_at"`
		Reason      series.Reason `bun:"not_comparable"`
		Tool        *string       `bun:"tool_name"`
		Version     *string       `bun:"tool_version"`
		Rules       *string       `bun:"rules_digest"`
		RulesCount  *int          `bun:"rules_count"`
		Before      *int64        `bun:"before_id"`
		WasTool     *string       `bun:"was_tool_name"`
		WasVersion  *string       `bun:"was_tool_version"`
		WasRules    *string       `bun:"was_rules_digest"`
		WasRulesHad *int          `bun:"was_rules_count"`
	}
	applied := string(series.Applied)
	q := db.NewSelect().TableExpr(`"series_run" AS "sr"`).
		Join(`JOIN "series" AS "se" ON "se"."id" = "sr"."series_id"`).
		Join(`JOIN "build" AS "t" ON "t"."id" = "sr"."build_id"`).
		Join(`JOIN "product" AS "p" ON "p"."id" = "se"."product_id"`).
		// The run applied before it on its build: the newest built before
		// it, which is the run it was compared with when it was applied. The
		// build time names one run: a run built no later than the last applied
		// to its build is superseded, decided with the series taken.
		Join(`LEFT JOIN "series_run" AS "pr" ON "pr"."series_id" = "sr"."series_id"
			AND "pr"."build_id" = "sr"."build_id" AND "pr"."status" = ?
			AND "pr"."built_at" = (SELECT MAX("pb"."built_at") FROM "series_run" AS "pb"
				WHERE "pb"."series_id" = "sr"."series_id" AND "pb"."build_id" = "sr"."build_id"
				  AND "pb"."status" = ? AND "pb"."built_at" < "sr"."built_at")`, applied, applied).
		ColumnExpr(`"p"."name" AS "product", "se"."name" AS "series", "sr"."build_id", "sr"."applied_at", "sr"."not_comparable"`).
		ColumnExpr(`"sr"."tool_name", "sr"."tool_version", "sr"."rules_digest", "sr"."rules_count"`).
		ColumnExpr(`"pr"."id" AS "before_id", "pr"."tool_name" AS "was_tool_name"`).
		ColumnExpr(`"pr"."tool_version" AS "was_tool_version", "pr"."rules_digest" AS "was_rules_digest"`).
		ColumnExpr(`"pr"."rules_count" AS "was_rules_count"`).
		Where(inProducts, inProductsArgs...).
		Where(named, namedArgs...).
		Where(`"sr"."status" = ?`, applied).
		Where(`"sr"."comparable" = FALSE`).
		Where(`"sr"."applied_at" >= ?`, since).
		Where(`"sr"."applied_at" < ?`, until)
	// Beneath takes a branch and a variant naming its build, and a branch and
	// a variant have one build, so these narrow the markers to it.
	if err := scope.runsIn(q).Scan(ctx, &runs); err != nil {
		return nil, fmt.Errorf("read the runs of product %d that changed what they compare: %w", scope.ProductID, err)
	}

	type key struct {
		at       time.Time
		product  string
		series   string
		change   Change
		reason   series.Reason
		from, to string
	}
	// A series re-run on one build in a day is one change there.
	counted := map[key]map[int64]bool{}
	for _, run := range runs {
		day := run.AppliedAt.UTC().Truncate(24 * time.Hour)
		mark := func(change Change, reason series.Reason, from, to string) {
			k := key{at: day, product: run.Product, series: run.Series, change: change, reason: reason, from: from, to: to}
			if counted[k] == nil {
				counted[k] = map[int64]bool{}
			}
			counted[k][run.BuildID] = true
		}
		if run.Before != nil {
			switch {
			case text(run.Tool) != text(run.WasTool):
				mark(ToolChanged, "", text(run.WasTool), text(run.Tool))
			case text(run.Version) != text(run.WasVersion):
				mark(VersionChanged, "", text(run.WasVersion), text(run.Version))
			}
			if text(run.Rules) != text(run.WasRules) {
				mark(RulesChanged, "", count(run.WasRulesHad), count(run.RulesCount))
			}
		}
		if run.Reason != series.ToolChanged && run.Reason != series.RulesChanged {
			mark(NotComparable, run.Reason, "", "")
		}
	}
	out := make([]Marker, 0, len(counted))
	for k, builds := range counted {
		out = append(out, Marker{
			At: k.at, Product: k.product, Series: k.series, Change: k.change, Reason: k.reason, From: k.from, To: k.to,
			Builds: len(builds),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if !a.At.Equal(b.At) {
			return a.At.Before(b.At)
		}
		if a.Product != b.Product {
			return a.Product < b.Product
		}
		if a.Series != b.Series {
			return a.Series < b.Series
		}
		if a.Change != b.Change {
			return a.Change < b.Change
		}
		if a.Reason != b.Reason {
			return a.Reason < b.Reason
		}
		if a.From != b.From {
			return a.From < b.From
		}
		return a.To < b.To
	})
	return out, nil
}

// text is a column a run may leave unstated, as words.
func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// count is a count a run may leave unstated, as words.
func count(n *int) string {
	if n == nil {
		return ""
	}
	return strconv.Itoa(*n)
}
