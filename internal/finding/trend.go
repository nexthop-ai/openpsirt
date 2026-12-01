// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/rating"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
	"github.com/nexthop-ai/openpsirt/internal/setting"
)

// MostTrendSteps is the most steps a trend is worked out over: two years of
// days. MostTrendStep is the longest step.
const (
	MostTrendSteps = 730
	MostTrendStep  = 366 * 24 * time.Hour
)

// TrendWindow refuses a trend's window out of range: a step of nothing or
// longer than MostTrendStep, or steps outside 1 to MostTrendSteps. The edge
// bounds what a request may ask, so a window past it is a fault in the caller,
// answered as a fault.
func TrendWindow(step time.Duration, steps int) error {
	if steps < 1 || steps > MostTrendSteps || step <= 0 || step > MostTrendStep {
		return fmt.Errorf("a trend over %d steps of %s: out of range", steps, step)
	}
	return nil
}

// Within narrows a trend to part of one build's tree.
//
// A team that owns the kernel reads the same series for the part of the tree
// it owns. These are the findings list's own narrowings, so a chart and a
// list cannot disagree about what a subtree is.
type Within struct {
	// Component keeps what is open against components of this name, at any
	// version.
	Component string
	// Beneath is what sits at one of these components or anywhere under one,
	// by the components' identifiers, resolved by the caller in the one build
	// the scope holds. A subtree is a walk over one build's edges, so it is
	// answerable only where the selection names exactly one build. Empty is no
	// narrowing.
	Beneath []int64
	// Purl keeps what is open against components whose package identifier
	// the prefix chooses, at any version. Tested on each row read, never
	// placed in a statement.
	Purl graph.PurlPrefix
}

// keeps says whether a row read is on a component the narrowing chooses by its
// identifier.
func (w Within) keeps(purl string) bool {
	return w.Purl.Empty() || w.Purl.Matches(purl)
}

// Point is one step of a trend: what was open at its end, and what moved in it.
//
// Each count is of issues at components: one issue at one component, at any
// version, however many products, builds and occurrences hold it. The pair is
// recognized when it comes back, because its identity is derived from content,
// so one that leaves and returns returned, never was corrected and new.
type Point struct {
	At   time.Time
	Open int
	// New is issues in the open set for the first time ever in the scope,
	// other than through a build's first scan.
	New int
	// Corrected is issues that left the open set in this step by a
	// resolution and have not been open since.
	Corrected int
	// Returned is issues back in the open set after having been in it before.
	// The closure that took one out is not corrected.
	Returned int
	// Restored is returns whose last departure was a removal by an upload
	// that moved a sharp share of its build's inventory: a broken inventory
	// put right. Kept out of Returned, because it is the inventory coming
	// back, not work arriving.
	Restored int
	// Baseline is issues a build's first scan brought into the open set, and
	// FirstScans the builds first scanned in this step. A first scan is the
	// inventory arriving, not work arriving, so it is no flow.
	Baseline   int
	FirstScans int
	// BySeverity is the open count split up. A total that barely moves while
	// its critical share rises is getting worse, and one line hides that.
	BySeverity map[string]int
	// The flows split the same way. A corrected issue is counted at the
	// severity it held while open, which is the last step that held it.
	NewBySeverity       map[string]int
	CorrectedBySeverity map[string]int
	ReturnedBySeverity  map[string]int
}

// trendRow is one reduced moment: an issue at a component in one product,
// opened and closed at one moment each, by one run.
type trendRow struct {
	VulnerabilityID int64  `bun:"vulnerability_id"`
	Component       string `bun:"component"`
	Name            string `bun:"name"`
	Version         string `bun:"version"`
	Purl            string `bun:"purl"`
	// Identifying is the component's identifying name, folded: what the
	// trend counts an issue at, so a version renamed by its own upgrade is
	// the component it replaced.
	Identifying   string     `bun:"-"`
	ProductID     int64      `bun:"product_id"`
	BuildID       int64      `bun:"build_id"`
	ComponentID   int64      `bun:"component_id"`
	Severity      string     `bun:"severity"`
	OpenedAt      time.Time  `bun:"opened_at"`
	OpenedRunID   *int64     `bun:"opened_run_id"`
	ClosedAt      *time.Time `bun:"closed_at"`
	ClosedBecause string     `bun:"closed_because"`
	// Findings is how many findings the moment reduces: the occurrences an
	// issue opened at, at one moment, by one run. A dismissal answers one
	// occurrence, so the burndown asks whether every one is answered.
	Findings int `bun:"findings"`
	// FixUnplaced and FixedFrom are read for the burndown alone. FixUnplaced
	// is how many of the moment's findings had a fixed version at every
	// moment, as far as the row says: one fixed with no date the fix became
	// available, and one whose fix state the scanner did not give. FixedFrom
	// is the earliest day a fixed version of one of them became available.
	FixUnplaced int        `bun:"fix_unplaced"`
	FixedFrom   *time.Time `bun:"fixed_from"`
}

// fixedAt is whether one of the moment's findings had a fixed version at a
// moment. A fix dated to a day is available from that day's end.
func (r trendRow) fixedAt(at time.Time) bool {
	return r.FixUnplaced > 0 || r.FixedFrom != nil && r.FixedFrom.Before(at)
}

// Trend reports open, new, corrected, returned and baseline over time, split by
// severity, worked out when asked.
//
// A step ends at the moment its point names and holds the interval after the
// one before; the moment before the first step is the window's start. An issue
// is open at a moment when one of its findings in the scope opened at or
// before it and closed after it, or not at all.
func (s *Store) Trend(ctx context.Context, subject access.Subject, scope Scope, since time.Time,
	step time.Duration, steps int, within Within) ([]Point, error) {

	// "You cannot ask" is not "here is nothing"; a person holding nothing is
	// the second, answered below.
	if subject.Kind != access.Person {
		return nil, access.Denied("read how findings are trending")
	}
	products, all := subject.Products()
	if !all && len(products) == 0 {
		return nil, nil
	}
	if err := TrendWindow(step, steps); err != nil {
		return nil, err
	}
	if since.IsZero() {
		since = s.now().UTC().Add(-time.Duration(steps) * step)
	}

	narrow, builds, err := s.trendNarrowing(ctx, subject, products, all, scope, within)
	if err != nil {
		return nil, err
	}
	// Every moment after the window's start, through now. A row opened after
	// the last step says an issue closed inside the window came back, which
	// decides whether that closure is corrected. Every caller's window ends
	// now, so cost follows its start.
	rows, err := s.trendMoments(ctx, narrow, within, builds, since)
	if err != nil {
		return nil, err
	}
	first, err := s.firstScans(ctx, rows, since)
	if err != nil {
		return nil, err
	}

	sort.SliceStable(rows, func(i, j int) bool { return rows[i].key().less(rows[j].key()) })
	type issue struct {
		id                   trendKey
		from, to             int
		minOpened, maxOpened time.Time
	}
	var issues []issue
	var unseen []trendKey
	for i := 0; i < len(rows); {
		one := issue{id: rows[i].key(), from: i, minOpened: rows[i].OpenedAt, maxOpened: rows[i].OpenedAt}
		for ; i < len(rows) && rows[i].key() == one.id; i++ {
			if rows[i].OpenedAt.Before(one.minOpened) {
				one.minOpened = rows[i].OpenedAt
			}
			if rows[i].OpenedAt.After(one.maxOpened) {
				one.maxOpened = rows[i].OpenedAt
			}
		}
		one.to = i
		// A row opened at or before the start was present before any step.
		// For the rest, the rows closed before the window say.
		if one.minOpened.After(since) {
			unseen = append(unseen, one.id)
		}
		issues = append(issues, one)
	}
	before, err := s.presentBefore(ctx, narrow, within, since, unseen)
	if err != nil {
		return nil, err
	}

	end := func(k int) time.Time { return since.Add(time.Duration(k+1) * step) }
	// The first step whose end is at or after a moment, and -1 where the
	// moment is at or before the window's start. A moment exactly on a step's
	// end belongs to that step: closed there, it is gone by that point, and
	// opened there, it is present.
	stepOf := func(at time.Time) int {
		d := at.Sub(since)
		if d <= 0 {
			return -1
		}
		return int((d+step-1)/step) - 1
	}

	points := make([]Point, steps)
	for k := range points {
		points[k] = Point{
			At: end(k), BySeverity: map[string]int{}, NewBySeverity: map[string]int{},
			CorrectedBySeverity: map[string]int{}, ReturnedBySeverity: map[string]int{},
		}
	}
	for _, started := range first {
		if k := stepOf(started); k >= 0 && k < steps {
			points[k].FirstScans++
		}
	}

	// held[k+1] is the severity the issue held at the end of step k, and
	// held[0] at the window's start, where open says it was open. An issue
	// open in two products takes the strictest band, the one the aging
	// figures count it in.
	// A return is told from a return after a gap by the closure it reverses,
	// asked once every return is known: only those closures' uploads are
	// worked out, so the cost follows the returns in the window.
	type comeBack struct {
		step     int
		severity string
		closure  *trendRow
	}
	var returns []comeBack
	held := make([]string, steps+1)
	ranked := make([]int, steps+1)
	open := make([]bool, steps+1)
	quiet := make([]bool, steps)
	baseline := make([]bool, steps)
	for _, one := range issues {
		clear(held)
		clear(ranked)
		clear(open)
		clear(quiet)
		clear(baseline)
		for _, row := range rows[one.from:one.to] {
			rank := Ranks(row.Severity)
			lo, hi := max(stepOf(row.OpenedAt), -1), steps-1
			if row.ClosedAt != nil {
				hi = min(hi, stepOf(*row.ClosedAt)-1)
			}
			for k := lo; k <= hi; k++ {
				if !open[k+1] || rank > ranked[k+1] {
					open[k+1], held[k+1], ranked[k+1] = true, row.Severity, rank
				}
			}
			// A closure that is not a fix holds the departure back from
			// corrected: the scanner going quiet is a fault, and a superseded
			// row was replaced. Resolving is the one list of fixes.
			if row.ClosedAt != nil && !Closure(row.ClosedBecause).Resolves() {
				if k := stepOf(*row.ClosedAt); k >= 0 && k < steps {
					quiet[k] = true
				}
			}
			if row.OpenedRunID != nil {
				if _, firstScan := first[*row.OpenedRunID]; firstScan {
					if k := stepOf(row.OpenedAt); k >= 0 && k < steps {
						baseline[k] = true
					}
				}
			}
		}
		for k := 0; k < steps; k++ {
			was, is := open[k], open[k+1]
			if is {
				points[k].Open++
				points[k].BySeverity[held[k+1]]++
			}
			switch {
			case is && !was:
				switch {
				// Present before: a row opened by the previous step's end, or
				// one closed before the window.
				case before[one.id] != nil || !one.minOpened.After(end(k-1)):
					returns = append(returns, comeBack{
						step: k, severity: held[k+1],
						closure: lastClosure(rows[one.from:one.to], before[one.id], end(k-1)),
					})
				case baseline[k]:
					points[k].Baseline++
				default:
					points[k].New++
					points[k].NewBySeverity[held[k+1]]++
				}
			case was && !is:
				// Every closure in the step was a fix, and nothing of the issue
				// opened after it, so it is still closed now.
				if !quiet[k] && !one.maxOpened.After(end(k)) {
					points[k].Corrected++
					points[k].CorrectedBySeverity[held[k]]++
				}
			}
		}
	}

	closures := make([]*trendRow, 0, len(returns))
	for _, r := range returns {
		closures = append(closures, r.closure)
	}
	sharp, err := s.sharpRemovals(ctx, closures)
	if err != nil {
		return nil, err
	}
	for _, r := range returns {
		if sharp[r.closure] {
			points[r.step].Restored++
		} else {
			points[r.step].Returned++
			points[r.step].ReturnedBySeverity[r.severity]++
		}
	}
	return points, nil
}

// trendNarrowing applies what every statement of a trend narrows by to a query
// over findings under "f", "b" and "st", with a condition on when.
type trendNarrowing func(ctx context.Context, q *bun.SelectQuery, when string, args ...any) (*bun.SelectQuery, error)

// trendNarrowing builds the narrowing: what the subject may read, the scope,
// the kinds a statistic counts, never what was never present, and the
// component or subtree asked for. A record taken back as invalid, and a version
// the issue's record states is unaffected, were never present.
//
// It also returns the builds the narrowing can reach, in order: those in the
// scope, on a product the subject may read.
func (s *Store) trendNarrowing(ctx context.Context, subject access.Subject, products []int64, all bool,
	scope Scope, within Within) (trendNarrowing, []int64, error) {

	reached, err := s.readableBuilds(ctx, scope, products, all)
	if err != nil {
		return nil, nil, err
	}
	var buildID int64
	var under []int64
	var fromRoot bool
	if len(within.Beneath) > 0 {
		buildIDs, err := s.Builds(ctx, scope)
		if err != nil {
			return nil, nil, err
		}
		// Refused rather than answered from whichever build sorted first,
		// which is a chart of somewhere else and silent about it.
		if len(buildIDs) != 1 {
			return nil, nil, refusal.Errorf("trend beneath a component: a subtree is a walk over one"+
				" build's edges, and %d builds are in scope", len(buildIDs))
		}
		buildID = buildIDs[0]
		// A finding keeps the component it opened on, so what a version bump
		// closed sits on the version it replaced, and is beneath wherever the
		// present version of its name is.
		replaced, err := graph.Replaced(ctx, s.db, buildID)
		if err != nil {
			return nil, nil, err
		}
		if under, err = graph.ReplacedWithin(ctx, s.db, buildID, within.Beneath, replaced); err != nil {
			return nil, nil, err
		}
		if fromRoot, err = graph.RootAmong(ctx, s.db, buildID, within.Beneath); err != nil {
			return nil, nil, err
		}
	}
	// The components a build stated under the name asked for, read once:
	// the chart names a component as its build stated it, and the row can
	// hold another product's name.
	var stated []int64
	if name := strings.TrimSpace(within.Component); name != "" && (all || len(products) > 0) {
		var err error
		if stated, err = statedAs(ctx, s.db, products, all, `"n"."name_folded" = ?`,
			graph.Folded(name)); err != nil {
			return nil, nil, err
		}
	}
	kinds, kindArgs := kind.Statistics.Where(`"f"."kind"`)
	// The replaced components holding a finding, read once for each condition
	// a caller asks with: a burndown asks with one condition twice, and on
	// MySQL 8.4 after a year of weekly rescans each read took 0.9 s.
	heldFor := map[string][]int64{}
	return func(ctx context.Context, q *bun.SelectQuery, when string, args ...any) (*bun.SelectQuery, error) {
		q = q.Where(`COALESCE("f"."closed_because", '') NOT IN (?)`, bun.List(NeverPresent())).
			Where(kinds, kindArgs...).
			Where(when, args...)
		// What a subject may read is decided per finding, so every narrowing
		// applies before the occurrences are reduced.
		q = scope.Narrow(onlyReadable(q, subject, products, all))
		// A component name is matched at any version: a chart of one version
		// of one package is a chart of a moment.
		if name := strings.TrimSpace(within.Component); name != "" {
			q = q.Where(`"f"."component_id" IN (?)`, namedOrStated(q, stated,
				`"c"."name_folded" = ?`, graph.Folded(name)))
		}
		if len(within.Beneath) > 0 {
			// Only the replaced components holding a finding in the range read.
			asked := fmt.Sprint(when, args)
			held, read := heldFor[asked]
			if !read {
				var err error
				if held, err = holding(ctx, s.db, buildID, under, when, args...); err != nil {
					return nil, err
				}
				heldFor[asked] = held
			}
			q = q.Where(`"f"."component_id" IN (?)`, graph.WithinAnd(q.DB(), buildID, within.Beneath, held, fromRoot))
		}
		return q, nil
	}, reached, nil
}

// trendMoments is the reduced moments of the findings a trend reads.
//
// The moments are reduced before anything is joined to them: a scan opens one
// issue at every occurrence it reaches at the same instant, and on a real
// image 367,000 rows in range are 15,000 distinct moments. A DISTINCT over the
// joined rows reaches the same answer and is slower on PostgreSQL, because the
// join runs before it.
//
// The builds are reduced in chunks (chunked), one branch of one statement
// each, and the reductions are read once. A run is one build's, so a moment
// never spans two builds unless it has no run, and those are merged after.
// The group index holds every column read, so the engine reads the index
// alone and groups a chunk in memory. Reduced across builds at once, 15 builds
// of a real image grouped 3.6 million rows through a 232 MB sort on disk: 3.0
// s against 0.46 s on PostgreSQL (design-docs/analytics-measurements.md § Many
// builds). Only builds holding a finding open now or closed after the start
// are read.
func (s *Store) trendMoments(ctx context.Context, narrow trendNarrowing, within Within, builds []int64,
	since time.Time) ([]trendRow, error) {
	return s.momentsOf(ctx, narrow, within, builds, since, false, false)
}

// momentsOf is trendMoments, with each build's moments kept apart where
// byBuild is set: a trend by build date reads every build at its own moment,
// so one build's row must never stand for another's. With fixes, each moment
// also carries when its findings had a fixed version.
func (s *Store) momentsOf(ctx context.Context, narrow trendNarrowing, within Within, builds []int64,
	since time.Time, byBuild, fixes bool) ([]trendRow, error) {
	chunks, err := s.chunks(ctx, builds, `("f"."closed_at" IS NULL OR "f"."closed_at" > ?)`, since)
	if err != nil {
		return nil, err
	}
	narrowed := make([]*bun.SelectQuery, 0, len(chunks))
	for _, chunk := range chunks {
		one, err := narrow(ctx, s.buildMoments(chunk, byBuild, fixes),
			`("f"."closed_at" IS NULL OR "f"."closed_at" > ?)`, since)
		if err != nil {
			return nil, err
		}
		narrowed = append(narrowed, one)
	}
	var moments *bun.SelectQuery
	for _, one := range narrowed {
		if moments == nil {
			moments = one
		} else {
			moments = moments.UnionAll(one)
		}
	}
	if moments == nil {
		return nil, nil
	}
	var rows []trendRow
	outer := s.db.NewSelect()
	if fixes {
		outer = outer.ColumnExpr(`"grouped"."fix_unplaced" AS "fix_unplaced"`).
			ColumnExpr(`"grouped"."fixed_from" AS "fixed_from"`)
	}
	if err := outer.
		TableExpr(`(?) AS "grouped"`, moments).
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "grouped"."vulnerability_id"`).
		// This product's rating where it has stated one, folded to the words
		// that rank, as on the release chart beside it. An issue with no
		// published severity is stored as '' and a scanner's "unknown" is a
		// word of its own; the browser draws one unrated rung for both.
		Join(rating.For(rating.OnGrouped)).
		ColumnExpr(`"grouped"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`"grouped"."product_id" AS "product_id"`).
		ColumnExpr(`"grouped"."build_id" AS "build_id"`).
		ColumnExpr(`"grouped"."component_id" AS "component_id"`).
		ColumnExpr(rating.BandExpr+` AS "severity"`).
		ColumnExpr(`"grouped"."opened_at" AS "opened_at"`).
		ColumnExpr(`"grouped"."opened_run_id" AS "opened_run_id"`).
		ColumnExpr(`"grouped"."closed_at" AS "closed_at"`).
		ColumnExpr(`"grouped"."closed_because" AS "closed_because"`).
		ColumnExpr(`"grouped"."findings" AS "findings"`).
		Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("read what changed over time: %w", err)
	}
	rows = mergedMoments(rows, byBuild)
	if err := s.nameComponents(ctx, rows); err != nil {
		return nil, err
	}
	return chosen(rows, within), nil
}

// buildMoments is these builds' findings reduced to moments, before the
// narrowing applies: an issue at a component in one product, opened and
// closed at one moment each, by one run. With byBuild, each build's moments
// are its own. With fixes, each moment counts its findings that had a fixed
// version throughout and reads the earliest day one of the rest had one.
//
// The fix columns are outside the group index, so with fixes each finding is
// read from the table (design-docs/analytics-measurements.md § No-fix floor).
func (s *Store) buildMoments(builds []int64, byBuild, fixes bool) *bun.SelectQuery {
	group := `"f"."vulnerability_id", "f"."component_id", "f"."opened_at", "f"."opened_run_id", "f"."closed_at", "f"."closed_because", "st"."product_id"`
	build := `MIN("f"."build_id") AS "build_id"`
	if byBuild {
		group += `, "f"."build_id"`
		build = `"f"."build_id" AS "build_id"`
	}
	q := s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
		// The product, because the rating is this product's where it has
		// stated one.
		ColumnExpr(`"st"."product_id" AS "product_id"`).
		// Off the row, so a finding recorded or closed by hand, which has no
		// run, is on the chart.
		ColumnExpr(`"f"."opened_at" AS "opened_at"`).
		// The run, which says whether the row arrived with its build's first
		// scan.
		ColumnExpr(`"f"."opened_run_id" AS "opened_run_id"`).
		ColumnExpr(`"f"."closed_at" AS "closed_at"`).
		// Grouped on the stored reason: an absent and an empty reason fold to
		// one word, and the merge across builds reads them as one moment.
		ColumnExpr(`COALESCE("f"."closed_because", '') AS "closed_because"`).
		// The component, named below, because a version bump moves a finding
		// to another component of the same name.
		ColumnExpr(`"f"."component_id" AS "component_id"`).
		// The build, because a removal is an upload to one build.
		ColumnExpr(build).
		ColumnExpr(`COUNT(*) AS "findings"`).
		Where(`"f"."build_id" IN (?)`, bun.List(builds)).
		GroupExpr(group)
	if fixes {
		// A fixed version with no date it became available, and a fix state
		// the scanner did not give, are placed at no moment, so read as fixed
		// at every one.
		q = q.ColumnExpr(`SUM(CASE WHEN "f"."fix_state" IN (?, ?) THEN 0`+
			` WHEN "f"."fix_state" = ? AND "f"."fixed_at" IS NOT NULL THEN 0 ELSE 1 END) AS "fix_unplaced"`,
			NoFix, Unscheduled, FixedUpstream).
			ColumnExpr(`MIN(CASE WHEN "f"."fix_state" = ? THEN "f"."fixed_at" END) AS "fixed_from"`, FixedUpstream)
	}
	return q
}

// mergedMoments is rows with one row per moment, where reductions of several
// builds, or an absent and an empty reason, read one moment twice. The merged
// row counts every finding of both and names the lower build, as one
// reduction over both builds would. With byBuild, rows of two builds are two
// moments.
func mergedMoments(rows []trendRow, byBuild bool) []trendRow {
	type moment struct {
		vulnerability, component, product, build int64
		opened, run, closed                      int64
		isClosed                                 bool
		because                                  string
	}
	at := make(map[moment]int, len(rows))
	out := rows[:0]
	for _, row := range rows {
		key := moment{vulnerability: row.VulnerabilityID, component: row.ComponentID, product: row.ProductID,
			opened: row.OpenedAt.UnixNano(), run: -1, because: row.ClosedBecause}
		if byBuild {
			key.build = row.BuildID
		}
		if row.OpenedRunID != nil {
			key.run = *row.OpenedRunID
		}
		if row.ClosedAt != nil {
			key.closed, key.isClosed = row.ClosedAt.UnixNano(), true
		}
		if i, seen := at[key]; seen {
			out[i].Findings += row.Findings
			out[i].BuildID = min(out[i].BuildID, row.BuildID)
			out[i].FixUnplaced += row.FixUnplaced
			if row.FixedFrom != nil && (out[i].FixedFrom == nil || row.FixedFrom.Before(*out[i].FixedFrom)) {
				out[i].FixedFrom = row.FixedFrom
			}
			continue
		}
		at[key] = len(out)
		out = append(out, row)
	}
	return out
}

// identify sets each row's identifying name.
func identify(rows []trendRow) {
	known := map[int64]string{}
	for i := range rows {
		r := &rows[i]
		identifying, held := known[r.ComponentID]
		if !held {
			identifying = graph.IdentifyingFolded(r.Component, r.Name, r.Version, r.Purl)
			known[r.ComponentID] = identifying
		}
		r.Identifying = identifying
	}
}

// nameComponents puts on each row its component's names and identifying name,
// read once per component. Moments repeat a component once per build and run,
// 198,000 moments over 7,000 components for 15 builds of one image, and a
// name joined to each moment was read, allocated and parsed per moment: 1.2 s
// of a 1.9 s trend.
func (s *Store) nameComponents(ctx context.Context, rows []trendRow) error {
	seen := map[int64]bool{}
	var ids []int64
	for _, r := range rows {
		if !seen[r.ComponentID] {
			seen[r.ComponentID] = true
			ids = append(ids, r.ComponentID)
		}
	}
	type named struct {
		ID          int64  `bun:"id"`
		Component   string `bun:"component"`
		Name        string `bun:"name"`
		Version     string `bun:"version"`
		Purl        string `bun:"purl"`
		Identifying string `bun:"-"`
	}
	byID := make(map[int64]named, len(ids))
	for start := 0; start < len(ids); start += database.BatchSize {
		var read []named
		if err := s.db.NewSelect().
			TableExpr(`"component" AS "c"`).
			ColumnExpr(`"c"."id" AS "id"`).
			ColumnExpr(`"c"."name_folded" AS "component"`).
			ColumnExpr(`"c"."name" AS "name", "c"."version" AS "version"`).
			ColumnExpr(`COALESCE("c"."purl", '') AS "purl"`).
			Where(`"c"."id" IN (?)`, bun.List(ids[start:min(start+database.BatchSize, len(ids))])).
			Scan(ctx, &read); err != nil {
			return fmt.Errorf("name the components over time: %w", err)
		}
		for _, c := range read {
			c.Identifying = graph.IdentifyingFolded(c.Component, c.Name, c.Version, c.Purl)
			byID[c.ID] = c
		}
	}
	for i := range rows {
		r := &rows[i]
		c := byID[r.ComponentID]
		r.Component, r.Name, r.Version, r.Purl, r.Identifying = c.Component, c.Name, c.Version, c.Purl, c.Identifying
	}
	return nil
}

// chosen is the rows on components the narrowing chooses by identifier.
func chosen(rows []trendRow, within Within) []trendRow {
	if within.Purl.Empty() {
		return rows
	}
	out := rows[:0]
	for _, row := range rows {
		if within.keeps(row.Purl) {
			out = append(out, row)
		}
	}
	return out
}

// firstScans is, of the runs that opened a row after the window's start, the
// ones that were their build's first scan, with when each started. A first
// scan is a build's earliest run by start that did not fail.
func (s *Store) firstScans(ctx context.Context, rows []trendRow, since time.Time) (map[int64]time.Time, error) {
	seen := map[int64]bool{}
	var runs []int64
	for _, row := range rows {
		if row.OpenedRunID != nil && row.OpenedAt.After(since) && !seen[*row.OpenedRunID] {
			seen[*row.OpenedRunID] = true
			runs = append(runs, *row.OpenedRunID)
		}
	}
	type run struct {
		ID        int64     `bun:"id"`
		BuildID   int64     `bun:"build_id"`
		StartedAt time.Time `bun:"started_at"`
	}
	earliest := map[int64]run{}
	for start := 0; start < len(runs); start += database.BatchSize {
		chunk := runs[start:min(start+database.BatchSize, len(runs))]
		var read []run
		// Every run that did not fail, on the builds these runs belong to.
		if err := s.db.NewSelect().TableExpr(`"scan_run" AS "sr"`).
			ColumnExpr(`"sr"."id", "sr"."build_id", "sr"."started_at"`).
			Where(`"sr"."build_id" IN (?)`, s.db.NewSelect().TableExpr(`"scan_run" AS "of"`).
				ColumnExpr(`"of"."build_id"`).Where(`"of"."id" IN (?)`, bun.List(chunk))).
			Where(`COALESCE("sr"."failure", '') = ''`).
			Scan(ctx, &read); err != nil {
			return nil, fmt.Errorf("read the first scan of each build: %w", err)
		}
		for _, r := range read {
			was, ok := earliest[r.BuildID]
			if !ok || r.StartedAt.Before(was.StartedAt) || (r.StartedAt.Equal(was.StartedAt) && r.ID < was.ID) {
				earliest[r.BuildID] = r
			}
		}
	}
	out := map[int64]time.Time{}
	for _, r := range earliest {
		if seen[r.ID] {
			out[r.ID] = r.StartedAt
		}
	}
	return out, nil
}

// trendKey is what a trend counts: an issue at a component, by the component's
// identifying name, so one version replacing another is the same component
// (design-docs/data-model-components.md § The identifying name).
type trendKey struct {
	vulnerability int64
	component     string
}

func (k trendKey) less(o trendKey) bool {
	if k.vulnerability != o.vulnerability {
		return k.vulnerability < o.vulnerability
	}
	return k.component < o.component
}

func (r trendRow) key() trendKey {
	return trendKey{vulnerability: r.VulnerabilityID, component: r.Identifying}
}

// presentBefore is which of these issues at components had a finding in the
// scope closed at or before the window's start: present once, before the
// window.
//
// Asked by issue and answered by pair, because a statement naming each pair is
// a row-value list the engines spell differently. A pair nobody asked about is
// never looked up.
func (s *Store) presentBefore(ctx context.Context, narrow trendNarrowing, within Within, since time.Time,
	pairs []trendKey) (map[trendKey]*trendRow, error) {

	seen := map[int64]bool{}
	var issues []int64
	for _, p := range pairs {
		if !seen[p.vulnerability] {
			seen[p.vulnerability] = true
			issues = append(issues, p.vulnerability)
		}
	}
	out := map[trendKey]*trendRow{}
	for start := 0; start < len(issues); start += database.BatchSize {
		chunk := issues[start:min(start+database.BatchSize, len(issues))]
		q := s.db.NewSelect().
			TableExpr(`"finding" AS "f"`).
			Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
			Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
			Join(`JOIN "component" AS "pc" ON "pc"."id" = "f"."component_id"`).
			ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
			ColumnExpr(`"pc"."name_folded" AS "component"`).
			ColumnExpr(`"pc"."name" AS "name", "pc"."version" AS "version"`).
			ColumnExpr(`COALESCE("pc"."purl", '') AS "purl"`).
			// The last closure of each, because a return after a removal is
			// told by what removed it.
			ColumnExpr(`"f"."build_id" AS "build_id"`).
			ColumnExpr(`"f"."component_id" AS "component_id"`).
			ColumnExpr(`"f"."closed_at" AS "closed_at"`).
			ColumnExpr(`COALESCE("f"."closed_because", '') AS "closed_because"`).
			Where(`"f"."vulnerability_id" IN (?)`, bun.List(chunk)).
			GroupExpr(`"f"."vulnerability_id", "pc"."name_folded", "pc"."name", "pc"."version", "pc"."purl", "f"."build_id", "f"."component_id", "f"."closed_at", "f"."closed_because"`)
		q, err := narrow(ctx, q, `"f"."closed_at" <= ?`, since)
		if err != nil {
			return nil, err
		}
		var read []trendRow
		if err := q.Scan(ctx, &read); err != nil {
			return nil, fmt.Errorf("read which issues were present before the trend's window: %w", err)
		}
		identify(read)
		read = chosen(read, within)
		for i := range read {
			r := &read[i]
			if was := out[r.key()]; was == nil || r.ClosedAt.After(*was.ClosedAt) {
				out[r.key()] = r
			}
		}
	}
	return out, nil
}

// lastClosure is the row of an issue at a component that closed last at or
// before a moment, among those read in the window and the one closed before
// it, or nil where none closed then.
func lastClosure(rows []trendRow, before *trendRow, by time.Time) *trendRow {
	last := before
	for i := range rows {
		r := &rows[i]
		if r.ClosedAt == nil || r.ClosedAt.After(by) {
			continue
		}
		if last == nil || r.ClosedAt.After(*last.ClosedAt) {
			last = r
		}
	}
	return last
}

// removal is a component leaving a build.
type removal struct{ build, component int64 }

// sharpRemovals says, of the closures returns reverse, which were a removal by
// an upload that moved a sharp share of its build's inventory: the latest
// upload to take the component out of the build at or before the closure.
//
// Sharp is the rule the alert about an inventory that moved sharply applies,
// with its two settings, worked out from the inventories stored. A closure is
// tied to its upload through the build's graph: the component's node closed by
// the upload, which arrived before the closure. Only the uploads deciding a
// closure asked about are worked out, each build's in one comparison, and the
// graph is read no later than the latest of those closures. Every past closure
// of a returning component is read, so a build that removes nightly costs more
// as it ages (design-docs/analytics-measurements.md § Nightly removals).
func (s *Store) sharpRemovals(ctx context.Context, closures []*trendRow) (map[*trendRow]bool, error) {
	out := map[*trendRow]bool{}
	asked := map[removal][]*trendRow{}
	var builds, components []int64
	seenBuild, seenComponent := map[int64]bool{}, map[int64]bool{}
	var latest time.Time
	for _, r := range closures {
		if r == nil || r.ClosedAt == nil || Closure(r.ClosedBecause) != Removed {
			continue
		}
		at := removal{r.BuildID, r.ComponentID}
		asked[at] = append(asked[at], r)
		if r.ClosedAt.After(latest) {
			latest = *r.ClosedAt
		}
		if !seenBuild[r.BuildID] {
			seenBuild[r.BuildID] = true
			builds = append(builds, r.BuildID)
		}
		if !seenComponent[r.ComponentID] {
			seenComponent[r.ComponentID] = true
			components = append(components, r.ComponentID)
		}
	}
	if len(asked) == 0 {
		return out, nil
	}

	type closedNode struct {
		BuildID     int64     `bun:"build_id"`
		ComponentID int64     `bun:"component_id"`
		ScanID      int64     `bun:"closed_scan_id"`
		ReceivedAt  time.Time `bun:"received_at"`
	}
	uploads := map[removal][]closedNode{}
	for start := 0; start < len(components); start += database.BatchSize {
		chunk := components[start:min(start+database.BatchSize, len(components))]
		var read []closedNode
		if err := s.db.NewSelect().
			TableExpr(`"graph_node" AS "n"`).
			Join(`JOIN "scan" AS "sc" ON "sc"."id" = "n"."closed_scan_id"`).
			ColumnExpr(`"n"."build_id", "n"."component_id", "n"."closed_scan_id", "sc"."received_at"`).
			Where(`"n"."build_id" IN (?)`, bun.List(builds)).
			Where(`"n"."component_id" IN (?)`, bun.List(chunk)).
			Where(`"sc"."received_at" <= ?`, latest).
			GroupExpr(`"n"."build_id", "n"."component_id", "n"."closed_scan_id", "sc"."received_at"`).
			Scan(ctx, &read); err != nil {
			return out, fmt.Errorf("read which uploads removed what a trend counts back: %w", err)
		}
		for _, n := range read {
			at := removal{n.BuildID, n.ComponentID}
			if _, ok := asked[at]; ok {
				uploads[at] = append(uploads[at], n)
			}
		}
	}

	// Each closure's upload, and each build's uploads to work out.
	decided := map[*trendRow]int64{}
	deciding := map[int64][]int64{}
	seenScan := map[int64]bool{}
	for at, rows := range asked {
		for _, r := range rows {
			var by *closedNode
			for i, up := range uploads[at] {
				if !up.ReceivedAt.After(*r.ClosedAt) && (by == nil || up.ReceivedAt.After(by.ReceivedAt)) {
					by = &uploads[at][i]
				}
			}
			if by == nil {
				continue
			}
			decided[r] = by.ScanID
			if !seenScan[by.ScanID] {
				seenScan[by.ScanID] = true
				deciding[at.build] = append(deciding[at.build], by.ScanID)
			}
		}
	}
	if len(decided) == 0 {
		return out, nil
	}

	settings := setting.NewStore(s.db)
	share, err := settings.Count(ctx, setting.DeltaShare, setting.DefaultDeltaShare)
	if err != nil {
		return out, fmt.Errorf("read how much of a build may move: %w", err)
	}
	floor, err := settings.Count(ctx, setting.DeltaFloor, setting.DefaultDeltaFloor)
	if err != nil {
		return out, fmt.Errorf("read how few names are worth reporting: %w", err)
	}
	sharp := map[int64]bool{}
	graphs := graph.NewStore(s.db)
	for build, scans := range deciding {
		moved, err := graphs.Movements(ctx, build, scans)
		if err != nil {
			return out, err
		}
		for scan, m := range moved {
			sharp[scan] = m.Outsized(share, floor)
		}
	}
	for r, scan := range decided {
		out[r] = sharp[scan]
	}
	return out, nil
}
