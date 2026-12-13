// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"cmp"
	"context"
	"fmt"
	"slices"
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
	// Components keeps what is open against components of these names, at
	// any version, or leaves it out where LeaveComponents is set. A name
	// ending in `*` chooses every name starting with the text before it.
	Components      []string
	LeaveComponents bool
	// Beneath is what sits at one of these components or anywhere under one,
	// by the components' identifiers, resolved by the caller in the one build
	// the scope holds. A subtree is a walk over one build's edges, so it is
	// answerable only where the selection names exactly one build. Empty is no
	// narrowing.
	Beneath []int64
	// Purls keeps what is open against components whose package identifier
	// one of the prefixes chooses, at any version, or leaves it out where
	// LeavePurls is set. A component with no identifier is chosen by no
	// prefix, so leaving prefixes out keeps it. Tested on each row read, never
	// placed in a statement.
	Purls      []graph.PurlPrefix
	LeavePurls bool
}

// keeps says whether a row read is on a component the narrowing chooses by its
// identifier.
func (w Within) keeps(purl string) bool {
	if len(w.Purls) == 0 {
		return true
	}
	matched := slices.ContainsFunc(w.Purls, func(p graph.PurlPrefix) bool { return p.Matches(purl) })
	return matched != w.LeavePurls
}

// byPurl is whether the narrowing tests each row's identifier.
func (w Within) byPurl() bool { return len(w.Purls) > 0 }

// chooses is whether the narrowing keeps packages by name or identifier,
// which a chart names: leaving packages out chooses none to name.
func (w Within) chooses() bool {
	return len(w.Components) > 0 && !w.LeaveComponents || len(w.Purls) > 0 && !w.LeavePurls
}

// componentNames is the names asked for, trimmed, each folded where it is
// compared.
func (w Within) componentNames() []string {
	out := make([]string, 0, len(w.Components))
	for _, name := range w.Components {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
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
	// Published is the issue's publication date, read for the trend by build
	// date alone; nil where the issue has none.
	Published *time.Time `bun:"published_at"`
}

// fixedAt is whether one of the moment's findings had a fixed version at a
// moment. A fix dated to a day is available from that day's end.
func (r trendRow) fixedAt(at time.Time) bool {
	return r.FixUnplaced > 0 || r.FixedFrom != nil && r.FixedFrom.Before(at)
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
	var held string
	var heldArgs []any
	names := within.componentNames()
	if len(names) > 0 {
		held, heldArgs = namesWhere(`"c"."name_folded"`, names)
	}
	if len(names) > 0 && (all || len(products) > 0) {
		var err error
		condition, args := namesWhere(`"n"."name_folded"`, names)
		if stated, err = statedAs(ctx, s.db, products, all, condition, args...); err != nil {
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
			Apply(countedHere).
			Where(when, args...)
		// What a subject may read is decided per finding, so every narrowing
		// applies before the occurrences are reduced.
		q = scope.Narrow(onlyReadable(q, subject, products, all))
		// A component name is matched at any version: a chart of one version
		// of one package is a chart of a moment. Left out, the row's name and
		// every stated one are left out apart, as the findings list leaves
		// them out.
		if len(names) > 0 && !within.LeaveComponents {
			q = q.Where(`"f"."component_id" IN (?)`, namedOrStated(q, stated, held, heldArgs...))
		}
		if len(names) > 0 && within.LeaveComponents {
			q = q.Where(`"f"."component_id" NOT IN (?)`,
				componentsWhere(q, held, heldArgs...))
			if len(stated) > 0 {
				q = q.Where(`"f"."component_id" NOT IN (?)`, bun.List(stated))
			}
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

// momentsOf is the reduced moments of the findings a selection's trend reads,
// open at or after since, of the issues asked for where issues is not nil.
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
//
// Each build's moments are kept apart where byBuild is set: a trend by build
// date reads every build at its own moment, so one build's row must never
// stand for another's. With fixes, each moment also carries when its findings
// had a fixed version.
func (s *Store) momentsOf(ctx context.Context, narrow trendNarrowing, within Within, builds []int64,
	since time.Time, byBuild, fixes bool, issues []int64) ([]trendRow, error) {
	if issues != nil && len(issues) == 0 {
		return nil, nil
	}
	chunks, err := s.chunks(ctx, builds, `("f"."closed_at" IS NULL OR "f"."closed_at" > ?)`, since)
	if err != nil {
		return nil, err
	}
	// The issues asked for, in batches; nil is one read of every issue.
	batches := [][]int64{nil}
	if issues != nil {
		batches = batches[:0]
		for start := 0; start < len(issues); start += database.BatchSize {
			batches = append(batches, issues[start:min(start+database.BatchSize, len(issues))])
		}
	}
	var rows []trendRow
	for _, batch := range batches {
		read, err := s.readMoments(ctx, narrow, chunks, since, byBuild, fixes, batch)
		if err != nil {
			return nil, err
		}
		rows = append(rows, read...)
	}
	rows = mergedMoments(rows, byBuild)
	if err := s.nameComponents(ctx, rows); err != nil {
		return nil, err
	}
	return byKey(chosen(rows, within)), nil
}

// byKey is rows in the order of their issue at a component, each key's rows
// in the order read. The reads group with the opening time first, so the rows
// arrive in no order of their key, and the walks over them sort by it; the
// keys are sorted here and each row moved once, because a row is wide: sorted
// by moving rows, a burndown of the chart estate spent 0.21 s of 1.14 s on
// PostgreSQL (design-docs/analytics-measurements.md § Moments from the group
// index).
func byKey(rows []trendRow) []trendRow {
	keys := make([]trendKey, len(rows))
	at := make([]int32, len(rows))
	for i := range rows {
		keys[i], at[i] = rows[i].key(), int32(i) //nolint:gosec // a read holds far fewer rows than an int32 counts
	}
	slices.SortStableFunc(at, func(a, b int32) int { return keys[a].compare(keys[b]) })
	out := make([]trendRow, len(rows))
	for i, from := range at {
		out[i] = rows[from]
	}
	return out
}

// readMoments is one read of the reduced moments of the builds' chunks, kept
// to the issues asked for where any are.
func (s *Store) readMoments(ctx context.Context, narrow trendNarrowing, chunks [][]int64, since time.Time,
	byBuild, fixes bool, issues []int64) ([]trendRow, error) {
	var moments *bun.SelectQuery
	for _, chunk := range chunks {
		one := s.buildMoments(chunk, byBuild, fixes)
		if issues != nil {
			one = one.Where(`"f"."vulnerability_id" IN (?)`, bun.List(issues))
		}
		one, err := narrow(ctx, one, `("f"."closed_at" IS NULL OR "f"."closed_at" > ?)`, since)
		if err != nil {
			return nil, err
		}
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
	if byBuild {
		// A trend by build date counts an issue from its publication where
		// that is after the build time and before its first sighting
		// (design-docs/analytics-program.md § Build date axis).
		outer = outer.ColumnExpr(`"v"."published_at" AS "published_at"`)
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
	return rows, nil
}

// buildMoments is these builds' findings reduced to moments, before the
// narrowing applies: an issue at a component in one product, opened and
// closed at one moment each, by one run. With byBuild, each build's moments
// are its own. With fixes, each moment counts its findings that had a fixed
// version throughout and reads the earliest day one of the rest had one.
//
// The group index holds the fix columns, so with fixes the moments are still
// read from the index alone (design-docs/analytics-measurements.md § A
// twenty-two build estate).
//
// The opening time leads the grouping, because no index follows the build
// with it. Grouped with the issue first, SQLite reads a build through the
// index on the run that opened each finding, for the order it gives the
// issue, and fetches every finding from the table: 4.5 s against 2.0 s for
// the demo's moments. Grouped with the closing time first, PostgreSQL sorts
// further on the group index's order, 510 to 531 ms against 491 to 500 for a
// burndown's (design-docs/analytics-measurements.md § Moments from the group
// index).
func (s *Store) buildMoments(builds []int64, byBuild, fixes bool) *bun.SelectQuery {
	group := `"f"."opened_at", "f"."vulnerability_id", "f"."component_id", "f"."opened_run_id", "f"."closed_at", "f"."closed_because", "st"."product_id"`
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
		q = q.ColumnExpr(`SUM(CASE WHEN "f"."fix_state" IN (?) THEN 0`+
			` WHEN "f"."fix_state" = ? AND "f"."fixed_at" IS NOT NULL THEN 0 ELSE 1 END) AS "fix_unplaced"`,
			bun.List(noVersionToTake), FixedUpstream).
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
	if !within.byPurl() {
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

func (k trendKey) compare(o trendKey) int {
	if c := cmp.Compare(k.vulnerability, o.vulnerability); c != 0 {
		return c
	}
	return strings.Compare(k.component, o.component)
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
//
// The closures are reduced on the finding's own columns, the latest of each
// build, component and reason, and named after: grouped on the component's
// names, PostgreSQL sorted every closed finding of the issues on disk.
//
// The issues are named presentBeforeIssues to a statement. Every statement
// reads each build's whole history before the window, the issues being a
// filter on it, so a statement per BatchSize issues read that history once
// per batch: four statements of 485 ms together against one of 234 ms for a
// 12-week backlog of the chart estate on PostgreSQL
// (design-docs/analytics-measurements.md § Closures before the window).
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
	per := presentBeforeIssues
	if s.presentBeforeIssues > 0 {
		per = s.presentBeforeIssues
	}
	out := map[trendKey]*trendRow{}
	for start := 0; start < len(issues); start += per {
		chunk := issues[start:min(start+per, len(issues))]
		q := s.db.NewSelect().
			TableExpr(`"finding" AS "f"`).
			Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
			Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
			ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
			// The last closure of each, because a return after a removal is
			// told by what removed it.
			ColumnExpr(`"f"."build_id" AS "build_id"`).
			ColumnExpr(`"f"."component_id" AS "component_id"`).
			ColumnExpr(`MAX("f"."closed_at") AS "closed_at"`).
			ColumnExpr(`COALESCE("f"."closed_because", '') AS "closed_because"`).
			Where(`"f"."vulnerability_id" IN (?)`, bun.List(chunk)).
			GroupExpr(`"f"."vulnerability_id", "f"."build_id", "f"."component_id", "f"."closed_because"`)
		q, err := narrow(ctx, q, `"f"."closed_at" <= ?`, since)
		if err != nil {
			return nil, err
		}
		var read []trendRow
		if err := q.Scan(ctx, &read); err != nil {
			return nil, fmt.Errorf("read which issues were present before the trend's window: %w", err)
		}
		if err := s.nameComponents(ctx, read); err != nil {
			return nil, err
		}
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

// presentBeforeIssues is how many issues one read of the closures before a
// window names. A list of 10,000 identifiers is about 100 KB of statement,
// far inside the smallest cap database.BatchSize describes.
const presentBeforeIssues = 20 * database.BatchSize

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
