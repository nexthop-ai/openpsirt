// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

// Grouping what is open by the thing that would answer it, rather than by the
// issue.
//
// Two reads that are the same shape and a different question from the findings
// list: one row per upstream bump with everything it would close, and one row
// per component with everything open against it.

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/rating"
	"github.com/nexthop-ai/openpsirt/internal/vercmp"
)

// PlannedUpgrade is one upstream bump and everything it would close.
//
// The unit a remediation is actually done in, which nothing here had: the same
// bump answers thousands of rows. On a real image 5,047 fixable rows are 271
// distinct bumps and one kernel bump closes 917 of them.
type PlannedUpgrade struct {
	// Fold is what a bump is *of*, and what everything under it is grouped by:
	// the source package at the version it was built at, in the ecosystem and
	// distribution it came from. Siblings collapse — curl, libcurl4t64 and
	// libcurl3t64 are one source package bumping once — and one source shipped
	// at two versions in one build stays two, which keying on the name alone
	// could not do.
	Fold string
	// Upstream is what to call it: the source package where one is recorded,
	// and the component's own name otherwise.
	Upstream string
	// From is the version in hand and To the version that fixes it, as
	// whoever packages the component wrote them. Never compared, only
	// grouped: comparing them needs an ordering per ecosystem this does not
	// have.
	From string
	To   string
	// Package is the operating system package To is a version of, where the
	// fix to take is a newer version of the package that installed the
	// components; empty where To is the components' own.
	Package string
	// Components are the names this upgrade covers, which is what makes a
	// upgrade keyed on an upstream readable — somebody declaring a curl bump
	// should see which packages it moves.
	Components []string
	// Issues is how many distinct vulnerabilities the bump closes, Occurrences
	// how many findings those sit at, and Builds how many builds of the
	// selection hold any of it.
	Issues      int
	Occurrences int
	Builds      int
	// In names those builds, which is what a declaration is offered against:
	// a bump is declared for releases, and the ones worth offering are the
	// ones that have it.
	In []Build
	// Urgency is the worst of what it closes. A upgrade is worth doing for
	// its worst member.
	Urgency int64
	// Severity is the band of its worst issue, as every severity sort ranks
	// it, or Unrated where that issue has no recognized word; ScoreCenti is
	// then that issue's score in hundredths, zero where it has none.
	Severity   string
	ScoreCenti int
	// Exploited says a feed reports somebody in the world using one of these,
	// and Incident that somebody recorded this product being attacked
	// through one. Different facts, so different flags: an upgrade carrying the
	// second is answering an incident.
	Exploited bool
	Incident  bool
}

// PlannedUpgrades groups what is fixable by the bump that would fix it.
//
// Presentation, like every other grouping here. One act still writes a
// row at every occurrence of every component; this only says which rows a
// person is answering at once.
//
// Only what has a fix: an upgrade is a version to move to, so a finding with no
// fixed version is not in one. That is the same population the fixable filter
// selects, and it is applied here rather than left to a caller, because a
// upgrade keyed on an empty version is one upgrade holding everything unfixable.
func (s *Store) PlannedUpgrades(ctx context.Context, subject access.Subject, scope Scope,
	limit, offset int, filter Filter) ([]PlannedUpgrade, int, error) {

	visible, buildIDs, err := s.listedIn(ctx, subject, scope, &filter)
	if err != nil || len(buildIDs) == 0 {
		return nil, 0, err
	}
	limit = database.AList.Of(limit)

	var rows []struct {
		Fold         string `bun:"fold"`
		Upstream     string `bun:"upstream"`
		From         string `bun:"shipped"`
		To           string `bun:"fixed_in"`
		Package      string `bun:"fixed_package"`
		Issues       int    `bun:"issues"`
		Occurrences  int    `bun:"places"`
		Builds       int    `bun:"builds"`
		Urgency      int64  `bun:"urgency"`
		Exploited    int    `bun:"exploited"`
		Incident     int    `bun:"incident"`
		Worst        int    `bun:"worst"`
		UnratedScore int    `bun:"unrated_score"`
		Total        int    `bun:"total"`
	}
	// The worst thing in the upgrade, as a rank rather than as a word, because
	// the four engines do not agree on how words order: the band every
	// severity sort ranks in, doubled, plus one where the worst issue carries
	// a recognized word. A rated issue wins a tie with an unrated one in its
	// band, and the low bit says which the label names. The worst unrated
	// score is the score of the worst issue whenever that issue is unrated,
	// since a higher unrated score could only rank higher.
	worst := "MAX(" + severityRank + " * 2 + CASE WHEN " + rating.Recognized + " THEN 1 ELSE 0 END)"
	unratedScore := `MAX(CASE WHEN ` + rating.Recognized + ` THEN 0 ELSE COALESCE("v"."score_centi", 0) END)`

	page := s.bumps(buildIDs, visible, filter).
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`).
		Join(rating.Here, filter.ProductID).
		ColumnExpr(FoldedOn + ` AS "fold"`).
		ColumnExpr(PerFold(SourceName) + ` AS "upstream"`).
		ColumnExpr(PerFold(SourceVersion) + ` AS "shipped"`).
		ColumnExpr(`"f"."fixed_in" AS "fixed_in"`).
		ColumnExpr(`"f"."fixed_package" AS "fixed_package"`).
		ColumnExpr(`COUNT(DISTINCT "f"."vulnerability_id") AS "issues"`).
		ColumnExpr(overParts.occurrences() + ` AS "places"`).
		ColumnExpr(`COUNT(DISTINCT "f"."build_id") AS "builds"`).
		ColumnExpr(overParts.peak() + ` AS "urgency"`).
		ColumnExpr(overParts.exploited() + ` AS "exploited"`).
		ColumnExpr(overParts.incident() + ` AS "incident"`).
		ColumnExpr(worst + ` AS "worst"`).
		ColumnExpr(unratedScore + ` AS "unrated_score"`).
		ColumnExpr(`COUNT(*) OVER () AS "total"`).
		// Worst first unless somebody asks otherwise, and every order is
		// through the allowlist above: the key selects a stored expression
		// and the direction selects one of two words written there.
		OrderExpr(plannedUpgradeSorted(filter)).
		Limit(int64(limit)).Offset(int64(offset))
	if err := page.Scan(ctx, &rows); err != nil {
		return nil, 0, fmt.Errorf("read what one bump would close: %w", err)
	}

	total := 0
	if len(rows) > 0 {
		total = rows[0].Total
	} else if total, err = s.countBumps(ctx, buildIDs, visible, filter); err != nil {
		return nil, 0, err
	}

	upgrades := make([]PlannedUpgrade, 0, len(rows))
	for _, row := range rows {
		upgrade := PlannedUpgrade{
			Fold:     row.Fold,
			Upstream: row.Upstream, From: row.From, To: row.To, Package: row.Package,
			Issues: row.Issues, Occurrences: row.Occurrences, Builds: row.Builds,
			Urgency:   row.Urgency,
			Exploited: row.Exploited == 1, Incident: row.Incident == 1,
		}
		if row.Worst%2 == 1 {
			upgrade.Severity = wordAt(row.Worst / 2)
		} else {
			upgrade.Severity, upgrade.ScoreCenti = Unrated, row.UnratedScore
		}
		upgrades = append(upgrades, upgrade)
	}
	if err := s.namesIn(ctx, buildIDs, visible, filter, upgrades); err != nil {
		return nil, 0, err
	}
	return upgrades, total, nil
}

// CountPlannedUpgrades is how many upgrades PlannedUpgrades would page through under the
// filter, without reading any of them.
func (s *Store) CountPlannedUpgrades(ctx context.Context, subject access.Subject, scope Scope,
	filter Filter) (int, error) {

	visible, buildIDs, err := s.listedIn(ctx, subject, scope, &filter)
	if err != nil || len(buildIDs) == 0 {
		return 0, err
	}
	return s.countBumps(ctx, buildIDs, visible, filter)
}

// listedIn authorizes a grouped list and resolves the builds it covers, then
// prepares the filter in its product. No builds is an empty list, and nothing
// more is read.
func (s *Store) listedIn(ctx context.Context, subject access.Subject, scope Scope,
	filter *Filter) ([]access.Visibility, []int64, error) {

	productID, visible, buildIDs, err := s.inScope(ctx, subject, scope, filter)
	if err != nil || len(buildIDs) == 0 {
		return nil, nil, err
	}
	if err := s.prepare(ctx, filter, []int64{productID}, false); err != nil {
		return nil, nil, err
	}
	return visible, buildIDs, nil
}

func (s *Store) countBumps(ctx context.Context, buildIDs []int64,
	visible []access.Visibility, filter Filter) (int, error) {

	// Counted over a derived table, named and quoted, because GROUPS is
	// reserved on MySQL 8.
	total, err := s.db.NewSelect().
		TableExpr(`(?) AS "bundled"`, s.bumps(buildIDs, visible, filter).ColumnExpr(FoldedOn)).
		Count(ctx)
	if err != nil {
		return 0, fmt.Errorf("count what the bumps are: %w", err)
	}
	return int(total), nil
}

// bumps is the planned-upgrade list's grouping in two levels. The first groups the
// open occurrences that name a fix by component, issue, build and the version
// that fixes it, narrowed as the findings list holds them; the second joins the
// component and groups by fold and version. The bump is the second level's key
// and everything it reports decomposes over the first: occurrences are summed,
// and the issues and the builds are distinct counts over far fewer rows.
func (s *Store) bumps(buildIDs []int64, visible []access.Visibility, filter Filter) *bun.SelectQuery {
	inner := occurrenceHeads(rowsOn(s.db, buildIDs, visible, filter.OpenOn)).
		// An upgrade is a version to move to.
		Where(`"f"."fixed_in" IS NOT NULL`).
		Where(`"f"."fixed_in" <> ?`, "").
		ColumnExpr(`"f"."component_id"`).
		ColumnExpr(`"f"."vulnerability_id"`).
		ColumnExpr(`"f"."build_id"`).
		ColumnExpr(`"f"."fixed_in"`).
		// The package a version is of, where it is one: the same version of
		// two packages is two upgrades.
		ColumnExpr(`COALESCE("f"."fixed_package", '') AS "fixed_package"`).
		GroupExpr(`"f"."component_id", "f"."vulnerability_id", "f"."build_id", "f"."fixed_in"`).
		GroupExpr(`COALESCE("f"."fixed_package", '')`)
	if filter.PlannedUpgradeSort == PlannedUpgradesByDeadline {
		// Under the column's own name, so the order reads the same.
		inner = inner.ColumnExpr(openDue + ` AS "due_at"`)
	}
	return s.db.NewSelect().
		TableExpr(`(?) AS "f"`, filter.asListed(s.db, inner, buildIDs, visible)).
		Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
		GroupExpr(FoldedOn + `, "f"."fixed_in", "f"."fixed_package"`)
}

// pullersOf is how many things pull a component in, given the distinct
// consumers counted and how many rows had none.
//
// A component nothing pulls in has no consumer to count distinctly, so the
// build itself is the one thing pulling it in.
func pullersOf(consumers, direct int) int {
	if direct > 0 {
		return consumers + 1
	}
	return consumers
}

// Build is one release and variant, by name.
type Build struct {
	BranchOrTag string
	Variant     string
}

// namesIn fills in which component names each upgrade on the page covers.
//
// A second statement over the page's upgrades rather than a string aggregate in
// the first: the four engines spell that three ways, and the one thing this
// needs is a list of names.
func (s *Store) namesIn(ctx context.Context, buildIDs []int64, visible []access.Visibility,
	filter Filter, upgrades []PlannedUpgrade) error {

	if len(upgrades) == 0 {
		return nil
	}
	var rows []struct {
		Fold        string `bun:"fold"`
		To          string `bun:"fixed_in"`
		Package     string `bun:"fixed_package"`
		Name        string `bun:"name"`
		BranchOrTag string `bun:"branch_or_tag"`
		Variant     string `bun:"variant"`
	}
	// The page's folds and the page's versions, as two lists, which is the
	// trade decorate makes: it admits a fold of one upgrade at the version of
	// another, and those rows are read and dropped, for the index. Then the
	// distinct components and builds under them, and only then their names.
	folds := make([]string, 0, len(upgrades))
	versions := make([]string, 0, len(upgrades))
	for _, upgrade := range upgrades {
		folds = append(folds, upgrade.Fold)
		versions = append(versions, upgrade.To)
	}
	// The folds' components are read first and named as a list. The first
	// level then groups the occurrences on the component, the build and the
	// version alone, and the fold is read from the component after: a
	// component has one fold, so the groups are the same. Named as a list,
	// PostgreSQL estimates the occurrences from the components' own statistics
	// and hashes them into groups, where joined to the component it expected
	// 690 occurrences a worker for 90,467 and sorted them on disk: 166 ms against
	// 287 ms for the kernel's fold, 271,400 occurrences in two builds.
	var components []int64
	if err := s.db.NewSelect().
		TableExpr(`"component" AS "c"`).
		ColumnExpr(`"c"."id"`).
		Where(FoldedOn+" IN (?)", bun.List(distinct(folds))).
		Scan(ctx, &components); err != nil {
		return fmt.Errorf("read which components a bump moves: %w", err)
	}
	inFolds, args := database.InAnyOf(`"f"."component_id"`, components)
	under := filter.aboutPage(s.db, rowsOn(s.db, buildIDs, visible, filter.OpenOn).
		Where(inFolds, args...).
		Where(`"f"."fixed_in" IN (?)`, bun.List(distinct(versions))).
		ColumnExpr(`"f"."fixed_in"`).
		ColumnExpr(`COALESCE("f"."fixed_package", '') AS "fixed_package"`).
		ColumnExpr(`"f"."component_id"`).
		ColumnExpr(`"f"."build_id"`).
		// The issue as well where the groups are restricted after grouping,
		// which asks it of each group.
		Apply(func(q *bun.SelectQuery) *bun.SelectQuery {
			if filter.keepsAboutPageAfterGrouping() {
				return q.ColumnExpr(`"f"."vulnerability_id"`).GroupExpr(`"f"."vulnerability_id"`)
			}
			return q
		}).
		GroupExpr(`"f"."component_id", "f"."build_id", "f"."fixed_in"`).
		GroupExpr(`COALESCE("f"."fixed_package", '')`), buildIDs, visible)
	q := s.db.NewSelect().
		TableExpr(`(?) AS "f"`, under).
		Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
		Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		Join(`JOIN "variant" AS "va" ON "va"."id" = "b"."variant_id"`).
		Join(graph.StatedJoin("sn", `"f"."build_id"`, `"f"."component_id"`)).
		ColumnExpr(FoldedOn + ` AS "fold"`).
		ColumnExpr(`"f"."fixed_in" AS "fixed_in"`).
		ColumnExpr(`"f"."fixed_package" AS "fixed_package"`).
		// As the build last stated it, its open node else its latest: a
		// list on a past day holds versions the build has since moved off,
		// and the row's name can be another product's. Read per inner group
		// rather than grouped on, since the fallback reads ungrouped columns;
		// repeated names are dropped below.
		ColumnExpr(graph.StatedName("sn", `"f"."build_id"`, `"f"."component_id"`, "c") + ` AS "name"`).
		ColumnExpr(`"st"."name" AS "branch_or_tag"`).
		ColumnExpr(`"va"."name" AS "variant"`)
	if err := q.Scan(ctx, &rows); err != nil {
		return fmt.Errorf("read which packages a bump moves: %w", err)
	}
	// In the order a reader scans them, so an upgrade names its packages and
	// its builds the same way on every read.
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.BranchOrTag != b.BranchOrTag {
			return a.BranchOrTag < b.BranchOrTag
		}
		return a.Variant < b.Variant
	})
	named := map[string][]string{}
	seen := map[string]bool{}
	in := map[string][]Build{}
	for _, row := range rows {
		at := row.Fold + "\x00" + row.To + "\x00" + row.Package
		if !seen[at+"\x00c\x00"+row.Name] {
			seen[at+"\x00c\x00"+row.Name] = true
			named[at] = append(named[at], row.Name)
		}
		if !seen[at+"\x00b\x00"+row.BranchOrTag+"\x00"+row.Variant] {
			seen[at+"\x00b\x00"+row.BranchOrTag+"\x00"+row.Variant] = true
			in[at] = append(in[at], Build{BranchOrTag: row.BranchOrTag, Variant: row.Variant})
		}
	}
	for i := range upgrades {
		at := upgrades[i].Fold + "\x00" + upgrades[i].To + "\x00" + upgrades[i].Package
		upgrades[i].Components = named[at]
		upgrades[i].In = in[at]
	}
	return nil
}

// ComponentGroups returns what is open against a build, gathered by the
// component it is open against rather than by the issue.
func (s *Store) ComponentGroups(ctx context.Context, subject access.Subject, scope Scope,
	limit, offset int, filter Filter) ([]ComponentGroup, int, error) {

	visible, buildIDs, err := s.listedIn(ctx, subject, scope, &filter)
	if err != nil || len(buildIDs) == 0 {
		return nil, 0, err
	}
	limit = database.AList.Of(limit)

	var rows []struct {
		ComponentID int64 `bun:"component_id"`
		Issues      int   `bun:"issues"`
		Occurrences int   `bun:"places"`
		Urgency     int64 `bun:"urgency"`
		Exploited   int   `bun:"exploited"`
		Incident    int   `bun:"incident"`
		Total       int   `bun:"total"`
	}
	page := s.byComponent(buildIDs, visible, filter).
		ColumnExpr(`"f"."component_id" AS "component_id"`).
		// Distinct issues rather than rows, because that is what the findings
		// list shows and therefore what hiding this component would remove
		// from it. The first level holds one row per issue.
		ColumnExpr(`COUNT(*) AS "issues"`).
		ColumnExpr(overParts.occurrences() + ` AS "places"`).
		ColumnExpr(overParts.peak() + ` AS "urgency"`).
		ColumnExpr(overParts.exploited() + ` AS "exploited"`).
		ColumnExpr(overParts.incident() + ` AS "incident"`).
		// The total rides on the page, as the findings list's does.
		ColumnExpr(`COUNT(*) OVER () AS "total"`).
		// The issue and this product's rating of it are joined only where the
		// order needs them, the way the findings list does it, and after the
		// first level has grouped the occurrences to one row per issue.
		Apply(func(q *bun.SelectQuery) *bun.SelectQuery {
			if by, known := order[filter.SortBy]; known && by.issue {
				return q.Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`).
					Join(rating.Here, filter.ProductID)
			}
			return q
		}).
		// By weight, not by urgency, unless asked. The question this view
		// answers is where the volume is, and making urgency the default
		// would reproduce the findings list at worse resolution — but "which
		// of these is worst" is the other question somebody reads this to
		// answer, and refusing to answer it sends them back to a list of six
		// thousand rows to find out.
		OrderExpr(componentOrder(filter)).
		Limit(int64(limit)).Offset(int64(offset))
	if err = page.Scan(ctx, &rows); err != nil {
		return nil, 0, fmt.Errorf("read what is open by component: %w", err)
	}

	total := 0
	if len(rows) > 0 {
		total = rows[0].Total
	} else if total, err = s.countByComponent(ctx, buildIDs, visible, filter); err != nil {
		return nil, 0, err
	}

	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ComponentID)
	}
	shipped, err := componentsNamed(ctx, s.db, ids, buildIDs)
	if err != nil {
		return nil, 0, err
	}

	upgrades, bands, err := s.readAboutPage(ctx, shipped, ids, buildIDs, visible, filter)
	if err != nil {
		return nil, 0, err
	}

	groups := make([]ComponentGroup, 0, len(rows))
	for _, row := range rows {
		group := ComponentGroup{
			Issues: row.Issues, Occurrences: row.Occurrences,
			Exploited: row.Exploited == 1, Incident: row.Incident == 1,
			Urgency:    row.Urgency,
			Upgrades:   upgrades[row.ComponentID],
			BySeverity: bands[row.ComponentID],
		}
		group.Worst = worstBand(group.BySeverity)
		// The scope is one product's builds.
		if named, ok := shipped.inProduct(row.ComponentID); ok {
			group.Component = named.Name
			group.Version = named.Version
			group.Upstream = named.UpstreamVersion
			group.UpstreamName = named.UpstreamName
			group.Ecosystem = graph.EcosystemOf(named.Purl)
			group.Namespace = graph.NamespaceOf(named.Purl)
		}
		groups = append(groups, group)
	}
	return groups, total, nil
}

// CountComponentGroups is how many rows ComponentGroups would page through
// under the filter, without reading any of them.
func (s *Store) CountComponentGroups(ctx context.Context, subject access.Subject, scope Scope,
	filter Filter) (int, error) {

	visible, buildIDs, err := s.listedIn(ctx, subject, scope, &filter)
	if err != nil || len(buildIDs) == 0 {
		return 0, err
	}
	return s.countByComponent(ctx, buildIDs, visible, filter)
}

func (s *Store) countByComponent(ctx context.Context, buildIDs []int64,
	visible []access.Visibility, filter Filter) (int, error) {

	total, err := s.db.NewSelect().
		TableExpr(`(?) AS "grouped"`,
			s.byComponent(buildIDs, visible, filter).ColumnExpr(`"f"."component_id"`)).
		Count(ctx)
	if err != nil {
		return 0, fmt.Errorf("count what is open by component: %w", err)
	}
	return int(total), nil
}

// byComponent is the by-component view's grouping in two levels: the open
// occurrences of the selection grouped by component and issue, narrowed as the
// findings list holds them, and those grouped again by component. A distinct
// count of issues per component is then a count of rows, which is what keeps
// the second level small. Everything the first level reads is in finding's
// covering index, the two exploitation flags included.
func (s *Store) byComponent(buildIDs []int64, visible []access.Visibility,
	filter Filter) *bun.SelectQuery {

	inner := occurrenceHeads(rowsOn(s.db, buildIDs, visible, filter.OpenOn)).
		ColumnExpr(`"f"."component_id"`).
		ColumnExpr(`"f"."vulnerability_id"`).
		GroupExpr(`"f"."component_id", "f"."vulnerability_id"`)
	// The two orders that read an aggregate of the occurrences, carried up under
	// the column's own name so the expression the order names reads the same.
	switch filter.SortBy {
	case ByAge:
		inner = inner.ColumnExpr(`MIN("f"."opened_at") AS "opened_at"`)
	case ByDeadline:
		inner = inner.ColumnExpr(openDue + ` AS "due_at"`)
	}
	return s.db.NewSelect().
		TableExpr(`(?) AS "f"`, filter.asListed(s.db, inner, buildIDs, visible)).
		GroupExpr(`"f"."component_id"`)
}

// PlannedUpgradeSortKey is which order the planned-upgrade list pages in.
//
// Its own vocabulary rather than the findings list's. An upgrade is one bump: it
// has an issue count and a build count, which a finding does not, and it has
// no age of its own. The two lists answer different questions, and an
// allowlist covering both would offer each of them keys that mean nothing
// there.
type PlannedUpgradeSortKey string

const (
	// PlannedUpgradesByUrgency is the default: an upgrade is worth doing for its worst
	// member, and one closing nine hundred low findings is not the one to do
	// before an upgrade closing one that is being exploited.
	PlannedUpgradesByUrgency PlannedUpgradeSortKey = "urgency"
	// PlannedUpgradesBySeverity is the worst rating in the upgrade, as the band rather
	// than the urgency — which puts what is being exploited in a band of its
	// own above every rating. An unrated issue ranks as severityRank ranks it,
	// below a rated issue in the same band.
	PlannedUpgradesBySeverity PlannedUpgradeSortKey = "severity"
	// PlannedUpgradesByIssues is how many distinct issues the bump closes, which is
	// the "what should I do this afternoon" order: on a seeded image one
	// kernel bump closed 4,485 of 8,377 open findings.
	PlannedUpgradesByIssues PlannedUpgradeSortKey = "issues"
	// PlannedUpgradesByOccurrences is how many findings those sit at.
	PlannedUpgradesByOccurrences PlannedUpgradeSortKey = "occurrences"
	// PlannedUpgradesByBuilds is how many builds of the selection hold any of it,
	// which is what says whether one bump is a release-wide job.
	PlannedUpgradesByBuilds PlannedUpgradeSortKey = "builds"
	// PlannedUpgradesByDeadline is the soonest deadline the bump would meet. An upgrade
	// with none sorts last whichever direction is asked for.
	PlannedUpgradesByDeadline PlannedUpgradeSortKey = "deadline"
)

// plannedUpgradeOrder is the expression each key sorts by, and whether it can have no
// value. Keyed by the constant rather than by a string a caller supplies: what
// reaches the statement is this map's value, never its lookup.
var plannedUpgradeOrder = map[PlannedUpgradeSortKey]struct {
	expr    string
	nothing bool
}{
	PlannedUpgradesByUrgency:     {expr: `"urgency"`},
	PlannedUpgradesBySeverity:    {expr: `"worst"`},
	PlannedUpgradesByIssues:      {expr: `"issues"`},
	PlannedUpgradesByOccurrences: {expr: `"places"`},
	PlannedUpgradesByBuilds:      {expr: `"builds"`},
	PlannedUpgradesByDeadline:    {expr: `MIN("f"."due_at")`, nothing: true},
}

// PlannedUpgradeSortKeys are the orders somebody may ask this list for, in the order
// they are offered.
//
// One list, as the findings list has one: the query parameter's enum is built
// from this at registration and the interface's own union is generated from
// the document that enum produces, so an order added here is offered and one
// removed here is refused.
func PlannedUpgradeSortKeys() []PlannedUpgradeSortKey {
	return []PlannedUpgradeSortKey{
		PlannedUpgradesByUrgency, PlannedUpgradesBySeverity, PlannedUpgradesByIssues,
		PlannedUpgradesByOccurrences, PlannedUpgradesByBuilds, PlannedUpgradesByDeadline,
	}
}

// byBump is the order an upgrade list has unless somebody asks for another, and
// the tie-break under every other order: two rows equal on the sorted column
// must not swap between pages.
const byBump = `"urgency" DESC, "issues" DESC, "upstream", "fixed_in", "fixed_package", "fold"`

// plannedUpgradeSorted is how the planned-upgrade list is ordered.
//
// Any field on the row worth ordering by can be asked for. The default ranking
// answers what should worry somebody; the others answer what to do this
// afternoon.
func plannedUpgradeSorted(filter Filter) string {
	by, asked := plannedUpgradeOrder[filter.PlannedUpgradeSort]
	if !asked {
		return byBump
	}
	return directed(by.expr, by.nothing, filter.Ascending) + ", " + byBump
}

// byWeight is where the volume is, which is the question the by-component view
// exists to answer and what it orders by unless somebody asks otherwise. It is
// also the tie-break under every other order, so that a page boundary is a
// boundary rather than a place rows move across.
const byWeight = `"issues" DESC, "places" DESC, "f"."component_id"`

// componentOrder is how the by-component view is ordered.
//
// Weight by default, and any of the keys the findings list takes on request —
// through the same allowlist and with the same direction, because this is the
// same population grouped one level up. The direction asked for applies to
// every key, so somebody asking which package has something due this week is
// told that, never which package has the most findings.
//
// The urgency is what is already read for the exploited flag, so asking for it
// costs nothing: exploited ranks in a band of its own above every severity,
// which is what "worst" means everywhere else here.
func componentOrder(filter Filter) string {
	if _, asked := order[filter.SortBy]; !asked {
		return byWeight
	}
	return orderedBy(filter, ByUrgency) + ", " + byWeight
}

// readAboutPage is where each component on a page could go and how the issues
// open against it were rated, read in one statement.
//
// One read for both, because each asks the list's kept groups of the same
// occurrences, and the kept groups are the list's whole grouping over the
// build: the components page under undecided spent 0.47 s of 1.73 s reading
// the ratings again. One read for the page rather than one per row: a page of
// fifty components on a real image is fifty round trips otherwise, for a
// column. The components are the page's, already read, which is where the
// ecosystem a version is ordered in comes from.
//
// The rating is per issue, so the issues are grouped first and only then
// joined to it, and an issue counts once in its component's band however many
// fixes its occurrences name. This product's rating where it has stated one,
// which is what every other surface judges a finding by. Read without it, the
// strip on each row would draw the published rating, and a product that had
// re-rated an issue would see its own decision in the list and the world's in
// the bars over it.
//
// Ranking by count alone is the wrong answer to the question this view asks.
// A package with forty-four issues outranks one with three criticals, and
// somebody reading it to decide what to look at next is told the opposite of
// what they need. The count is still the order, but the row says what the
// weight is made of, in distinct issues like the count beside it, so the parts
// sum to the whole rather than to the number of occurrences.
//
// Upgrades are ordered by how much they close, never by version. Comparing two
// versions needs an ordering per ecosystem this does not have, so the question
// "which of these is nearest" is one this cannot answer and does not pretend
// to. What it answers is which one closes the most, which is the question
// somebody choosing between them is actually asking.
func (s *Store) readAboutPage(ctx context.Context, shipped namedComponents, ids []int64,
	buildIDs []int64, visible []access.Visibility, filter Filter) (map[int64][]Candidate,
	map[int64]map[string]int, error) {

	if len(ids) == 0 {
		return nil, nil, nil
	}
	var rows []struct {
		ComponentID int64  `bun:"component_id"`
		Issue       int64  `bun:"vulnerability_id"`
		FixedIn     string `bun:"fixed_in"`
		Package     string `bun:"fixed_package"`
		Band        string `bun:"band"`
	}
	// Grouped to one row per issue and fix rather than per occurrence, because
	// a version has to be read out of that string before it can be counted, and
	// grouped rather than plain because the narrowing asks questions of the
	// occurrences under an issue, which are aggregates.
	pairs := rowsOn(s.db, buildIDs, visible, filter.OpenOn).
		ColumnExpr(`"f"."component_id"`).
		ColumnExpr(`"f"."vulnerability_id"`).
		ColumnExpr(`COALESCE("f"."fixed_in", '') AS "fixed_in"`).
		ColumnExpr(`COALESCE("f"."fixed_package", '') AS "fixed_package"`).
		Where(`"f"."component_id" IN (?)`, bun.List(ids)).
		GroupExpr(`"f"."component_id", "f"."vulnerability_id", COALESCE("f"."fixed_in", '')`).
		GroupExpr(`COALESCE("f"."fixed_package", '')`)
	query := s.db.NewSelect().
		TableExpr(`(?) AS "f"`, filter.aboutPage(s.db, pairs, buildIDs, visible)).
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`).
		Join(rating.Here, filter.ProductID).
		ColumnExpr(`"f"."component_id" AS "component_id"`).
		ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`"f"."fixed_in" AS "fixed_in"`).
		ColumnExpr(`"f"."fixed_package" AS "fixed_package"`).
		ColumnExpr(rating.EffectiveExpr + ` AS "band"`).
		// In one order on every read, so an unorderable set of upgrades comes
		// back the same way twice.
		OrderExpr(`"f"."component_id", "f"."vulnerability_id", "f"."fixed_in", "f"."fixed_package"`)
	if err := query.Scan(ctx, &rows); err != nil {
		return nil, nil, fmt.Errorf("read where each component could go and how it was rated: %w", err)
	}
	bands := make(map[int64]map[string]int, len(ids))
	rated := map[[2]int64]bool{}
	// By component and the package a version is of: a newer version of the
	// installing package is ordered by the Debian ordering, apart from the
	// component's own versions.
	type fixesOf struct {
		component int64
		pkg       string
	}
	per := map[fixesOf][]namedFix{}
	scheme := map[fixesOf]vercmp.Scheme{}
	for _, row := range rows {
		if at := [2]int64{row.ComponentID, row.Issue}; !rated[at] {
			rated[at] = true
			// Folded through the one place that says which words are real: a
			// scanner's "unknown" and no rating at all are the same state, and
			// two rows for it is two names for one nothing.
			if bands[row.ComponentID] == nil {
				bands[row.ComponentID] = map[string]int{}
			}
			bands[row.ComponentID][BandOf(row.Band)]++
		}
		// A finding with nothing to move to contributes no upgrade. It is not
		// absent from the view: it is a row with an empty column, which is the
		// population that needs a decision rather than a bump.
		versions := versionsIn(row.FixedIn)
		if len(versions) == 0 {
			continue
		}
		at := fixesOf{row.ComponentID, row.Package}
		per[at] = append(per[at], namedFix{issue: row.Issue, versions: versions})
		scheme[at] = vercmp.SchemeOf(graph.EcosystemOf(shipped.rows[row.ComponentID].Purl))
		if row.Package != "" {
			scheme[at] = vercmp.Debian
		}
	}
	// The component's own versions first, then each package's, by name.
	keys := slices.SortedFunc(maps.Keys(per), func(a, b fixesOf) int {
		return cmp.Or(cmp.Compare(a.component, b.component), cmp.Compare(a.pkg, b.pkg))
	})
	upgrades := make(map[int64][]Candidate, len(per))
	for _, at := range keys {
		candidates := candidatesFrom(per[at], scheme[at])
		for i := range candidates {
			candidates[i].Package = at.pkg
		}
		upgrades[at.component] = append(upgrades[at.component], candidates...)
	}
	return upgrades, bands, nil
}

// namedFix is one issue and every version its fix names, or a set of issues
// that all name one fix.
//
// Entries sharing a key are counted once however many there are, as the
// issues the entry stands for. Issues is that number, and zero is one.
type namedFix struct {
	issue    int64
	issues   int
	versions []string
}

// versionsIn reads the versions out of what a scanner recorded as the fix.
//
// Separated by commas, which is how the producers that name several spell it.
// Anything empty is dropped rather than becoming a candidate nobody can move to.
func versionsIn(fixedIn string) []string {
	parts := strings.Split(fixedIn, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// total is how many issues the entries a candidate reaches stand for.
func total(entries map[int64]int) int {
	n := 0
	for _, issues := range entries {
		n += issues
	}
	return n
}

// candidatesFrom turns what the findings name into the versions a build could
// move to, with what each release fixed and what reaching it would close.
func candidatesFrom(found []namedFix, scheme vercmp.Scheme) []Candidate {
	// Every version anybody named, in the order first seen so that an
	// unorderable set still comes back the same way twice.
	var versions []string
	seen := map[string]bool{}
	for _, one := range found {
		for _, v := range one.versions {
			if !seen[v] {
				seen[v] = true
				versions = append(versions, v)
			}
		}
	}

	// Ordered where these versions could actually be ordered, not merely where
	// the ecosystem has an ordering. A runtime published through a language
	// index and naming itself after its own toolchain has the scheme and not
	// the spelling, and one version the comparison refuses makes the whole set
	// unrankable — a list ordered except for the entry nobody could place is
	// not ordered.
	ordered := scheme != vercmp.Unordered
	for _, v := range versions {
		if _, ok := vercmp.Order(scheme, v, v); !ok {
			ordered = false
			break
		}
	}

	if !ordered {
		scheme = vercmp.Unordered
	}
	out := make([]Candidate, 0, len(versions))
	for _, candidate := range versions {
		here, reached := map[int64]int{}, map[int64]int{}
		for _, one := range found {
			for _, v := range one.versions {
				if v == candidate {
					here[one.issue] = max(one.issues, 1)
				}
				if vercmp.Reaches(scheme, candidate, v) {
					reached[one.issue] = max(one.issues, 1)
				}
			}
		}
		out = append(out, Candidate{
			To: candidate, FixedHere: total(here), Reached: total(reached), Ordered: ordered,
		})
	}

	// Furthest along first where that can be said, so the version worth taking
	// leads. Ranked on what a release fixed instead, the newest lands wherever
	// its own count happens to put it, which on a maintained line is near the
	// bottom.
	sort.SliceStable(out, func(i, j int) bool {
		if ordered {
			if cmp, ok := vercmp.Order(scheme, out[i].To, out[j].To); ok && cmp != 0 {
				return cmp > 0
			}
		}
		if out[i].Reached != out[j].Reached {
			return out[i].Reached > out[j].Reached
		}
		return out[i].To < out[j].To
	})
	return out
}
