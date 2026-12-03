// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build measure

package finding_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	world "github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/query"
	"github.com/nexthop-ai/openpsirt/internal/sbom/sbomtest"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

// The shape of an estate whose history outweighs what is open: one product of
// variants of one branch, a few of them large builds carrying years of closed
// history, the rest small ones carrying a little, and a kernel whose
// occurrence identity holds thousands of issues in every build with one
// decision standing at it. The counts are at scale one, and divided by
// OPENPSIRT_TEST_ESTATE_DIVISOR, which is ten where it is unset.
const (
	estateBuilds = 22
	// estateLarge is how many of the builds are large.
	estateLarge = 3
	// estateLargeOpen and estateLargeClosed are a large build's open and
	// closed findings, estateSmallOpen and estateSmallClosed a small one's.
	estateLargeOpen   = 190_000
	estateLargeClosed = 1_360_000
	estateSmallOpen   = 62_000
	estateSmallClosed = 118_000
	// estateComponents is how many of the image's packages hold findings.
	estateComponents = 1000
	// estateKernelOpen is how many issues are open at the kernel in each
	// build, and estateKernelShare the share of closed findings, one in this
	// many, that are the kernel's.
	estateKernelOpen  = 4000
	estateKernelShare = 25
	// estateIssues is the issues the rest are drawn from, and estateFixed
	// the issues fixed everywhere, which only the last generations closed.
	estateIssues = 20_000
	estateFixed  = 2000
	// estateOccurrences is how many occurrences each piece of work is at
	// outside the kernel: the package's own, and the rest through as many
	// packages that consume it.
	estateOccurrences = 7
	// estateGenerations is how many generations of closed findings stand
	// behind what is open, each opening twenty days before the next and
	// closing between a night and six weeks after it opened, at a scan of its build.
	estateGenerations = 30
)

// estateDivisor is what every count above is divided by.
func estateDivisor(t *testing.T) int {
	t.Helper()
	held := os.Getenv("OPENPSIRT_TEST_ESTATE_DIVISOR")
	if held == "" {
		return 10
	}
	n, err := strconv.Atoi(held)
	if err != nil || n <= 0 {
		t.Fatalf("OPENPSIRT_TEST_ESTATE_DIVISOR is %q, want a positive whole number", held)
	}
	return n
}

// scrambled is a fixed scrambling of n, so a column takes many values without a
// pattern a planner's sample could follow.
func scrambled(n int) int { return int(uint64(n) * 2654435761 % (1 << 32) >> 8) } //nolint:gosec // n is a small non-negative index

// estate is the seeded estate and what a measurement reads it as.
type estate struct {
	w        *world.World
	builds   []*catalog.Build
	kernel   string
	reader   access.Subject
	triager  access.Subject
	findings int
	open     int
}

// seedEstate writes the estate into db.
func seedEstate(t *testing.T, db *database.DB) *estate {
	t.Helper()
	ctx := t.Context()
	divisor := estateDivisor(t)
	doc := sbomtest.FullSizeImage(t)
	w := world.New(t, db)
	store := finding.NewStore(db.DB)
	now := time.Now().UTC().Truncate(time.Microsecond)
	day := 24 * time.Hour
	seeded := time.Now()

	out := &estate{w: w, builds: []*catalog.Build{w.Build}}
	for b := 1; b < estateBuilds; b++ {
		variant := w.DeclareVariant(w.Product, fmt.Sprintf("variant-%02d", b), true)
		out.builds = append(out.builds, w.BuildFor(w.Branch, variant))
	}
	// Each build was uploaded twice: an earlier inventory holding every
	// package at an older version, and the one it holds now. Closed history
	// stands at the older versions, which the build no longer holds.
	snap := doc.Snapshot(graph.Described{Name: "sonic", Version: "1.0"})
	older := func(c graph.Described) graph.Described {
		if c.Purl == "" {
			return c
		}
		was := c
		was.Version = "0." + c.Version
		was.Purl = strings.Replace(c.Purl, "@"+c.Version, "@"+was.Version, 1)
		if was.UpstreamVersion != "" {
			was.UpstreamVersion = "0." + was.UpstreamVersion
		}
		return was
	}
	earlier := graph.Snapshot{Root: snap.Root}
	for _, c := range snap.Components {
		earlier.Components = append(earlier.Components, older(c))
	}
	for _, d := range snap.Dependencies {
		earlier.Dependencies = append(earlier.Dependencies,
			graph.Dependency{Parent: older(d.Parent), Child: older(d.Child), Kind: d.Kind})
	}
	uploads := ingest.NewStore(db.DB)
	for b, build := range out.builds {
		for i, held := range []graph.Snapshot{earlier, snap} {
			scan, _, err := uploads.Record(ctx, ingest.Arriving{
				BuildID: build.ID, ContentHash: fmt.Sprintf("estate-%d-%d", b, i),
				BuiltAt: now.Add(-time.Duration(b+1+(1-i)*300) * day), ParserVersion: "measure",
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := world.ApplyGraph(ctx, db.DB, build.ID, scan.ID, held); err != nil {
				t.Fatal(err)
			}
			if err := uploads.Made(ctx, scan.ID, len(held.Components), len(held.Components), ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	purls := map[string]int64{}
	{
		var all []struct {
			ID   int64  `bun:"id"`
			Purl string `bun:"purl"`
		}
		if err := db.DB.NewSelect().TableExpr(`"component" AS "c"`).ColumnExpr(`"c"."id", "c"."purl"`).
			Where(`"c"."purl" <> ''`).Scan(ctx, &all); err != nil {
			t.Fatal(err)
		}
		for _, c := range all {
			purls[c.Purl] = c.ID
		}
	}
	wasID := map[string]int64{}
	for _, c := range snap.Components {
		if c.Purl != "" {
			wasID[c.Purl] = purls[older(c).Purl]
		}
	}

	var components []struct {
		ID       int64  `bun:"id"`
		Identity string `bun:"identity"`
		Name     string `bun:"name"`
		Purl     string `bun:"purl"`
	}
	if err := db.DB.NewSelect().TableExpr(`"component" AS "c"`).
		ColumnExpr(`"c"."id", "c"."identity", "c"."name", "c"."purl"`).
		Where(`"c"."purl" <> ''`).OrderExpr(`"c"."id"`).
		Scan(ctx, &components); err != nil {
		t.Fatal(err)
	}
	held := map[string]bool{}
	for _, c := range snap.Components {
		held[c.Purl] = true
	}
	components = slices.DeleteFunc(components, func(c struct {
		ID       int64  `bun:"id"`
		Identity string `bun:"identity"`
		Name     string `bun:"name"`
		Purl     string `bun:"purl"`
	}) bool {
		return !held[c.Purl]
	})
	kernelAt := slices.IndexFunc(components, func(c struct {
		ID       int64  `bun:"id"`
		Identity string `bun:"identity"`
		Name     string `bun:"name"`
		Purl     string `bun:"purl"`
	}) bool {
		return strings.Contains(c.Purl, "/linux-image-")
	})
	if kernelAt < 0 || len(components) < estateComponents+1 {
		t.Fatalf("the image holds %d packages and kernel at %d, so this is not the shape it models",
			len(components), kernelAt)
	}
	kernel := components[kernelAt]
	out.kernel = kernel.Name
	components = slices.Delete(components, kernelAt, kernelAt+1)
	consumers := components[estateComponents:]
	components = components[:estateComponents]
	// occurrence is the kth occurrence of a piece of work at the cth
	// package, at its older version where was is set: its own, then through
	// a package holding no work. An occurrence keeps its identity across
	// versions.
	occurrence := func(f *finding.Finding, c, k int, was bool) {
		one := components[c]
		f.ComponentID = one.ID
		if was {
			f.ComponentID = wasID[one.Purl]
		}
		if k == 0 {
			f.OccurrenceIdentity = one.Identity
			return
		}
		through := consumers[(c*estateOccurrences+k)%len(consumers)]
		hashed := sha256.Sum256([]byte(one.Identity + "/" + through.Identity))
		f.ConsumerID, f.OccurrenceIdentity = &through.ID, hex.EncodeToString(hashed[:])
	}

	kernelIssues := estateKernelOpen / divisor
	var names []finding.Named
	fixedIssues := estateFixed / divisor
	for i := range kernelIssues + estateIssues/divisor + fixedIssues {
		names = append(names, finding.Named{Identifier: fmt.Sprintf("CVE-2030-%06d", i),
			Severity: []string{"critical", "high", "medium", "low"}[scrambled(i)%4]})
	}
	interned, err := finding.NewVulnerabilities(db.DB).Intern(ctx, names)
	if err != nil {
		t.Fatal(err)
	}
	issueIDs := make([]int64, len(names))
	for i, n := range names {
		issueIDs[i] = interned[n.Identifier]
	}
	// Nine issues in ten carry a publication date, a week to a year before
	// they first opened.
	for i, id := range issueIDs {
		if scrambled(i)%10 == 0 {
			continue
		}
		if _, err := db.DB.NewUpdate().Table("vulnerability").
			Set(`"published_at" = ?`, now.Add(-time.Duration(620+scrambled(i)%365)*day)).
			Set(`"dates_asked_at" = ?`, now).
			Where(`"id" = ?`, id).Exec(ctx); err != nil {
			t.Fatal(err)
		}
	}
	others := len(issueIDs) - kernelIssues - fixedIssues
	closures := []finding.Closure{finding.Upgraded, finding.Upgraded, finding.Upgraded, finding.Upgraded,
		finding.Upgraded, finding.Removed, finding.Removed, finding.Revised, finding.Superseded,
		finding.Unexplained}

	for b, build := range out.builds {
		open, closed := estateSmallOpen/divisor, estateSmallClosed/divisor
		if b < estateLarge {
			open, closed = estateLargeOpen/divisor, estateLargeClosed/divisor
		}
		runs := make([]int64, estateGenerations+1)
		for g := range runs {
			run, err := store.Begin(ctx, finding.Run{BuildID: build.ID, Scanner: "measure", RanHere: true})
			if err != nil {
				t.Fatal(err)
			}
			runs[g] = run.ID
		}
		// A scan of the build on the kth night before now: every finding a
		// scan opens or closes carries its instant, and each build is scanned
		// at its own minute and a few seconds either side of it.
		night := func(k int) time.Time {
			return now.Add(-time.Duration(k)*day - time.Duration(b)*time.Minute -
				time.Duration(scrambled(k*31+b)%600)*time.Second)
		}
		var rows []finding.Finding
		flush := func() {
			t.Helper()
			if err := database.InBatches(ctx, db.DB, rows); err != nil {
				t.Fatal(err)
			}
			out.findings += len(rows)
			rows = rows[:0]
		}
		add := func(f finding.Finding) {
			f.BuildID, f.Kind, f.Visibility = build.ID, finding.Vulnerable, access.Public
			rows = append(rows, f)
			if len(rows) == 20_000 {
				flush()
			}
		}
		// What is open: every kernel issue, and the rest pieces of work
		// spread over the packages, each opened by one of the last three
		// hundred nights' scans.
		pieces := (open - kernelIssues) / estateOccurrences
		for n := range kernelIssues + pieces {
			f := finding.Finding{OpenedRunID: &runs[estateGenerations]}
			f.OpenedAt = night(1 + scrambled(n+b)%300)
			due := f.OpenedAt.Add(time.Duration(30+scrambled(n)%60) * day)
			f.DueAt = &due
			if n%3 != 0 {
				f.FixState, f.FixedIn = finding.FixedUpstream, "9.9"
			}
			if n < kernelIssues {
				f.VulnerabilityID, f.ComponentID, f.OccurrenceIdentity = issueIDs[n], kernel.ID, kernel.Identity
				add(f)
				out.open++
				continue
			}
			m := n - kernelIssues
			f.VulnerabilityID = issueIDs[kernelIssues+(m/estateComponents+scrambled(m%estateComponents))%others]
			for k := range estateOccurrences {
				occurrence(&f, m%estateComponents, k, false)
				add(f)
				out.open++
			}
		}
		// What closed: generations behind what is open, a twenty-fifth of
		// them the kernel's, every one but the last two at the older
		// versions, and in the last two, one piece in five an issue fixed
		// everywhere.
		closedPieces := closed / estateKernelShare * (estateKernelShare - 1) / estateOccurrences
		for n := range closed/estateKernelShare + closedPieces {
			g := n % estateGenerations
			f := finding.Finding{OpenedRunID: &runs[g], ClosedRunID: &runs[g+1]}
			k := n / estateGenerations
			o := 20*(estateGenerations-g) + scrambled(n)%5
			opened, closedAt := night(o), night(max(1, o-1-scrambled(n+1)%42))
			f.OpenedAt, f.ClosedAt = opened, &closedAt
			f.ClosedBecause = closures[scrambled(n+3)%len(closures)]
			if n%4 != 0 {
				due := opened.Add(time.Duration(30+scrambled(n)%60) * day)
				f.DueAt = &due
			}
			if n < closed/estateKernelShare {
				f.VulnerabilityID = issueIDs[(k+g)%kernelIssues]
				f.ComponentID, f.OccurrenceIdentity = kernel.ID, kernel.Identity
				if g < estateGenerations-2 {
					f.ComponentID = wasID[kernel.Purl]
				}
				add(f)
				continue
			}
			c := k % estateComponents
			f.VulnerabilityID = issueIDs[kernelIssues+(k/estateComponents+7*g+scrambled(c))%others]
			if g >= estateGenerations-2 && n%5 == 0 {
				f.VulnerabilityID = issueIDs[kernelIssues+others+scrambled(n)%fixedIssues]
			}
			for j := range estateOccurrences {
				occurrence(&f, c, j, g < estateGenerations-2)
				add(f)
			}
		}
		for _, run := range runs {
			if err := store.Finish(ctx, run, "0", "0", "", nil); err != nil {
				t.Fatal(err)
			}
		}
		flush()
	}

	person, err := access.NewStore(db.DB).Ensure(ctx, "estate-triager", "A triager", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	out.triager = access.NewPerson(person.ID, "estate-triager", false,
		map[int64][]access.Role{w.Product.ID: {access.PublicTriage, access.PrivateTriage}}, 0)
	out.reader = access.NewPerson(person.ID+1, "estate-reader", false, map[int64][]access.Role{
		w.Product.ID: {access.PublicRead, access.PrivateRead},
	}, 0)
	done, err := triage.NewStore(db.DB).PlanUpgrade(ctx, out.triager, triage.Upgrade{
		ProductID: w.Product.ID, Component: kernel.Name, To: "9.9",
		By: now.AddDate(0, 0, 30), Builds: []int64{w.Build.ID},
		Reasoning: "Measuring the estate beside a kernel decision.",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: divisor %d, %d builds, %d findings, %d open, %d at the kernel's identity in each build open, "+
		"%d issues, %d decision occurrences; seeded in %s", db.Server.Engine, divisor, len(out.builds),
		out.findings, out.open, kernelIssues, len(issueIDs), done.Occurrences,
		time.Since(seeded).Round(time.Second))
	dbtest.SettleStatistics(t, db)
	return out
}

// median runs read five times, or once where the first takes over a minute,
// and answers the median and the last answer's size.
func median(t *testing.T, read func(context.Context) (int, error)) (time.Duration, int) {
	t.Helper()
	var took []time.Duration
	n := 0
	for range 5 {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
		started := time.Now()
		var err error
		n, err = read(ctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		took = append(took, time.Since(started))
		if took[0] > time.Minute {
			return took[0], n
		}
	}
	slices.Sort(took)
	return took[len(took)/2], n
}

// chart answers a chart query as the interface sends it.
func chart(t *testing.T, e *estate, db *database.DB, tree query.Tree) func(context.Context) (int, error) {
	t.Helper()
	checked, err := query.Check(query.Shipped(), tree, query.Limits{Groups: 1000, FilterValues: 100, Breakdowns: 3})
	if err != nil {
		t.Fatal(err)
	}
	return func(ctx context.Context) (int, error) {
		store := query.NewStore(db.DB)
		if _, every := checked.Every(); !every {
			table, err := store.Run(ctx, e.reader, checked)
			return len(table.Rows), err
		}
		table, err := store.RunEvery(ctx, e.reader, checked, finding.Scope{ProductID: &e.w.Product.ID},
			finding.Within{})
		return len(table.Rows), err
	}
}

// counts is each measure named, counted under no conditions of its own.
func counts(names ...string) []query.MeasureAsked {
	out := make([]query.MeasureAsked, 0, len(names))
	for _, name := range names {
		out = append(out, query.MeasureAsked{Name: name})
	}
	return out
}

// parsed is a query's text as its tree.
func parsed(t *testing.T, text string) query.Tree {
	t.Helper()
	tree, err := query.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// The reads a product's screens send over the estate.
func TestMeasureTheEstate(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		e := seedEstate(t, db)
		slow := &slowStatements{t: t, over: 2 * time.Second, dir: os.Getenv("OPENPSIRT_TEST_MEASURE_SLOW")}
		db = dbtest.Hooked(db, slow)
		store := finding.NewStore(db.DB)
		product := e.w.Product.ID
		now := time.Now().UTC()
		where := []query.Condition{{Field: "product", Values: []any{e.w.Product.Name}}}
		every := func(column, unit string, last int) *query.Every {
			return &query.Every{Column: column, Unit: unit, Last: &last}
		}
		for _, asked := range []struct {
			name string
			read func(context.Context) (int, error)
		}{
			{"register, first page", func(ctx context.Context) (int, error) {
				rows, total, err := store.Register(ctx, e.reader, e.w.Build.ID, finding.Registering{}, 200, 0)
				return len(rows) + 0*total, err
			}},
			{"effort, 90 days", func(ctx context.Context) (int, error) {
				rows, _, err := triage.NewStore(db.DB).Effort(ctx, e.reader,
					triage.Measuring{Products: []int64{product}}, now.AddDate(0, 0, -90), now, 50, 0)
				return len(rows), err
			}},
			{"remediation, 30 days", func(ctx context.Context) (int, error) {
				got, err := store.Remediation(ctx, e.reader, finding.Scope{ProductID: &product},
					now.AddDate(0, 0, -30), now)
				return got.Fixed, err
			}},
			{"home, open now", chart(t, e, db, query.Tree{From: query.Backlog,
				Measures: counts("issues_at_components"), By: []string{"severity"}, Where: where,
				Every: every("as_of", "day", 1)})},
			{"home, backlog by build date", chart(t, e, db, query.Tree{From: query.Backlog,
				Measures: counts("issues_at_components"), By: []string{"severity"}, Where: where,
				Every: every("built_at", "week", 12)})},
			{"home, moves by build date", chart(t, e, db, query.Tree{From: query.Moves,
				Measures: counts("moves"), By: []string{"move"}, Where: where,
				Every: every("built_at", "week", 12)})},
			{"home, releases", chart(t, e, db, query.Tree{Measures: counts("issues_at_components"),
				By: []string{"release", "severity"}, Where: where,
				Sort: &query.Sort{By: "release", Descending: true}})},
			{"burndown, backlog", chart(t, e, db, query.Tree{From: query.Backlog,
				Measures: counts("issues_at_components"), By: []string{"severity", "fix_released"},
				Where: append(slices.Clone(where), query.Condition{Field: "dismissed", Values: []any{false}}),
				Every: &query.Every{Column: "as_of", Unit: "day"}})},
			{"burndown, moves", chart(t, e, db, query.Tree{From: query.Moves,
				Measures: counts("moves"), By: []string{"move"}, Where: where,
				Every: &query.Every{Column: "moved_at", Unit: "day"}})},
			// The two texts the burndown sheet sends: filtered counts in
			// place of breakdowns, and the projection.
			{"burndown text, backlog", chart(t, e, db, parsed(t, "SELECT as_of, COUNT(*) AS open, "+
				"COUNT(*) FILTER (WHERE severity = 'critical') AS critical, COUNT(*) FILTER (WHERE severity = 'high') AS high, "+
				"COUNT(*) FILTER (WHERE severity = 'medium') AS medium, COUNT(*) FILTER (WHERE severity = 'low') AS low, "+
				"COUNT(*) FILTER (WHERE fix_released = FALSE) AS no_fix_yet FROM backlog WHERE product = '"+
				e.w.Product.Name+"' AND dismissed = FALSE EVERY as_of DAY "+
				"PROJECT open TOWARD no_fix_yet, 0 PACE LAST 14 DAYS AS at_this_pace"))},
			{"burndown text, moves", chart(t, e, db, parsed(t, "SELECT moved_at, "+
				"COUNT(*) FILTER (WHERE move = 'new') AS new, COUNT(*) FILTER (WHERE move = 'returned') AS returned, "+
				"COUNT(*) FILTER (WHERE move = 'fixed') AS fixed, COUNT(*) FILTER (WHERE move = 'dismissed') AS dismissed, "+
				"COUNT(*) FILTER (WHERE move = 'baseline') AS first_scan, "+
				"COUNT(*) FILTER (WHERE move = 'returned_after_gap') AS returned_after_a_gap, "+
				"COUNT(*) FILTER (WHERE move IN ('new', 'returned')) AS added, "+
				"COUNT(*) FILTER (WHERE move IN ('fixed', 'dismissed')) AS done FROM moves WHERE product = '"+
				e.w.Product.Name+"' EVERY moved_at DAY"))},
		} {
			took, n := median(t, asked.read)
			t.Logf("%s: %-28s %9s (%d)", db.Server.Engine, asked.name, took.Round(time.Millisecond), n)
		}
	})
}
