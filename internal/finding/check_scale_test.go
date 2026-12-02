// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build measure

// What checking a replaced inventory costs on a real image: the two
// inventories read back from the graph's intervals, and the findings the
// check writes.
//
// Behind a build tag because it is a measurement and not a gate. `make
// measure` runs it.
package finding_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	world "github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/sbom"
	"github.com/nexthop-ai/openpsirt/internal/sbom/sbomtest"
)

// checkedImage is the full-size image's build with its first inventory
// replaced and checked, and what the check took. The replacement moves every
// hundredth package and the kernel; every package of the replaced inventory
// carries one issue published while it was current.
func checkedImage(t *testing.T, doc *sbom.Document, db *database.DB) *world.World {
	t.Helper()
	ctx := t.Context()
	w := world.New(t, db)
	store := finding.NewStore(db.DB)
	first := doc.Snapshot(graph.Described{Name: "sonic", Version: "1.0"})
	arrived := time.Now().UTC().Add(-10 * 24 * time.Hour).Truncate(time.Second)
	replacedAt := arrived.Add(3 * 24 * time.Hour)

	current := append([]graph.Described(nil), first.Components...)
	moved := map[string]graph.Described{}
	for n, c := range first.Components {
		if c.Purl == "" || (n%100 != 0 && !strings.Contains(c.Purl, "/linux-image-")) {
			continue
		}
		bumped := c
		bumped.Version = c.Version + "+moved"
		bumped.Purl = strings.Replace(c.Purl, "@"+c.Version, "@"+bumped.Version, 1)
		if bumped.UpstreamVersion != "" {
			bumped.UpstreamVersion += "+moved"
		}
		moved[c.Purl] = bumped
		current[n] = bumped
	}
	second := graph.Snapshot{Root: first.Root, Components: current}
	for _, d := range first.Dependencies {
		parent, child := d.Parent, d.Child
		if m, ok := moved[parent.Purl]; ok {
			parent = m
		}
		if m, ok := moved[child.Purl]; ok {
			child = m
		}
		second.Dependencies = append(second.Dependencies, graph.Dependency{Parent: parent, Child: child, Kind: d.Kind})
	}

	var scans []int64
	for i, snap := range []graph.Snapshot{first, second} {
		scan, _, err := ingest.NewStore(db.DB).Record(ctx, ingest.Arriving{
			BuildID: w.Build.ID, ContentHash: fmt.Sprintf("scan-%d", i), BuiltAt: arrived.Add(time.Duration(i) * 72 * time.Hour),
			ParserVersion: "measure",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := world.ApplyGraph(ctx, db.DB, w.Build.ID, scan.ID, snap); err != nil {
			t.Fatal(err)
		}
		scans = append(scans, scan.ID)
	}

	var reported []finding.Reported
	var names []finding.Named
	for n, c := range first.Components {
		if c.Purl == "" {
			continue
		}
		issue := finding.Named{Identifier: fmt.Sprintf("CVE-2027-%05d", n), Severity: "high"}
		reported = append(reported, finding.Reported{Issue: issue, Component: c})
		names = append(names, issue)
	}
	if _, err := finding.NewVulnerabilities(db.DB).Intern(ctx, names); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.NewUpdate().Table("vulnerability").
		Set(`"published_at" = ?`, arrived.Add(24*time.Hour)).
		Set(`"dates_asked_at" = ?`, arrived.Add(24*time.Hour)).
		Where(`"identifier" LIKE ?`, "CVE-2027-%").Exec(ctx); err != nil {
		t.Fatal(err)
	}
	// Analyzed without the layout SettleStatistics prints, which a server
	// cannot report while the finding table is still empty.
	if _, err := database.AnalyzeEveryTable(ctx, db); err != nil {
		t.Fatal(err)
	}

	read := time.Now()
	before, err := graph.NewStore(db.DB).ComponentsAt(ctx, w.Build.ID, graph.AtScan(scans[0]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := graph.NewStore(db.DB).ComponentsAt(ctx, w.Build.ID, graph.AtScan(scans[1])); err != nil {
		t.Fatal(err)
	}
	reading := time.Since(read)

	run, err := store.Begin(ctx, finding.Run{BuildID: w.Build.ID, Scanner: "measure", RanHere: true,
		CheckedScanID: &scans[0]})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	checked, err := store.CheckReplaced(ctx, finding.Replaced{
		BuildID: w.Build.ID, ScanID: scans[0], ReplacementID: scans[1],
		ArrivedAt: arrived, ReplacedAt: replacedAt,
	}, run.ID, reported)
	if err != nil {
		t.Fatal(err)
	}
	checking := time.Since(started)
	t.Logf("%s: %d components, %d moved, %d reports dated, %d findings recorded; "+
		"both inventories read in %s, the check in %s",
		db.Server.Engine, len(before), len(moved), checked.Dated, checked.Recorded,
		reading.Round(time.Millisecond), checking.Round(time.Millisecond))
	if checked.Recorded == 0 {
		t.Fatal("the check recorded nothing, so this measured nothing")
	}
	return w
}

func TestMeasureTheCheckOfAReplacedInventory(t *testing.T) {
	doc := sbomtest.FullSizeImage(t)
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		checkedImage(t, doc, db)
	})
}

// Remediation's figures over a build holding a check's matches beside ordinary
// history: a run opening fifteen issues at every component of the replacement,
// a third of them closed by a later run as upgraded.
func TestMeasureRemediationBesideACheck(t *testing.T) {
	doc := sbomtest.FullSizeImage(t)
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		w := checkedImage(t, doc, db)
		rows := seedIssuesAtEveryComponent(t, db, w.Build.ID, 15,
			func(issue, component int) bool { return (component+issue)%3 == 0 },
			func(int) bool { return false })
		got, took := medianRemediation(t, finding.NewStore(db.DB), w.Product.ID)
		t.Logf("%s: %d findings; remediation (fixed %d, opened %d) median of five %s",
			db.Server.Engine, rows, got.Fixed, got.Opened, took.Round(time.Millisecond))
		if got.Opened == 0 {
			t.Fatal("nothing opened, so this measured nothing")
		}
	})
}

// takeTimes records how long each statement taking issues' rows took.
type takeTimes struct {
	mu   sync.Mutex
	took []time.Duration
}

func (h *takeTimes) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context { return ctx }

func (h *takeTimes) AfterQuery(_ context.Context, e *bun.QueryEvent) {
	q := strings.ReplaceAll(e.Query, "`", `"`)
	if strings.HasPrefix(q, `UPDATE "vulnerability"`) && strings.Contains(q, `"taken_by"`) {
		h.mu.Lock()
		h.took = append(h.took, time.Since(e.StartTime))
		h.mu.Unlock()
	}
}

// Two checks of replaced inventories of two builds of the full-size image at
// once, as two workers run them, each reporting the same issues: one at every
// package, a sixth of them undated and first seen long before, one in a
// hundred published while the replaced inventory was current, and the rest
// published long before. Each check is timed, and so is each statement taking
// the undated issues, which waits while the other check holds them.
func TestMeasureTwoChecksAtOnce(t *testing.T) {
	doc := sbomtest.FullSizeImage(t)
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		w := world.New(t, db)
		first := doc.Snapshot(graph.Described{Name: "sonic", Version: "1.0"})
		arrived := time.Now().UTC().Add(-10 * 24 * time.Hour).Truncate(time.Second)
		replacedAt := arrived.Add(3 * 24 * time.Hour)
		current := append([]graph.Described(nil), first.Components...)
		for n, c := range first.Components {
			if c.Purl == "" || n%10 != 0 {
				continue
			}
			bumped := c
			bumped.Version = c.Version + "+moved"
			bumped.Purl = strings.Replace(c.Purl, "@"+c.Version, "@"+bumped.Version, 1)
			current[n] = bumped
		}
		second := graph.Snapshot{Root: first.Root, Components: current}

		builds := []*catalog.Build{w.Build, w.BuildFor(w.Branch, w.DeclareVariant(w.Product, "second", true))}
		scans := make([][2]int64, len(builds))
		for b, build := range builds {
			for i, snap := range []graph.Snapshot{first, second} {
				scan, _, err := ingest.NewStore(db.DB).Record(ctx, ingest.Arriving{
					BuildID: build.ID, ContentHash: fmt.Sprintf("scan-%d-%d", b, i),
					BuiltAt: arrived.Add(time.Duration(i) * 72 * time.Hour), ParserVersion: "measure",
				})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := world.ApplyGraph(ctx, db.DB, build.ID, scan.ID, snap); err != nil {
					t.Fatal(err)
				}
				scans[b][i] = scan.ID
			}
		}
		var reported []finding.Reported
		var names []finding.Named
		for n, c := range first.Components {
			if c.Purl == "" {
				continue
			}
			issue := finding.Named{Identifier: fmt.Sprintf("CVE-2027-%05d", n), Severity: "high"}
			reported = append(reported, finding.Reported{Issue: issue, Component: c})
			names = append(names, issue)
		}
		interned, err := finding.NewVulnerabilities(db.DB).Intern(ctx, names)
		if err != nil {
			t.Fatal(err)
		}
		undated := 0
		for i, n := range names {
			q := db.DB.NewUpdate().Table("vulnerability").Where(`"id" = ?`, interned[n.Identifier]).
				Set(`"dates_asked_at" = ?`, arrived.Add(24*time.Hour))
			switch {
			case i%6 == 0:
				undated++
				q = q.Set(`"first_seen_at" = ?`, arrived.Add(-90*24*time.Hour))
			case i%100 == 1:
				q = q.Set(`"published_at" = ?`, arrived.Add(48*time.Hour))
			default:
				q = q.Set(`"published_at" = ?`, arrived.Add(-90*24*time.Hour))
			}
			if _, err := q.Exec(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := database.AnalyzeEveryTable(ctx, db); err != nil {
			t.Fatal(err)
		}

		// The replaced inventory's last scan used data dated the day after
		// it arrived.
		since := arrived.Add(24 * time.Hour)
		takes := &takeTimes{}
		hooked := dbtest.Hooked(db, takes)
		store := finding.NewStore(hooked.DB)
		var wg sync.WaitGroup
		took := make([]time.Duration, len(builds))
		failed := make([]error, len(builds))
		started := time.Now()
		for b, build := range builds {
			run, err := store.Begin(ctx, finding.Run{BuildID: build.ID, Scanner: "measure", RanHere: true,
				CheckedScanID: &scans[b][0]})
			if err != nil {
				t.Fatal(err)
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				at := time.Now()
				_, failed[b] = store.CheckReplaced(ctx, finding.Replaced{
					BuildID: build.ID, ScanID: scans[b][0], ReplacementID: scans[b][1],
					ArrivedAt: arrived, ReplacedAt: replacedAt, Since: &since,
				}, run.ID, reported)
				took[b] = time.Since(at)
			}()
		}
		wg.Wait()
		for _, err := range failed {
			if err != nil {
				t.Fatal(err)
			}
		}
		slices.Sort(takes.took)
		t.Logf("%s: %d issues reported, %d undated; both checks in %s, each %s and %s; "+
			"taking the undated issues took %v", db.Server.Engine, len(names), undated,
			time.Since(started).Round(time.Millisecond), took[0].Round(time.Millisecond),
			took[1].Round(time.Millisecond), takes.took)
	})
}
