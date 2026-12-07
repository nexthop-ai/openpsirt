// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	"github.com/nexthop-ai/openpsirt/internal/finding"
)

// demoStatistics is the planner's statistics for the finding table of the
// demo `make demo` builds: two builds of the SONiC image, each uploaded three
// times, 1,198,372 findings, about 300,000 a build and about 16 an issue at a
// component. The fixture is too small for SQLite to plan as it does there, so
// the statistics are written.
var demoStatistics = map[string]string{
	"finding_open_occurrence_idx": "1198372 312 3 1",
	"finding_occurrence_idx":      "1198372 312 3 2 2 1 1 1",
	"finding_group_idx":           "1198372 299593 119838 119838 119838 27 19 19 19 19 17 16 16 16 16 16 16",
	"finding_kind_idx":            "1198372 1198372 114",
	"finding_closed_run_idx":      "1198372 299593 119838 27 19 19 19 17 16",
	"finding_opened_run_idx":      "1198372 299593 149797 29 20 20 20 17 16",
	"finding_assigned_idx":        "1198372 1198372 171196",
	"finding_vulnerability_idx":   "1198372 114 31",
	"finding_due_idx":             "1198372 171196 413 272",
	"finding_component_idx":       "1198372 299593 1167 1109",
	"finding_open_idx":            "1198372 299593 119838 18437",
}

// The moments of a burndown and of a trend by build date are read from the
// group index alone on SQLite, under the demo's statistics. Grouped with the
// issue first, SQLite reads them through the index on the run that opened
// each finding and fetches every finding from the table, which costs the
// demo's charts half their time (design-docs/analytics-measurements.md
// § Moments from the group index) and is invisible on a fixture this size, so
// the plan is what is asserted.
func TestTheMomentsAreReadFromTheGroupIndexOnSQLite(t *testing.T) {
	dbtest.Only(t, database.SQLite, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		f := declaredFixture(t, db)
		f.fourIssues(t)
		// ANALYZE makes the tables the statistics are written to, and the
		// samples it takes of the fixture are dropped so the written counts
		// alone decide.
		for _, statement := range []string{
			`ANALYZE "finding"`,
			`DELETE FROM "sqlite_stat1" WHERE "tbl" = 'finding'`,
			`DELETE FROM "sqlite_stat4" WHERE "tbl" = 'finding'`,
		} {
			if _, err := db.ExecContext(ctx, statement); err != nil {
				t.Fatal(err)
			}
		}
		for index, stat := range demoStatistics {
			if _, err := db.ExecContext(ctx,
				`INSERT INTO "sqlite_stat1" ("tbl", "idx", "stat") VALUES ('finding', ?, ?)`, index, stat); err != nil {
				t.Fatal(err)
			}
		}
		// The planner reads the statistics again only when asked.
		if _, err := db.ExecContext(ctx, `ANALYZE sqlite_master`); err != nil {
			t.Fatal(err)
		}

		seen := &statements{}
		f.hook(seen)
		// One visibility and two, with the floor and without, and by build
		// date: each narrows or widens the statement the plan is chosen for.
		now := time.Now().UTC()
		for _, who := range []access.Subject{
			f.holding(t, access.PublicTriage),
			f.holding(t, access.PublicTriage, access.PrivateTriage),
		} {
			for _, floor := range []bool{false, true} {
				if _, err := f.store.Burndown(ctx, who, finding.Scope{}, time.Time{}, "", finding.Within{}, floor); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.store.TrendAtReadings(ctx, who, finding.Scope{}, finding.Within{}, []finding.Reading{{
				At: now, Builds: map[int64]time.Time{f.build: now}, First: map[int64]bool{},
			}}); err != nil {
				t.Fatal(err)
			}
		}
		seen.mu.Lock()
		sent := append([]string{}, seen.sent...)
		seen.mu.Unlock()

		checked, byBuild := 0, 0
		reads := regexp.MustCompile(`^SEARCH f USING (COVERING )?INDEX (\w+)`)
		for _, statement := range sent {
			if !strings.Contains(statement, `) AS "grouped"`) || !strings.Contains(statement, `"finding" AS "f"`) {
				continue
			}
			checked++
			if strings.Contains(statement, `"f"."build_id" AS "build_id"`) {
				byBuild++
			}
			var plan []struct {
				ID     int    `bun:"id"`
				Parent int    `bun:"parent"`
				Unused int    `bun:"notused"`
				Detail string `bun:"detail"`
			}
			if err := f.db.DB.NewRaw("EXPLAIN QUERY PLAN "+statement).Scan(ctx, &plan); err != nil {
				t.Fatalf("explain a statement: %v", err)
			}
			var lines []string
			found := 0
			for _, step := range plan {
				lines = append(lines, step.Detail)
				m := reads.FindStringSubmatch(step.Detail)
				if m == nil {
					continue
				}
				found++
				if m[1] == "" || m[2] != "finding_group_idx" {
					t.Errorf("the moments are read other than from the group index alone:\n  %s",
						strings.Join(lines, "\n  "))
				}
			}
			if found == 0 {
				t.Errorf("the moments read no finding through an index:\n  %s", strings.Join(lines, "\n  "))
			}
		}
		if checked == 0 || byBuild == 0 {
			t.Fatalf("%d statements read the moments, %d of them by build, so this checked nothing", checked, byBuild)
		}
	})
}
