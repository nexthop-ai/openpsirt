// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// countedLink and opened are httpapitest's, as these tests name them.
var (
	countedLink = httpapitest.CountedLink
	opened      = httpapitest.OpenedCount
)

// everyMove is a scene holding a move of most kinds in the last few days:
// two issues on the kernel opened ten days back and a second variant's first
// scan of two more today; CVE-2026-1000 left not done two days back,
// CVE-2026-1 fixed by an upgrade three days back, and CVE-2026-9999
// dismissed today.
func everyMove(t *testing.T, r *httpapitest.Reach) {
	t.Helper()
	r.ScannedTwoIssues(t)
	openedTenDaysBack(t, r)
	r.AlsoIn(t, "mellanox")
	closedNoFix(t, r, "CVE-2026-1000")
	if _, err := r.DB.DB.NewUpdate().Table("finding").
		Set(`"closed_at" = ?`, time.Now().UTC().AddDate(0, 0, -3)).
		Set(`"closed_because" = ?`, finding.Upgraded).
		Set(`"opened_at" = ?`, time.Now().UTC().AddDate(0, 0, -6)).
		Where(`"vulnerability_id" IN (SELECT "id" FROM "vulnerability" WHERE "identifier" = ?)`, "CVE-2026-1").
		Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	decision, _ := r.Claimed(t, "triager", "CVE-2026-9999", "linux-image", httpapitest.Dismissal)
	r.Agreed(t, decision)
}

// countedQueries is queries of each table a count opens a list of, each
// read over the last week where it is read over time.
var countedQueries = []string{
	"SELECT moved_at, move, COUNT(*) FROM moves EVERY moved_at DAY LAST 7 DAYS GROUP BY move",
	"SELECT moved_at, move, severity, COUNT(*) FROM moves WHERE product = 'mine' EVERY moved_at DAY LAST 7 DAYS " +
		"GROUP BY move, severity",
	"SELECT moved_at, COUNT(*) FILTER (WHERE move IN ('fixed', 'dismissed')) AS done, COUNT(*) FILTER " +
		"(WHERE move = 'left_not_done') AS left_out FROM moves EVERY moved_at DAY LAST 7 DAYS",
	"SELECT moved_at, move, COUNT(*) FROM moves WHERE severity IN ('critical', 'high') AND component NOT IN " +
		"('libyang') EVERY moved_at WEEK LAST 2 WEEKS GROUP BY move",
	"SELECT as_of, severity, COUNT(*) FROM backlog WHERE dismissed = FALSE EVERY as_of DAY LAST 7 DAYS GROUP BY severity",
	"SELECT as_of, dismissed, fix_released, COUNT(*) FROM backlog WHERE product = 'mine' EVERY as_of DAY " +
		"LAST 7 DAYS GROUP BY dismissed, fix_released",
	"SELECT as_of, COUNT(*) FILTER (WHERE fix_released = FALSE) AS no_fix_yet FROM backlog " +
		"WHERE component NOT IN ('libyang') EVERY as_of WEEK LAST 2 WEEKS",
	"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity",
	"SELECT product, variant, COUNT(*) AS findings FROM open_findings WHERE product = 'mine' GROUP BY product, variant",
	"SELECT exploited, COUNT(DISTINCT issue) AS issues FROM open_findings GROUP BY exploited",
	"SELECT opened_at, severity, COUNT(*) FROM open_findings EVERY opened_at DAY LAST 14 DAYS GROUP BY severity",
}

// builtQueries is queries by build date, each read over the last week.
var builtQueries = []string{
	"SELECT built_at, move, COUNT(*) FROM moves EVERY built_at DAY LAST 7 DAYS GROUP BY move",
	"SELECT built_at, COUNT(*) FILTER (WHERE move = 'fixed') AS fixed, COUNT(*) FILTER (WHERE move IN " +
		"('new', 'returned')) AS arrived FROM moves EVERY built_at DAY LAST 7 DAYS",
	"SELECT built_at, COUNT(*) FROM moves WHERE component NOT IN ('libyang') EVERY built_at WEEK LAST 2 WEEKS",
	"SELECT built_at, severity, COUNT(*) FROM backlog EVERY built_at DAY LAST 7 DAYS GROUP BY severity",
	"SELECT built_at, COUNT(*) FROM backlog WHERE product = 'mine' EVERY built_at WEEK LAST 2 WEEKS",
}

func TestEveryCountOpensAListOfExactlyWhatItCounted(t *testing.T) {
	// For every cell of every query, and for each series of a query broken
	// down twice, the list behind the count holds the count: a move, an issue
	// at a component on the backlog, or one open now, under the query's
	// filters, exclusions and the count's own conditions.
	t.Run("by the day moved", func(t *testing.T) {
		httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
			everyMove(t, r)
			if httpapitest.EachCountHolds(t, r, "private", countedQueries) == 0 {
				t.Fatal("no count was opened, so this checked nothing")
			}
		})
	})
	// By build date, each period's snapshot against the one before.
	t.Run("by build date", func(t *testing.T) {
		httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
			builtScene(t, r)
			if httpapitest.EachCountHolds(t, r, "private", builtQueries) == 0 {
				t.Fatal("no count by build date was opened, so this checked nothing")
			}
		})
	})
}

func TestAFileOfMoreRowsThanABatchNamesEveryRow(t *testing.T) {
	// A file names its rows' builds in batches; past the first, every row
	// still names its build and finding.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		kernel := graph.Described{Purl: "pkg:deb/debian/linux-image@5.10", Name: "linux-image", Version: "5.10"}
		many := database.BatchSize + 20
		reported := make([]finding.Reported, 0, many)
		for i := range many {
			reported = append(reported, finding.Reported{
				Issue: finding.Named{Identifier: fmt.Sprintf("CVE-2026-%05d", 10000+i), Severity: "high"}, Component: kernel})
		}
		r.ScanAt(t, httpapitest.SeededBuild, "many-issues", graph.Snapshot{
			Root: httpapitest.SeededRoot, Components: []graph.Described{kernel},
			Dependencies: []graph.Dependency{{Parent: httpapitest.SeededRoot, Child: kernel}},
		}, reported)
		text := "SELECT COUNT(*) FROM open_findings"
		file := httpapitest.AsPerson(t, r, "private", http.MethodGet, countedLink("json", text, "", "", "", nil), "")
		if file.Code != http.StatusOK {
			t.Fatalf("the file answered %d: %s", file.Code, file.Body.String())
		}
		var held struct {
			Items []struct {
				Finding string `json:"finding"`
				Product string `json:"product"`
				Variant string `json:"variant"`
			} `json:"items"`
		}
		if err := json.Unmarshal(file.Body.Bytes(), &held); err != nil {
			t.Fatal(err)
		}
		if len(held.Items) != many {
			t.Fatalf("the file holds %d rows, want %d", len(held.Items), many)
		}
		for _, row := range held.Items {
			if row.Finding == "" || row.Product != "mine" || row.Variant == "" {
				t.Errorf("a row of the file names no build: %+v", row)
			}
		}
	})
}

// wildcardQueries keep or leave out the names and package identifiers a
// start matches, on each table a start takes.
var wildcardQueries = []string{
	"SELECT moved_at, move, COUNT(*) FROM moves WHERE component IN ('linux*') EVERY moved_at DAY LAST 7 DAYS GROUP BY move",
	"SELECT moved_at, move, COUNT(*) FROM moves WHERE component NOT IN ('linux*') EVERY moved_at DAY LAST 7 DAYS GROUP BY move",
	"SELECT as_of, severity, COUNT(*) FROM backlog WHERE purl IN ('pkg:deb/debian/lin*') EVERY as_of DAY LAST 7 DAYS GROUP BY severity",
	"SELECT as_of, severity, COUNT(*) FROM backlog WHERE purl NOT IN ('pkg:deb/debian/lin*') EVERY as_of DAY LAST 7 DAYS GROUP BY severity",
	"SELECT severity, COUNT(*) FROM open_findings WHERE component = 'libY*' GROUP BY severity",
	"SELECT severity, COUNT(*) FROM open_findings WHERE component NOT IN ('libY*') GROUP BY severity",
}

func TestAWildcardCountOpensAListOfExactlyWhatItCounted(t *testing.T) {
	// A start kept or left out lists what the count counted, and only the
	// components the start chooses, or only the ones it does not.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		everyMove(t, r)
		if httpapitest.EachCountHolds(t, r, "private", wildcardQueries) == 0 {
			t.Fatal("no count was opened, so this checked nothing")
		}
		today := time.Now().UTC().Format(time.DateOnly)
		for _, c := range []struct {
			text, from, start string
			kept              bool
		}{
			{"SELECT as_of, COUNT(*) FROM backlog WHERE component IN ('linux*') EVERY as_of DAY LAST 3 DAYS", today, "linux", true},
			{"SELECT as_of, COUNT(*) FROM backlog WHERE component NOT IN ('linux*') EVERY as_of DAY LAST 3 DAYS", today, "linux", false},
			{"SELECT COUNT(*) FROM open_findings WHERE component IN ('LIBy*')", "", "libyang", true},
			{"SELECT COUNT(*) FROM open_findings WHERE component NOT IN ('liby*')", "", "libyang", false},
		} {
			got := opened(t, r, "private", countedLink("", c.text, "", c.from, "", nil))
			if got.Count == 0 {
				t.Errorf("%q lists nothing, so it shows nothing about the start", c.text)
			}
			for _, row := range got.Rows {
				if strings.HasPrefix(row.Component, c.start) != c.kept {
					t.Errorf("%q lists %s at %s", c.text, row.Issue, row.Component)
				}
			}
		}
	})
}

// builtScene is the two issues on the kernel in an upload built three days
// back, an upload built yesterday moving the kernel past both, and one built
// today moving it back: both arrive, then are fixed, then return.
func builtScene(t *testing.T, r *httpapitest.Reach) {
	t.Helper()
	r.ScannedTwoIssues(t)
	if _, err := r.DB.DB.NewUpdate().Table("scan").Set(`"built_at" = ?`, time.Now().UTC().AddDate(0, 0, -3)).
		Where("1 = 1").Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	upload := func(hash, version string, back int, reported []finding.Reported) {
		kernel := graph.Described{Purl: "pkg:deb/debian/linux-image@" + version, Name: "linux-image", Version: version}
		_, scan := r.ScanAt(t, httpapitest.SeededBuild, hash, graph.Snapshot{
			Root: httpapitest.SeededRoot, Components: []graph.Described{kernel},
			Dependencies: []graph.Dependency{{Parent: httpapitest.SeededRoot, Child: kernel}},
		}, reported)
		if _, err := r.DB.DB.NewUpdate().Table("scan").Set(`"built_at" = ?`, time.Now().UTC().AddDate(0, 0, -back)).
			Where(`"id" = ?`, scan).Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	upload("kernel-moved", "5.11", 1, nil)
	back := graph.Described{Purl: "pkg:deb/debian/linux-image@5.10", Name: "linux-image", Version: "5.10"}
	upload("kernel-back", "5.10", 0, []finding.Reported{
		{Issue: finding.Named{Identifier: "CVE-2026-9999", Severity: "high"}, Component: back,
			FixState: finding.FixedUpstream, FixedIn: "5.10.0-27"},
		{Issue: finding.Named{Identifier: "CVE-2026-1000", Severity: "low"}, Component: back, FixState: finding.NoFix},
	})
}

func TestASeriesOverABreakdownItLeavesOutListsEachValueOnce(t *testing.T) {
	// One issue at one component in two variants is two rows of a series by
	// product summed over variant, each naming its own variant.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		r.AlsoIn(t, "mellanox")
		r.AlsoIn(t, "marvell")
		text := "SELECT product, variant, COUNT(*) AS findings FROM open_findings WHERE product = 'mine' GROUP BY product, variant"
		got := opened(t, r, "private", countedLink("", text, "", "", "", map[string]string{"product": "mine"}))
		var said []string
		for _, row := range got.Rows {
			if row.Component == "libyang" {
				said = append(said, row.Issue+" "+row.Variant)
			}
		}
		slices.Sort(said)
		want := []string{"CVE-2026-1 marvell", "CVE-2026-1 mellanox", "CVE-2026-2 marvell", "CVE-2026-2 mellanox"}
		if got.Count != 6 || !slices.Equal(said, want) {
			t.Errorf("mine over every variant counts %d and lists libyang as %v, want 6 and %v", got.Count, said, want)
		}
		if httpapitest.EachCountHolds(t, r, "private", []string{text}) == 0 {
			t.Fatal("no count was opened, so this checked nothing")
		}
	})
}

func TestACountByBuildDateListsTheDifferenceBetweenSnapshots(t *testing.T) {
	// Yesterday's snapshot lost both issues and today's has them back, so
	// yesterday lists two fixes and today two returns, each the issue at the
	// kernel; today's backlog lists both.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		builtScene(t, r)
		day := func(back int) string { return time.Now().UTC().AddDate(0, 0, -back).Format(time.DateOnly) }
		text := "SELECT built_at, move, COUNT(*) FROM moves EVERY built_at DAY LAST 7 DAYS GROUP BY move"
		both := []string{"CVE-2026-1000", "CVE-2026-9999"}
		for _, c := range []struct {
			from, move string
			want       []string
		}{
			{day(1), "fixed", both},
			{day(0), "returned", both},
			{day(3), "baseline", both},
			{day(0), "fixed", []string{}},
		} {
			got := opened(t, r, "private", countedLink("", text, "", c.from, "", map[string]string{"move": c.move}))
			if listed := got.Listed(); !slices.Equal(listed, c.want) {
				t.Errorf("%s on %s lists %v, want %v", c.move, c.from, listed, c.want)
			}
			for _, row := range got.Rows {
				if row.Component != "linux-image" || row.Move != c.move || row.Day != c.from {
					t.Errorf("%s on %s lists %+v", c.move, c.from, row)
				}
			}
		}
		snapshot := opened(t, r, "private", countedLink("",
			"SELECT built_at, COUNT(*) FROM backlog EVERY built_at DAY LAST 7 DAYS", "", day(1), "", nil))
		if snapshot.Count != 0 {
			t.Errorf("yesterday's snapshot by build date lists %v, want nothing", snapshot.Listed())
		}
		ranged := opened(t, r, "private", countedLink("", text, "", day(1), day(0), nil))
		if ranged.Count != 4 {
			t.Errorf("yesterday through today lists %d moves, want two fixes and two returns", ranged.Count)
		}
	})
}

// quoted is text as a JSON string.
func quoted(text string) string {
	out, _ := json.Marshal(text)
	return string(out)
}

func TestARangeOfMovesHoldsEveryMoveOfItsPeriods(t *testing.T) {
	// A dragged range opens the moves of every period in it: the sum of the
	// counts the periods draw, and the reason and dismissal each moved by.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		everyMove(t, r)
		text := "SELECT moved_at, move, COUNT(*) FROM moves EVERY moved_at DAY LAST 7 DAYS GROUP BY move"
		answer := askOver(t, r, "private", `{"text":`+quoted(text)+`}`)
		sum := map[string]int{}
		for _, row := range answer.Rows {
			sum[row[1].(string)] += int(row[2].(float64))
		}
		first, last := answer.Rows[0][0].(string), answer.Rows[len(answer.Rows)-1][0].(string)
		all := opened(t, r, "private", countedLink("", text, "", first, last, nil))
		total := 0
		for _, n := range sum {
			total += n
		}
		if all.Count != total || total == 0 {
			t.Fatalf("the week's moves count %d, and the range lists %d", total, all.Count)
		}
		moved := map[string]string{}
		for _, row := range all.Rows {
			moved[row.Issue+" "+row.Move] = row.ClosedBecause
			if row.Move == "dismissed" && (row.Decision == nil || row.Decision.Outcome == "") {
				t.Errorf("the dismissal of %s names no decision: %+v", row.Issue, row)
			}
			if row.Finding == nil || row.Product != "mine" {
				t.Errorf("the move of %s names no finding of mine: %+v", row.Issue, row)
			}
		}
		for want, because := range map[string]string{
			"CVE-2026-1 fixed":            string(finding.Upgraded),
			"CVE-2026-1000 left_not_done": string(finding.Unexplained),
			"CVE-2026-9999 dismissed":     "",
			"CVE-2026-2 baseline":         "",
		} {
			got, listed := moved[want]
			if !listed || got != because {
				t.Errorf("the range lists %v, want %s closed as %q", moved, want, because)
			}
		}
		file := httpapitest.AsPerson(t, r, "private", http.MethodGet, countedLink("csv", text, "", first, last, nil), "")
		if rows := fileRows(t, file); !slices.ContainsFunc(rows, func(row string) bool {
			return strings.Contains(row, "CVE-2026-1 ") && strings.Contains(row, "fixed") &&
				strings.Contains(row, string(finding.Upgraded))
		}) {
			t.Errorf("the range's file holds no fix of CVE-2026-1:\n%s", file.Body.String())
		}
	})
}

func TestACountOpensOnlyWhatTheReaderMaySee(t *testing.T) {
	// One issue of two undisclosed: the list behind a count is a disclosure
	// with the details, so it holds what the reader's own count counts, in
	// the list, its total and its file alike, on each table. A product the
	// reader cannot read lists nothing, as one never declared.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		undisclosed(t, r, "CVE-2026-1000")
		upload := heldUpload(t, r)
		today := time.Now().UTC().Format(time.DateOnly)
		for _, text := range []string{
			"SELECT as_of, COUNT(*) FROM backlog %sEVERY as_of DAY LAST 3 DAYS",
			"SELECT moved_at, COUNT(*) FROM moves %sEVERY moved_at DAY LAST 3 DAYS",
			"SELECT built_at, COUNT(*) FROM backlog %sEVERY built_at DAY LAST 3 DAYS",
			"SELECT built_at, COUNT(*) FROM moves %sEVERY built_at DAY LAST 3 DAYS",
			"SELECT COUNT(*) FROM open_findings %s",
		} {
			from := today
			if strings.Contains(text, "open_findings") {
				from = ""
			}
			// The disclosed issue is CVE-2026-9999; a reader of undisclosed
			// work alone reads CVE-2026-1000 alone.
			both, disclosed, undisclosedOnly := []string{"CVE-2026-1000", "CVE-2026-9999"},
				[]string{"CVE-2026-9999"}, []string{"CVE-2026-1000"}
			for _, c := range []struct {
				who, product string
				sees         []string
			}{
				{"private", "mine", both},
				{"private", "", both},
				{"reader", "mine", disclosed},
				{"reader", "", disclosed},
				{"embargo-reader", "mine", undisclosedOnly},
				{"triager", "", disclosed},
				{"outsider", "", nil},
				{"outsider", "mine", nil},
				{"approver", "mine", nil},
				{"private", "never-declared", nil},
			} {
				where := ""
				if c.product != "" {
					where = "WHERE product = '" + c.product + "' "
				}
				query := fmt.Sprintf(text, where)
				got := opened(t, r, c.who, countedLink("", query, "", from, "", nil))
				var listed []string
				for _, row := range got.Rows {
					listed = append(listed, row.Issue)
				}
				slices.Sort(listed)
				// What each run read is the upload the scene's one run was
				// the first to read, on every row the reader may see.
				for _, row := range got.Rows {
					if row.OpenedRun != nil && (row.OpenedUpload == nil || *row.OpenedUpload != upload) {
						t.Errorf("%q as %s lists %s opened by a run naming upload %v, want %d",
							query, c.who, row.Issue, row.OpenedUpload, upload)
					}
				}
				if got.Count != len(c.sees) || got.Total != len(c.sees) || !slices.Equal(listed, c.sees) {
					t.Errorf("%q as %s lists %v of %d counted, want %v", query, c.who, listed, got.Count, c.sees)
				}
				if chart := askOver(t, r, c.who, `{"text":`+quoted(query)+`}`); len(chart.Rows) > 0 &&
					chart.lastOf(t, chart.Columns[len(chart.Columns)-1].Name) != got.Count {
					t.Errorf("%q as %s draws %d and lists %d", query, c.who,
						chart.lastOf(t, chart.Columns[len(chart.Columns)-1].Name), got.Count)
				}
				file := httpapitest.AsPerson(t, r, c.who, http.MethodGet, countedLink("csv", query, "", from, "", nil), "")
				if rows := fileRows(t, file); len(rows) != len(c.sees)+1 {
					t.Errorf("the file of %q as %s holds %d rows, want %d and a header", query, c.who,
						len(rows), len(c.sees))
				}
			}
			unseen := httpapitest.AsPerson(t, r, "outsider", http.MethodGet,
				countedLink("", fmt.Sprintf(text, "WHERE product = 'mine' "), "", from, "", nil), "")
			never := httpapitest.AsPerson(t, r, "outsider", http.MethodGet,
				countedLink("", fmt.Sprintf(text, "WHERE product = 'never-declared' "), "", from, "", nil), "")
			if unasked(t, unseen.Body.String()) != unasked(t, never.Body.String()) {
				t.Errorf("%s listed an unseen product and an undeclared one differently:\n%s\n%s",
					text, unseen.Body.String(), never.Body.String())
			}
		}
		got := httpapitest.AsPerson(t, r, "", http.MethodGet,
			countedLink("", "SELECT COUNT(*) FROM open_findings", "", "", "", nil), "")
		if got.Code != http.StatusUnauthorized {
			t.Errorf("nobody signed in was answered %d", got.Code)
		}
	})
}

// heldUpload is the upload the seeded build holds.
func heldUpload(t *testing.T, r *httpapitest.Reach) int64 {
	t.Helper()
	var id int64
	if err := r.DB.DB.NewRaw(`SELECT "last_scan_id" FROM "build" WHERE "id" = ?`,
		r.BuildOf(t, httpapitest.SeededBuild)).Scan(t.Context(), &id); err != nil || id == 0 {
		t.Fatalf("read the upload the build holds: %d %v", id, err)
	}
	return id
}

func TestAMoveNamesTheUploadItsRunRead(t *testing.T) {
	// A run after an upload names it, a rescan of the same upload names none,
	// and a run after a second upload names the second, in the list and its
	// file alike.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		openedTenDaysBack(t, r)
		first := heldUpload(t, r)
		kernel := graph.Described{Purl: "pkg:deb/debian/linux-image@5.10", Name: "linux-image", Version: "5.10"}
		nine := finding.Reported{Issue: finding.Named{Identifier: "CVE-2026-9999", Severity: "high"},
			Component: kernel}
		build := r.BuildOf(t, httpapitest.SeededBuild)
		r.Ran(t, build, []finding.Reported{nine})
		r.Shipped(t, httpapitest.SeededBuild, "second-upload", graph.Snapshot{
			Root: httpapitest.SeededRoot, Components: []graph.Described{kernel},
			Dependencies: []graph.Dependency{{Parent: httpapitest.SeededRoot, Child: kernel}},
		})
		second := heldUpload(t, r)
		r.Ran(t, build, []finding.Reported{nine, {
			Issue: finding.Named{Identifier: "CVE-2026-2000", Severity: "high"}, Component: kernel}})
		now := time.Now().UTC()
		today, back := now.Format(time.DateOnly), now.AddDate(0, 0, -10).Format(time.DateOnly)
		text := "SELECT moved_at, COUNT(*) FROM moves EVERY moved_at DAY LAST 14 DAYS"
		got := opened(t, r, "private", countedLink("", text, "", back, today, nil))
		read := map[string]string{}
		var closing, opening int64
		said := func(upload *int64, rescan bool) string {
			switch {
			case upload != nil:
				return fmt.Sprintf("upload %d", *upload)
			case rescan:
				return "rescan"
			}
			return "unknown"
		}
		for _, row := range got.Rows {
			read[row.Issue+" opened"] = said(row.OpenedUpload, row.OpenedRescan)
			if row.ClosedRun != nil {
				read[row.Issue+" closed"] = said(row.ClosedUpload, row.ClosedRescan)
				if row.Issue == "CVE-2026-1000" && row.OpenedRun != nil {
					closing, opening = *row.ClosedRun, *row.OpenedRun
				}
			}
		}
		for move, want := range map[string]string{
			"CVE-2026-9999 opened": fmt.Sprintf("upload %d", first),
			"CVE-2026-1000 opened": fmt.Sprintf("upload %d", first),
			"CVE-2026-1000 closed": "rescan",
			"CVE-2026-2000 opened": fmt.Sprintf("upload %d", second),
		} {
			if read[move] != want {
				t.Errorf("the list reads %v, want %s naming %s", read, move, want)
			}
		}
		file := httpapitest.AsPerson(t, r, "private", http.MethodGet, countedLink("csv", text, "", back, today, nil), "")
		rows := fileRows(t, file)
		if !slices.ContainsFunc(rows, func(row string) bool {
			return strings.Contains(row, "CVE-2026-1000") &&
				strings.Contains(row, fmt.Sprintf(" %d %d %d rescan unexplained", opening, first, closing))
		}) {
			t.Errorf("the file names no upload and rescan for CVE-2026-1000:\n%s", file.Body.String())
		}
	})
}

func TestAMalformedCountIsRefusedSayingWhatToSend(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		today := time.Now().UTC().Format(time.DateOnly)
		for _, c := range []struct {
			text, from, through string
			values              map[string]string
			says                string
		}{
			{"SELECT built_at, COUNT(*) FROM backlog EVERY built_at DAY LAST 3 DAYS", "2026-01-01", today, nil, "one snapshot"},
			{"SELECT as_of, COUNT(*) FROM backlog EVERY as_of DAY LAST 3 DAYS", "", "", nil, "send from"},
			{"SELECT as_of, COUNT(*) FROM backlog EVERY as_of DAY LAST 3 DAYS", today, "2026-01-01", nil, "on or after"},
			{"SELECT as_of, COUNT(*) FROM backlog EVERY as_of DAY LAST 3 DAYS", "2026-01-01", today, nil, "one snapshot"},
			{"SELECT COUNT(*) FROM open_findings", today, "", nil, "leave from out"},
			{"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity", "", "", map[string]string{"product": "mine"},
				"breaks down by severity"},
			{"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity", "", "", map[string]string{"severity": "dire"},
				"severity takes"},
		} {
			got := httpapitest.AsPerson(t, r, "private", http.MethodGet,
				countedLink("", c.text, "", c.from, c.through, c.values), "")
			if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), c.says) {
				t.Errorf("%s from %q through %q %v answered %d, want 422 saying %q: %s", c.text, c.from, c.through,
					c.values, got.Code, c.says, got.Body.String())
			}
		}
		bySeverity := countedLink("", "SELECT severity, COUNT(*) FROM open_findings GROUP BY severity", "", "", "", nil)
		for _, c := range []struct{ link, says string }{
			{countedLink("", "SELECT severity, COUNT(*) AS findings FROM open_findings GROUP BY severity", "issues", "", "",
				nil), "counts no column called"},
			{bySeverity + "&value=high", "value is field:value"},
			{bySeverity + "&value=:high", "value is field:value"},
			{bySeverity + "&value=severity:high&value=severity:low", "names severity twice"},
			{changeLink("SELECT moved_at, COUNT(*) FROM moves EVERY moved_at DAY LAST 3 DAYS", today, today, nil) +
				"&count=count", "leave count out"},
			{changeLink("SELECT as_of, COUNT(*) FROM backlog EVERY as_of DAY LAST 3 DAYS", today, today, nil),
				"compares two snapshots"},
			{changeLink("SELECT opened_at, COUNT(*) FROM open_findings EVERY opened_at DAY LAST 3 DAYS", today, today,
				nil), "a change is read from"},
			{changeLink("SELECT moved_at, COUNT(*) FROM moves EVERY moved_at DAY LAST 3 DAYS", today, today,
				map[string]string{"colour": "red"}), "narrows by"},
			{changeLink("SELECT moved_at, COUNT(*) FROM moves EVERY moved_at DAY LAST 3 DAYS", today, today, nil) +
				"&narrow=component", "narrow is field:key"},
			{bySeverity + "&narrow=severity:high", "leave narrow out"},
		} {
			got := httpapitest.AsPerson(t, r, "private", http.MethodGet, c.link, "")
			if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), c.says) {
				t.Errorf("%s answered %d, want 422 saying %q: %s", c.link, got.Code, c.says, got.Body.String())
			}
		}
	})
}
