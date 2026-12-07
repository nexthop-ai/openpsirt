// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"slices"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// disclosedScene is the two issues on the kernel in an upload built five
// days back and scanned today: CVE-2026-9999 published three days back,
// after the build, and CVE-2026-1000 asked of OSV and given no date.
func disclosedScene(t *testing.T, r *httpapitest.Reach) {
	t.Helper()
	r.ScannedTwoIssues(t)
	now := time.Now().UTC()
	if _, err := r.DB.DB.NewUpdate().Table("scan").Set(`"built_at" = ?`, now.AddDate(0, 0, -5)).
		Where("1 = 1").Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	for identifier, at := range map[string]*time.Time{"CVE-2026-9999": new(now.AddDate(0, 0, -3)), "CVE-2026-1000": nil} {
		if _, err := r.DB.DB.NewUpdate().Table("vulnerability").Set(`"published_at" = ?`, at).
			Set(`"dates_asked_at" = ?`, now).Where(`"identifier" = ?`, identifier).Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestACountByBuildDateListsAnIssueAtItsPublication(t *testing.T) {
	// By build date the issue published after the build is new on its
	// publication day and the undated one is the build's baseline; by the day
	// moved both arrived today, with the scan.
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		disclosedScene(t, r)
		day := func(back int) string { return time.Now().UTC().AddDate(0, 0, -back).Format(time.DateOnly) }
		built := "SELECT built_at, move, COUNT(*) FROM moves EVERY built_at DAY LAST 7 DAYS GROUP BY move"
		if got := opened(t, r, "private", countedLink("", built, "", day(3), "", map[string]string{"move": "new"})); got.Count != 1 ||
			!slices.Equal(got.Listed(), []string{"CVE-2026-9999"}) {
			t.Errorf("new on the publication day counts %d and lists %v, want the issue published after the build",
				got.Count, got.Listed())
		}
		baseline := opened(t, r, "private", countedLink("", built, "", day(5), "", map[string]string{"move": "baseline"}))
		if listed := baseline.Listed(); !slices.Contains(listed, "CVE-2026-1000") || slices.Contains(listed, "CVE-2026-9999") {
			t.Errorf("the build's baseline lists %v, want the undated issue and not the one published after it", listed)
		}
		moved := "SELECT moved_at, COUNT(*) FILTER (WHERE move IN ('new', 'baseline')) AS arrived FROM moves " +
			"EVERY moved_at DAY LAST 7 DAYS"
		if got := opened(t, r, "private", countedLink("", moved, "", day(3), "", nil)); got.Count != 0 {
			t.Errorf("by the day moved, the publication day lists %v, want nothing", got.Listed())
		}
		if listed := opened(t, r, "private", countedLink("", moved, "", day(0), "", nil)).Listed(); !slices.Contains(listed, "CVE-2026-9999") ||
			!slices.Contains(listed, "CVE-2026-1000") {
			t.Errorf("by the day moved, today lists %v, want both issues, which the scan brought today", listed)
		}
		if httpapitest.EachCountHolds(t, r, "private", append(slices.Clone(builtQueries), moved)) == 0 {
			t.Fatal("no count was opened, so this checked nothing")
		}
	})
}
