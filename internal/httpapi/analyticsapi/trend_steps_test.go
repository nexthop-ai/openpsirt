// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

func TestStepsEndAtTheComingMidnightUTC(t *testing.T) {
	// Mid-afternoon, so a window ending now and one ending at midnight differ
	// by the hours left in the day, and a fix at 23:00 lands on its own date.
	now := time.Date(2026, 1, 10, 15, 0, 0, 0, time.FixedZone("UTC+5", 5*3600))
	for _, one := range []struct {
		steps core.Steps
		since time.Time
	}{
		{core.Steps{Days: 3}, time.Date(2026, 1, 8, 0, 0, 0, 0, time.UTC)},
		{core.Steps{Weeks: 2}, time.Date(2025, 12, 28, 0, 0, 0, 0, time.UTC)},
	} {
		since, step, steps, err := one.steps.Window(now)
		if err != nil {
			t.Fatal(err)
		}
		until := since.Add(time.Duration(steps) * step)
		if !since.Equal(one.since) || !until.Equal(time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("%+v runs from %s to %s, want from %s to the coming midnight UTC, 2026-01-11",
				one.steps, since.UTC(), until.UTC(), one.since)
		}
	}
}

// A backlog asked in weeks has a row per week, the last of them counting
// what is open now and the day before it.
func TestABacklogInWeeksEndsWithWhatIsOpenNow(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedWithEvidence(t)
		asked := time.Now().UTC()
		got := askOver(t, r, "reader", `{"from":"backlog","measures":["issues_at_components"],`+
			`"every":{"column":"as_of","unit":"week","last":4}}`)
		answered := time.Now().UTC()
		if len(got.Rows) != 4 {
			t.Fatalf("asked for four weeks and got %d rows", len(got.Rows))
		}
		if got.lastOf(t, "issues_at_components") == 0 {
			t.Error("the backlog ends with nothing open, but something is")
		}
		last, before := got.Rows[3][0], got.Rows[2][0]
		endingOn := func(day time.Time) bool {
			return last == day.Format(time.DateOnly) && before == day.AddDate(0, 0, -7).Format(time.DateOnly)
		}
		if !endingOn(asked) && !endingOn(answered) {
			t.Errorf("the last two weeks end on %v and %v, want the request's day and a week before", before, last)
		}
	})
}
