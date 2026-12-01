// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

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
