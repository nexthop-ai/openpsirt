// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analysis

import (
	"testing"
	"time"
)

// moves is each step's opened and fixed, and what is not fixed at its end.
func moves(points []TrendPoint) [][3]int {
	out := make([][3]int, 0, len(points))
	for _, p := range points {
		out = append(out, [3]int{p.NotFixed, p.Opened, p.Fixed})
	}
	return out
}

func TestACodeFindingFixedAndBackWithinADayIsNoMove(t *testing.T) {
	since := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	at := func(day, hour int) time.Time { return since.AddDate(0, 0, day).Add(time.Duration(hour) * time.Hour) }
	closed := func(day, hour int) *time.Time { c := at(day, hour); return &c }
	row := func(occurrence string, opened time.Time, closed *time.Time) stepRow {
		return stepRow{occurrence: occurrence, series: "s", method: "static", tier: "other",
			openedAt: opened, closedAt: closed}
	}
	for name, c := range map[string]struct {
		rows []stepRow
		want [][3]int
	}{
		// Fixed at ten on day 1 and found again at two the same day: the
		// day ends with it not fixed, as the day before did. The later row
		// is listed first, so the spans are read in order only once sorted.
		"fixed and back within a day": {
			rows: []stepRow{row("a", at(1, 14), nil), row("a", at(0, 9), closed(1, 10))},
			want: [][3]int{{1, 0, 0}, {1, 0, 0}, {1, 0, 0}},
		},
		// Fixed on day 1, back on day 2: a fix, then an opening.
		"fixed, then back a day later": {
			rows: []stepRow{row("b", at(2, 9), nil), row("b", at(0, 9), closed(1, 10))},
			want: [][3]int{{1, 0, 0}, {0, 0, 1}, {1, 1, 0}},
		},
		// Open before the window: the first step has no step before it, so
		// it opens nothing.
		"open before the window": {
			rows: []stepRow{row("c", since.AddDate(0, 0, -5), nil)},
			want: [][3]int{{1, 0, 0}, {1, 0, 0}, {1, 0, 0}},
		},
	} {
		got := moves(stepPoints(c.rows, since, 24*time.Hour, 3, nil))
		if len(got) != len(c.want) {
			t.Fatalf("%s: %d steps, want %d", name, len(got), len(c.want))
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: steps are %v, want %v (not fixed, opened, fixed)", name, got, c.want)
				break
			}
		}
	}
}
