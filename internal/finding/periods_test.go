// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"slices"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/finding"
)

// midnight is the start of a day in UTC.
func midnight(t *testing.T, day string) time.Time {
	t.Helper()
	at, err := time.Parse(time.DateOnly, day)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// dated is each end as the last day it closes.
func dated(ends []time.Time) []string {
	out := make([]string, 0, len(ends))
	for _, end := range ends {
		out = append(out, end.Add(-time.Nanosecond).Format(time.DateOnly))
	}
	return out
}

func TestAMonthIsACalendarMonthInUTCTheLastToDate(t *testing.T) {
	// Today is 2028-03-10: the last period is March to date, and every one
	// before it a whole calendar month, a leap February and December into
	// January included.
	last := midnight(t, "2028-03-11")
	got := dated(finding.Monthly.Ends(midnight(t, "2027-11-15"), last))
	want := []string{"2027-11-30", "2027-12-31", "2028-01-31", "2028-02-29", "2028-03-10"}
	if !slices.Equal(got, want) {
		t.Errorf("months since 2027-11-15 end on %v, want %v", got, want)
	}

	for _, c := range []struct {
		at, end string
	}{
		{"2028-02-29T23:59:59Z", "2028-02-29"},
		{"2028-03-01T00:00:00Z", "2028-02-29"},
		{"2028-03-01T00:00:01Z", "2028-03-10"},
		{"2027-12-31T12:00:00Z", "2027-12-31"},
		{"2028-01-01T00:00:01Z", "2028-01-31"},
		{"2028-03-10T23:00:00Z", "2028-03-10"},
	} {
		at, err := time.Parse(time.RFC3339, c.at)
		if err != nil {
			t.Fatal(err)
		}
		if got := dated([]time.Time{finding.Monthly.End(at, last)})[0]; got != c.end {
			t.Errorf("%s is in the month dated %s, want %s", c.at, got, c.end)
		}
	}
}

func TestLastNMonthsStartsOnTheFirstOfTheEarliest(t *testing.T) {
	for _, c := range []struct {
		last  string
		n     int
		start string
	}{
		{"2028-03-11", 1, "2028-03-01"},
		{"2028-03-11", 3, "2028-01-01"},
		{"2028-03-11", 4, "2027-12-01"},
		{"2028-04-01", 1, "2028-03-01"},
		{"2028-03-01", 2, "2028-01-01"},
	} {
		last := midnight(t, c.last)
		start := finding.Monthly.Back(c.n, last)
		if got := start.Format(time.DateOnly); got != c.start {
			t.Errorf("the last %d months before %s start on %s, want %s", c.n, c.last, got, c.start)
		}
		if ends := finding.Monthly.Ends(start, last); len(ends) != c.n {
			t.Errorf("the last %d months before %s are %d periods: %v", c.n, c.last, len(ends), dated(ends))
		}
	}
}

func TestAWeekEndsOnTheLastDayAndWholeWeeksBeforeIt(t *testing.T) {
	week := finding.Step{Days: 7}
	last := midnight(t, "2026-03-21")
	if got, want := dated(week.Ends(midnight(t, "2026-03-04"), last)),
		[]string{"2026-03-06", "2026-03-13", "2026-03-20"}; !slices.Equal(got, want) {
		t.Errorf("weeks since 2026-03-04 end on %v, want %v", got, want)
	}
	if got := week.Back(2, last).Format(time.DateOnly); got != "2026-03-07" {
		t.Errorf("the last two weeks start on %s", got)
	}
	if got := dated([]time.Time{week.End(midnight(t, "2026-03-14"), last)})[0]; got != "2026-03-13" {
		t.Errorf("the end of 2026-03-13 is in the week dated %s", got)
	}
}
