// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"slices"
	"time"
)

// Step is how a trend's days are divided into periods. Every period ends at
// a midnight UTC, the last at the coming one, and holds the moments after
// the period before it ends through its own end.
//
// Days divides them into periods of that many days, counted back from the
// last, so the first holds what is left over. Month divides them into
// calendar months in UTC, the last to date. A month differs in length, so it
// is never a number of days.
type Step struct {
	Days  int
	Month bool
}

// Daily and Monthly are the steps of a day and a calendar month.
var (
	Daily   = Step{Days: 1}
	Monthly = Step{Month: true}
)

// End is the end of the period holding a moment, where the last period ends
// at last. A moment on a period's end is in that period.
func (s Step) End(at, last time.Time) time.Time {
	at = at.UTC()
	if s.Month {
		end := time.Date(at.Year(), at.Month(), 1, 0, 0, 0, 0, time.UTC)
		if !end.Equal(at) {
			end = end.AddDate(0, 1, 0)
		}
		if end.After(last) {
			return last
		}
		return end
	}
	length := time.Duration(max(s.Days, 1)) * 24 * time.Hour
	return last.Add(-(last.Sub(at) / length) * length)
}

// start is the start of the period ending at end.
func (s Step) start(end time.Time) time.Time {
	if s.Month {
		day := end.Add(-24 * time.Hour)
		return time.Date(day.Year(), day.Month(), 1, 0, 0, 0, 0, time.UTC)
	}
	return end.AddDate(0, 0, -max(s.Days, 1))
}

// Ends is the end of every period from the one holding since through the
// one ending at last, oldest first.
func (s Step) Ends(since, last time.Time) []time.Time {
	var out []time.Time
	for end := last.UTC(); end.After(since); end = s.start(end) {
		out = append(out, end)
	}
	slices.Reverse(out)
	return out
}

// Back is the day the first of n periods starts, where the last ends at
// last.
func (s Step) Back(n int, last time.Time) time.Time {
	start := last.UTC()
	for range n {
		start = s.start(start)
	}
	return start
}
