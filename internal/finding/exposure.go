// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"slices"
	"sort"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
)

// Reading is one point of a trend by build date: the moment each build in the
// scope is read at, the build time its upload read there states, and the
// builds whose first upload the point is.
//
// A build absent from Builds held no upload by the point's date, so it adds
// nothing to it.
type Reading struct {
	At     time.Time
	Builds map[int64]time.Time
	Built  map[int64]time.Time
	First  map[int64]bool
}

// TrendBuilds is the builds a trend over this scope reads, on products the
// subject may read, in identifier order.
func (s *Store) TrendBuilds(ctx context.Context, subject access.Subject, scope Scope) ([]int64, error) {
	if subject.Kind != access.Person {
		return nil, access.Denied("read how findings are trending")
	}
	products, all := subject.Products()
	return s.readableBuilds(ctx, scope, products, all)
}

// TrendAtReadings is the trend at these readings, oldest first: at each, the
// issues at components open in the scope, each build read at its own moment,
// and what moved since the reading before.
//
// An issue is open at a reading when, in some build the reading names, one of
// its findings opened at or before that build's moment and closed after it, or
// not at all: the trend's rule, applied to each build at its own moment. An
// issue published after the reading's date, and first seen here after it, is
// open at none of it, so a finding counts from the later of its upload's build
// time and the earlier of its issue's publication and its opening, or from the
// build time where the issue has no date. The unit,
// the severity an issue takes and the narrowing are the calendar trend's. The
// flows compare consecutive readings:
//
//   - new: open now, at no earlier reading, and held by a build that is not
//     first read here, or by one whose upload read here was built before the
//     issue was published and before it was first seen;
//   - baseline: open now for the first time, held only by builds first read
//     here, each upload read here built at or after the issue's publication or
//     its first sighting;
//   - returned: open now, not at the reading before, open at an earlier one,
//     other than restored;
//   - restored: a return whose departure was a removal by an upload that
//     moved a sharp share of its build's inventory, the burndown's rule;
//   - corrected: open at the reading before, not now, and every one of its
//     findings that closed in between closed by a resolution.
//
// The first reading has nothing before it, so only its baseline moves. The
// findings are read once, from the earliest moment through now, so the cost
// follows the earliest moment.
func (s *Store) TrendAtReadings(ctx context.Context, subject access.Subject, scope Scope, within Within,
	readings []Reading) ([]Point, error) {
	return s.trendAtReadings(ctx, subject, scope, within, readings, nil)
}

// TrendAtReadingsRows is TrendAtReadings with every issue at a component it
// counted, told by the same walk: each held open at a reading, as a stretch of
// that one reading, and each move at the reading it moved in, at the band the
// issue was open at.
func (s *Store) TrendAtReadingsRows(ctx context.Context, subject access.Subject, scope Scope, within Within,
	readings []Reading) ([]Point, *BurnRows, error) {
	rec := &burnRecorder{}
	points, err := s.trendAtReadings(ctx, subject, scope, within, readings, rec)
	if err != nil {
		return nil, nil, err
	}
	return points, &rec.out, nil
}

func (s *Store) trendAtReadings(ctx context.Context, subject access.Subject, scope Scope, within Within,
	readings []Reading, rec *burnRecorder) ([]Point, error) {

	if subject.Kind != access.Person {
		return nil, access.Denied("read how findings are trending")
	}
	points := make([]Point, len(readings))
	for k, r := range readings {
		points[k] = Point{At: r.At, BySeverity: map[string]int{}, NewBySeverity: map[string]int{},
			CorrectedBySeverity: map[string]int{}, ReturnedBySeverity: map[string]int{}}
		for build, first := range r.First {
			if _, read := r.Builds[build]; first && read {
				points[k].FirstScans++
			}
		}
	}
	products, all := subject.Products()
	var earliest time.Time
	for _, r := range readings {
		for _, at := range r.Builds {
			if earliest.IsZero() || at.Before(earliest) {
				earliest = at
			}
		}
	}
	if earliest.IsZero() || (!all && len(products) == 0) {
		return points, nil
	}
	narrow, builds, err := s.trendNarrowing(ctx, subject, products, all, scope, within)
	if err != nil {
		return nil, err
	}
	rows, err := s.momentsOf(ctx, narrow, within, builds, earliest, true, false, nil)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].key().less(rows[j].key()) })

	n := len(readings)
	open := make([]bool, n)
	rank := make([]int, n)
	band := make([]string, n)
	// openRow[k] is the finding the issue is open by at reading k, at the
	// band it is counted at, told to a recorder.
	openRow := make([]*trendRow, n)
	// fresh[k] is whether every build holding the issue at reading k is first
	// read there.
	fresh := make([]bool, n)
	// quiet[k] is whether a finding open at reading k-1 closed before reading
	// k by something other than a resolution.
	quiet := make([]bool, n)
	openAt := func(row trendRow, at time.Time) bool {
		return !row.OpenedAt.After(at) && (row.ClosedAt == nil || row.ClosedAt.After(at))
	}
	// Undisclosed at a moment: published after it and first seen here after
	// it too. An issue with no date is disclosed at every moment, and one a
	// scan found before its publication counts from the sighting, so an
	// upload replaced before the publication still shows it.
	undisclosed := func(row trendRow, at time.Time) bool {
		return row.Published != nil && row.Published.After(at) && row.OpenedAt.After(at)
	}
	// A return is told from a broken inventory put right by the closure it
	// reverses, asked once every return is known, as on the burndown.
	type comeBack struct {
		point    int
		severity string
		closure  *trendRow
		id       trendKey
		row      *trendRow
	}
	var returns []comeBack
	for i := 0; i < len(rows); {
		from := i
		id := rows[i].key()
		clear(open)
		clear(rank)
		clear(band)
		clear(openRow)
		clear(quiet)
		for k := range fresh {
			fresh[k] = true
		}
		for ; i < len(rows) && rows[i].key() == id; i++ {
			row := rows[i]
			this := &rows[i]
			r := Ranks(row.Severity)
			for k, reading := range readings {
				at, read := reading.Builds[row.BuildID]
				if !read {
					continue
				}
				if openAt(row, at) && !undisclosed(row, reading.At) {
					// An issue open at two of its components' versions, or in
					// two builds, takes the strictest band, as the trend's
					// open does.
					if !open[k] || r > rank[k] {
						open[k], rank[k], band[k], openRow[k] = true, r, row.Severity, this
					}
					// An issue disclosed after its upload was built arrives
					// on its disclosure, never with the inventory.
					if !reading.First[row.BuildID] || undisclosed(row, reading.Built[row.BuildID]) {
						fresh[k] = false
					}
				}
				if k == 0 {
					continue
				}
				// Open when this build was read before, gone by now, and not
				// by a fix: the departure is no correction.
				before, readBefore := readings[k-1].Builds[row.BuildID]
				if readBefore && openAt(row, before) && !openAt(row, at) &&
					row.ClosedAt != nil && !Closure(row.ClosedBecause).Resolves() {
					quiet[k] = true
				}
			}
		}
		for k := range readings {
			if open[k] {
				points[k].Open++
				points[k].BySeverity[band[k]]++
				rec.at(k, band[k], id, openRow[k])
			}
			was := k > 0 && open[k-1]
			switch {
			case open[k] && !was:
				switch {
				case slices.Contains(open[:max(k-1, 0)], true):
					returns = append(returns, comeBack{point: k, severity: band[k],
						closure: reversedBy(rows[from:i], readings[k-1]), id: id, row: openRow[k]})
				case fresh[k]:
					points[k].Baseline++
					rec.moved(k, MovedBaseline, band[k], id, openRow[k], 0)
				case k > 0:
					points[k].New++
					points[k].NewBySeverity[band[k]]++
					rec.moved(k, MovedNew, band[k], id, openRow[k], 0)
				}
			case was && !open[k] && !quiet[k]:
				points[k].Corrected++
				points[k].CorrectedBySeverity[band[k-1]]++
				rec.moved(k, MovedFixed, band[k-1], id, openRow[k-1], 0)
			}
		}
	}

	closures := make([]*trendRow, 0, len(returns))
	for _, r := range returns {
		closures = append(closures, r.closure)
	}
	sharp, err := s.sharpRemovals(ctx, closures)
	if err != nil {
		return nil, err
	}
	for _, r := range returns {
		if sharp[r.closure] {
			points[r.point].Restored++
			rec.moved(r.point, MovedRestored, r.severity, r.id, r.row, 0)
		} else {
			points[r.point].Returned++
			points[r.point].ReturnedBySeverity[r.severity]++
			rec.moved(r.point, MovedReturned, r.severity, r.id, r.row, 0)
		}
	}
	return points, nil
}

// reversedBy is the closure that took an issue out of the open set by this
// reading: the latest of its findings to close, in a build the reading names,
// by the moment that build is read at. Absent where none closed.
func reversedBy(rows []trendRow, r Reading) *trendRow {
	var last *trendRow
	for i := range rows {
		row := &rows[i]
		at, read := r.Builds[row.BuildID]
		if !read || row.ClosedAt == nil || row.ClosedAt.After(at) {
			continue
		}
		if last == nil || row.ClosedAt.After(*last.ClosedAt) {
			last = row
		}
	}
	return last
}
