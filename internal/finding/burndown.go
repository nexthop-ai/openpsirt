// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// MostBurndownDays is the most days a burndown is drawn over: two years, the
// widest window any trend covers.
const MostBurndownDays = 730

// mostProjectionDays is the furthest ahead a projected date is given: ten
// years. A date further out says nothing anybody plans by.
const mostProjectionDays = 10 * 365

// PaceMarks is what moves that are no work brought into the level each day,
// for a pace read over the latest days, every day where days is zero or more
// than are held. In: a first scan, an inventory put right, and a return whose
// departure was inside those days. Out, as a negative: a departure not done,
// a closure that is no progress or one since come back from. A return paired
// with a departure inside the window is taken out with it, so the pair nets
// to nothing; a return from before the window is work arriving. A severity
// floor narrows the burndown itself, so every band held is counted.
func (b *Burndown) PaceMarks(days int) []int {
	start := 0
	if days > 0 {
		start = max(0, len(b.Points)-days)
	}
	out := make([]int, len(b.Points))
	for i := range b.Points {
		p := &b.Points[i]
		out[i] = p.Baseline + p.Restored - p.Departed
		for _, left := range p.returnedLeft {
			if left >= start {
				out[i]++
			}
		}
	}
	return out
}

// BurnPoint is one day of a burndown: what was left at its end, and what moved
// in it.
//
// Left is open and answered by nothing that takes it off the backlog: an issue
// at a component with a finding open and not under a dismissal in force. Each
// count is of issues at components, as the trend counts.
type BurnPoint struct {
	At   time.Time
	Left int
	// BySeverity is what was left, split by the severity each held.
	BySeverity map[string]int
	// NoFix is the floor: what was left with no open finding of it in the
	// selection holding a fixed version at the day's end, and
	// NoFixBySeverity the same split by the severity each held.
	NoFix           int
	NoFixBySeverity map[string]int
	// AnsweredBySeverity is what is open and answered by a dismissal in
	// force on every finding, off the backlog and still open, split by the
	// severity each held; AnsweredNoFixBySeverity is the part of that split
	// with no fixed version, as NoFix is of what was left.
	AnsweredBySeverity      map[string]int
	AnsweredNoFixBySeverity map[string]int
	// New and Returned push the line up: in the backlog for the first time,
	// and back in it after having been in the selection before, a dismissal
	// lapsing or being withdrawn included.
	New      int
	Returned int
	// Fixed and Dismissed pull it down: left by a fix, or answered by a
	// dismissal in force or a publisher's statement that it is not affected.
	// Either stops counting when its issue comes back, at whatever later
	// moment, so a done issue is one still done now.
	Fixed     int
	Dismissed int
	// Restored, Baseline and FirstScans are marks, never moves: an inventory
	// a sharp removal broke put right, what a build's first scan brought, and
	// how many builds were first scanned that day. Departed is the mark out:
	// left the backlog and not done, by a closure that is no progress or by
	// one it has since come back from. Every departure is fixed, dismissed or
	// departed, so a day's change in Left is its moves and marks in less its
	// moves and marks out.
	Restored   int
	Baseline   int
	FirstScans int
	Departed   int
	// returnedLeft is the day each of Returned departed on, -1 where that
	// was before the first day.
	returnedLeft []int
	// Moved splits each move by the severity its issue held: a move in at
	// the day's end, a move out at the day before's. It is keyed by the
	// move's own field name, New, Returned, Fixed, Dismissed, Restored,
	// Baseline and Departed, then by severity.
	Moved map[string]map[string]int
}

// The moves Moved splits, by the name of the field counting each.
const (
	MovedNew       = "New"
	MovedReturned  = "Returned"
	MovedFixed     = "Fixed"
	MovedDismissed = "Dismissed"
	MovedRestored  = "Restored"
	MovedBaseline  = "Baseline"
	MovedDeparted  = "Departed"
)

// move counts one move on a day at the severity its issue held.
func (p *BurnPoint) move(name, severity string) {
	if p.Moved[name] == nil {
		p.Moved[name] = map[string]int{}
	}
	p.Moved[name][severity]++
}

// Projection is where the pace takes a level, toward a target.
type Projection struct {
	// Target is the count it aims at.
	Target int
	// Days is how many days the pace was read over: every day drawn, or the
	// latest asked, fewer where fewer are held.
	Days int
	// From and To are the level at the start of those days and at the end
	// of the last, and Marks what moves that are no work brought into it
	// over them, net (Burndown.PaceMarks).
	From, To, Marks int
	// PerDay is the line's fall a day, those moves taken out: the negated
	// least-squares slope of the level each day, less the marks so far.
	// Converging is whether it is above zero, and ReachedOn the day the line
	// reaches the target at that pace, where it does and is above it today.
	PerDay     float64
	Converging bool
	ReachedOn  *time.Time
}

// ChosenPackage is one package a name or an identifier prefix chose, so a reader can
// see two ecosystems sharing a name and pick one.
type ChosenPackage struct {
	Package   string
	Ecosystem string
	Name      string
}

// Burndown is the backlog of one selection from a day 0: what was left at the
// start, each day after it, and where the pace takes it.
type Burndown struct {
	// Since is day 0's start, a midnight UTC, Start what was left then and
	// StartNoFix the floor then, each split by the severity it held.
	Since                time.Time
	Start                int
	StartNoFix           int
	StartBySeverity      map[string]int
	StartNoFixBySeverity map[string]int
	Points               []BurnPoint
	// Now is the moment the burndown was worked out at, which a projection
	// of it counts its days from.
	Now time.Time
	// Chosen is the packages the narrowing chose by name or identifier, at
	// most mostMatched of them, and MoreChosen whether it chose more.
	Chosen     []ChosenPackage
	MoreChosen bool
}

// mostMatched is how many chosen packages a burndown names back.
const mostMatched = 20

// Burndown works out the backlog of a selection day by day from day 0 through
// today, narrowed as a trend narrows, to issues rated at least as severe as
// least where one is named. Where its pace takes it is Projected's.
//
// The floor, each day's NoFix and the counts beside it, is worked out where
// floor is set, and is zero otherwise: it is read from the fix columns of every
// finding, which a reader of the backlog alone never needs.
//
// Day 0 is the day since falls on. Zero is the day the earliest finding in the
// selection opened at any severity: the first scan that found anything there. A day 0 more
// than 729 days back is moved to 729 days back, so at most MostBurndownDays are
// drawn, today included.
func (s *Store) Burndown(ctx context.Context, subject access.Subject, scope Scope, since time.Time,
	least string, within Within, floor bool) (*Burndown, error) {
	return s.burndown(ctx, subject, scope, since, least, within, floor, nil, nil, nil)
}

// BurndownLevels is Burndown for a reader of its levels at the end of each
// period of step: what was left at each end, split as Burndown splits it.
// Where day 0 is asked for and the narrowing chooses no package by name or
// prefix, only the moments still open at the first period's end are read, and
// only those levels are whole: the moves and marks, what was left at day 0 and
// on the days before the first period's end leave out what closed by then.
// Otherwise it is Burndown.
func (s *Store) BurndownLevels(ctx context.Context, subject access.Subject, scope Scope, since time.Time,
	least string, within Within, floor bool, step Step) (*Burndown, error) {
	return s.burndown(ctx, subject, scope, since, least, within, floor, nil, nil, &step)
}

// burndown is Burndown, telling rec each issue at a component it counts
// where rec is set. Where moved is set, only the issues whose state can
// change inside it are read and walked, so only the moves in it are whole:
// every count the points hold outside them leaves the rest out. Where levels
// is set, the read is BurndownLevels'.
func (s *Store) burndown(ctx context.Context, subject access.Subject, scope Scope, since time.Time,
	least string, within Within, floor bool, rec *burnRecorder, moved *movedWindow, levels *Step) (*Burndown, error) {

	if subject.Kind != access.Person {
		return nil, access.Denied("read how the backlog is burning down")
	}
	now := s.now().UTC()
	until := now.Truncate(24 * time.Hour).Add(24 * time.Hour)
	out := &Burndown{Now: now, StartBySeverity: map[string]int{}, StartNoFixBySeverity: map[string]int{}}
	products, all := subject.Products()
	if !all && len(products) == 0 {
		out.Since = until.Add(-24 * time.Hour)
		return out, nil
	}
	narrow, builds, err := s.trendNarrowing(ctx, subject, products, all, scope, within)
	if err != nil {
		return nil, err
	}
	earliest := until.Add(-MostBurndownDays * 24 * time.Hour)
	// With no day 0 asked for, the moments are read from the earliest day
	// drawn, and day 0 is the earliest opening among them. Every finding
	// opened since that day closed after it, so the read is the one day 0
	// asks for, and the first opening is not read as a statement of its own
	// over every finding of the selection.
	fromFirst := since.IsZero()
	if fromFirst {
		since = earliest
	}
	since = since.UTC().Truncate(24 * time.Hour)
	if since.Before(earliest) {
		since = earliest
	}
	if !since.Before(until) {
		since = until.Add(-24 * time.Hour)
	}

	// Told only what moved in a window, the issues read are those whose state
	// can change in it.
	var issues []int64
	var answered map[momentKey]heldSpans
	if moved != nil {
		if answered, err = s.dismissedSpans(ctx, narrow, since, nil, now); err != nil {
			return nil, err
		}
		if issues, err = s.movedIssues(ctx, narrow, builds, since, *moved, answered); err != nil {
			return nil, err
		}
	}
	// Read for its levels, a moment closed by the first period's end is open
	// at none of them. Day 0 is then the day asked, never one the moments
	// decide, and the packages a name chose are named from every moment read,
	// so either keeps the whole read.
	read := since
	levelsOnly := levels != nil && !fromFirst && !within.chooses() && moved == nil && rec == nil
	if levelsOnly {
		read = levels.End(since.Add(24*time.Hour), until)
	}
	rows, err := s.momentsOf(ctx, narrow, within, builds, read, false, floor, issues)
	if err != nil {
		return nil, err
	}
	if !floor {
		// Every finding read as fixed throughout, so no day holds a floor.
		for i := range rows {
			rows[i].FixUnplaced = rows[i].Findings
		}
	}
	if fromFirst {
		var first *time.Time
		for i := range rows {
			if at := rows[i].OpenedAt; !at.IsZero() && (first == nil || at.Before(*first)) {
				first = &at
			}
		}
		if first == nil {
			// Nothing open since the earliest day drawn: day 0 is the first
			// opening of the selection, if it holds any.
			if first, err = s.firstOpened(ctx, narrow, within, `1 = 1`); err != nil {
				return nil, err
			}
			if first == nil {
				out.Since = until.Add(-24 * time.Hour)
				return out, nil
			}
		}
		day := first.UTC().Truncate(24 * time.Hour)
		if day.After(since) {
			// A finding that closed by the earliest day drawn is not among
			// the moments, and opened before it: where the selection holds
			// one, day 0 stays the earliest day drawn. Through the group
			// index this is a range of each build that is empty unless the
			// history reaches back that far.
			older, err := s.firstOpened(ctx, narrow, within, `"f"."closed_at" <= ?`, since)
			if err != nil {
				return nil, err
			}
			if older != nil {
				day = since
			}
		}
		if day.After(since) {
			since = day
			if !since.Before(until) {
				since = until.Add(-24 * time.Hour)
			}
			// A moment closing at the first opening's midnight is outside
			// what day 0 reads.
			kept := rows[:0]
			for _, row := range rows {
				if row.ClosedAt == nil || row.ClosedAt.After(since) {
					kept = append(kept, row)
				}
			}
			rows = kept
		}
	}
	days := int(until.Sub(since) / (24 * time.Hour))
	out.Since = since
	// What the name or prefix chose, before the floor narrows it: a name
	// whose issues are all below the floor still names its package.
	out.Chosen, out.MoreChosen = chosenPackages(rows, within)
	if band := Band(least); least != "" {
		// Unrated reads as medium, as everything that filters on a band reads it.
		floor := Ranks(band)
		kept := rows[:0]
		for _, row := range rows {
			if Ranks(Band(row.Severity)) >= floor {
				kept = append(kept, row)
			}
		}
		rows = kept
	}
	// A first scan, the history before day 0 and a sharp removal tell moves
	// and marks apart, and a reader of the levels alone reads none of them.
	var first map[int64]time.Time
	if !levelsOnly {
		if first, err = s.firstScans(ctx, rows, since); err != nil {
			return nil, err
		}
	}
	if answered == nil {
		if answered, err = s.dismissedSpans(ctx, narrow, since, rows, now); err != nil {
			return nil, err
		}
	}

	sort.SliceStable(rows, func(i, j int) bool { return rows[i].key().less(rows[j].key()) })
	type identity struct {
		id        trendKey
		from, to  int
		minOpened time.Time
	}
	var identities []identity
	var unseen []trendKey
	for i := 0; i < len(rows); {
		one := identity{id: rows[i].key(), from: i, minOpened: rows[i].OpenedAt}
		for ; i < len(rows) && rows[i].key() == one.id; i++ {
			if rows[i].OpenedAt.Before(one.minOpened) {
				one.minOpened = rows[i].OpenedAt
			}
		}
		one.to = i
		if one.minOpened.After(since) {
			unseen = append(unseen, one.id)
		}
		identities = append(identities, one)
	}
	var before map[trendKey]*trendRow
	if !levelsOnly {
		if before, err = s.presentBefore(ctx, narrow, within, since, unseen); err != nil {
			return nil, err
		}
	}
	day := 24 * time.Hour
	// bound(j) is the j-th boundary: day 0's start, then each day's end.
	bound := func(j int) time.Time { return since.Add(time.Duration(j) * day) }
	stepOf := func(at time.Time) int {
		d := at.Sub(since)
		if d <= 0 {
			return -1
		}
		return int((d+day-1)/day) - 1
	}
	points := make([]BurnPoint, days)
	for k := range points {
		points[k] = BurnPoint{At: bound(k + 1), BySeverity: map[string]int{}, NoFixBySeverity: map[string]int{},
			AnsweredBySeverity: map[string]int{}, AnsweredNoFixBySeverity: map[string]int{},
			Moved: map[string]map[string]int{}}
	}
	for _, started := range first {
		if k := stepOf(started); k >= 0 && k < days {
			points[k].FirstScans++
		}
	}

	// A return back from absent is judged after every identity is read, so
	// the uploads deciding them are worked out in one pass.
	type comeBack struct {
		day      int
		severity string
		closure  *trendRow
		left     int
		id       trendKey
		row      *trendRow
	}
	var absent []comeBack
	counts := newDayCounts(days)
	var cuts []int
	var lows, highs []int
	for _, one := range identities {
		group := rows[one.from:one.to]
		// Each row's open boundaries: opened at or before, and closed after
		// or not at all.
		lows, highs = lows[:0], highs[:0]
		for i := range group {
			row := &group[i]
			lo, hi := boundaryAtOrAfter(since, day, row.OpenedAt), days
			if row.ClosedAt != nil {
				hi = min(hi, boundaryAtOrAfter(since, day, *row.ClosedAt)-1)
			}
			lows, highs = append(lows, max(lo, 0)), append(highs, hi)
		}
		// The latest moment the issue was left in the backlog, which says
		// whether a leaving has held through now.
		var lastLeft time.Time
		baseline := map[int]bool{}
		for i := range group {
			row := &group[i]
			end := now
			if row.ClosedAt != nil && row.ClosedAt.Before(end) {
				end = *row.ClosedAt
			}
			if last := answered[row.moment()].lastLeft(row.OpenedAt, end, row.Findings, row.ClosedAt == nil); last.After(lastLeft) {
				lastLeft = last
			}
			if row.OpenedRunID != nil {
				if _, firstScan := first[*row.OpenedRunID]; firstScan {
					if k := stepOf(row.OpenedAt); k >= 0 && k < days {
						baseline[k] = true
					}
				}
			}
		}
		// The boundaries the issue's state can change at: a row opening or
		// closing, a fixed version becoming available, and a dismissal
		// starting or stopping. Between two the state is the same, so it is
		// worked out once a stretch and counted over the stretch, never once
		// a day: an issue open for two years is a stretch or two.
		cuts = append(cuts[:0], 0)
		for i := range group {
			row := &group[i]
			cuts = append(cuts, lows[i], highs[i]+1)
			if row.FixUnplaced == 0 && row.FixedFrom != nil {
				cuts = append(cuts, firstBoundaryAfter(since, day, *row.FixedFrom))
			}
			for _, span := range answered[row.moment()] {
				cuts = append(cuts, boundaryAtOrAfter(since, day, span.from))
				if span.to != nil {
					cuts = append(cuts, boundaryAtOrAfter(since, day, *span.to))
				}
			}
		}
		slices.Sort(cuts)
		cuts = slices.Compact(cuts)
		stateAt := func(j int) burnState {
			at := bound(j)
			var st burnState
			for i := range group {
				if j < lows[i] || j > highs[i] {
					continue
				}
				row := &group[i]
				if rank := Ranks(row.Severity); !st.present || rank > st.rankedOpen {
					st.heldOpen, st.rankedOpen, st.openRow = row.Severity, rank, row
				}
				st.present = true
				if !st.fixed && row.fixedAt(at) {
					st.fixed = true
				}
				if answered[row.moment()].covered(at) < row.Findings {
					rank := Ranks(row.Severity)
					if !st.left || rank > st.ranked {
						st.left, st.held, st.ranked, st.leftRow = true, row.Severity, rank, row
					}
				}
			}
			return st
		}
		var was burnState
		// The day the issue last departed on, -1 before the first day.
		left := -1
		for c, from := range cuts {
			if from > days {
				break
			}
			to := days + 1
			if c+1 < len(cuts) {
				to = min(cuts[c+1], to)
			}
			is := stateAt(from)
			if from == 0 {
				if is.left {
					out.Start++
					out.StartBySeverity[is.held]++
					if !is.fixed {
						out.StartNoFix++
						out.StartNoFixBySeverity[is.held]++
					}
				}
			}
			// Boundary j closes day j-1.
			counts.hold(max(from, 1)-1, to-1, is)
			rec.held(max(from, 1)-1, to-1, is, one.id)
			if from == 0 {
				was = is
				continue
			}
			k := from - 1
			switch {
			case is.left && !was.left:
				switch {
				case before[one.id] != nil || !one.minOpened.After(bound(k)):
					// Back from absent after a sharp removal is the inventory
					// put right; anything else back is returned, a dismissal
					// that stopped standing included.
					if !was.present {
						absent = append(absent, comeBack{k, is.held, lastClosure(group, before[one.id], bound(k)), left,
							one.id, is.leftRow})
					} else {
						points[k].Returned++
						points[k].returnedLeft = append(points[k].returnedLeft, left)
						points[k].move(MovedReturned, is.held)
						rec.moved(k, MovedReturned, is.held, one.id, is.leftRow,
							rec.ending(group, answered, bound(k), bound(k+1)))
					}
				case baseline[k]:
					points[k].Baseline++
					points[k].move(MovedBaseline, is.held)
					rec.moved(k, MovedBaseline, is.held, one.id, is.leftRow, 0)
				default:
					points[k].New++
					points[k].move(MovedNew, is.held)
					rec.moved(k, MovedNew, is.held, one.id, is.leftRow, 0)
				}
			case was.left && !is.left:
				left = k
				// Done only where it has stayed done through now; every other
				// departure is the mark out, so the line's every move down is
				// a move or a mark.
				closed := rec.closedIn(group, bound(k), bound(k+1), was.leftRow)
				switch {
				case lastLeft.After(bound(k + 1)):
					points[k].Departed++
					points[k].move(MovedDeparted, was.held)
					rec.moved(k, MovedDeparted, was.held, one.id, closed, rec.starting(group, answered, bound(k), bound(k+1)))
				case is.present:
					points[k].Dismissed++
					points[k].move(MovedDismissed, was.held)
					rec.moved(k, MovedDismissed, was.held, one.id, was.leftRow,
						rec.starting(group, answered, bound(k), bound(k+1)))
				default:
					switch leftBy(group, bound(k), bound(k+1)) {
					case byFix:
						points[k].Fixed++
						points[k].move(MovedFixed, was.held)
						rec.moved(k, MovedFixed, was.held, one.id, closed, 0)
					case byStatement:
						points[k].Dismissed++
						points[k].move(MovedDismissed, was.held)
						rec.moved(k, MovedDismissed, was.held, one.id, closed, 0)
					default:
						points[k].Departed++
						points[k].move(MovedDeparted, was.held)
						rec.moved(k, MovedDeparted, was.held, one.id, closed, 0)
					}
				}
			}
			was = is
		}
	}
	counts.into(points)
	closures := make([]*trendRow, 0, len(absent))
	for _, r := range absent {
		closures = append(closures, r.closure)
	}
	var sharp map[*trendRow]bool
	if !levelsOnly {
		if sharp, err = s.sharpRemovals(ctx, closures); err != nil {
			return nil, err
		}
	}
	for _, r := range absent {
		if sharp[r.closure] {
			points[r.day].Restored++
			points[r.day].move(MovedRestored, r.severity)
			rec.moved(r.day, MovedRestored, r.severity, r.id, r.row, 0)
		} else {
			points[r.day].Returned++
			points[r.day].returnedLeft = append(points[r.day].returnedLeft, r.left)
			points[r.day].move(MovedReturned, r.severity)
			rec.moved(r.day, MovedReturned, r.severity, r.id, r.row, 0)
		}
	}
	out.Points = points
	return out, nil
}

// boundaryAtOrAfter is the first boundary, counted from since in steps of
// step, at or after a moment: zero for a moment at or before since.
func boundaryAtOrAfter(since time.Time, step time.Duration, at time.Time) int {
	d := at.Sub(since)
	if d <= 0 {
		return 0
	}
	return int((d + step - 1) / step)
}

// leaving is how an issue that left the backlog by closing left it.
type leaving int

const (
	// byNothing is a closure that is no progress: superseded, unexplained, or
	// a mixture holding one.
	byNothing leaving = iota
	byFix
	// byStatement is every closure in the day a publisher's statement that
	// the occurrence is not affected.
	byStatement
)

// leftBy reads the closures of an issue's rows in the interval after one
// moment through another: a fix where every closure resolves or is a
// statement and one resolves, a statement where every one is a statement.
//
// A closure that is no progress, with another row of the issue open across
// it, is passed over: the issue stayed in the backlog through it, so it took
// nothing out. A version bump carrying the issue and a fix later the same day
// is a supersession then an upgrade, and the upgrade is how it left.
func leftBy(rows []trendRow, after, through time.Time) leaving {
	fixed, stated := false, false
	for i, row := range rows {
		if row.ClosedAt == nil || !row.ClosedAt.After(after) || row.ClosedAt.After(through) {
			continue
		}
		switch reason := Closure(row.ClosedBecause); {
		case reason.Resolves():
			fixed = true
		case reason == Disclaimed:
			stated = true
		case openAcross(rows, i):
		default:
			return byNothing
		}
	}
	switch {
	case fixed:
		return byFix
	case stated:
		return byStatement
	}
	return byNothing
}

// openAcross is whether another of an issue's rows was open at the moment
// one of them closed: opened at or before it, and closed after it or not at
// all.
func openAcross(rows []trendRow, closed int) bool {
	at := *rows[closed].ClosedAt
	for i, row := range rows {
		if i != closed && !row.OpenedAt.After(at) && (row.ClosedAt == nil || row.ClosedAt.After(at)) {
			return true
		}
	}
	return false
}

// Projected is the pace of a level, and the day it reaches a target from
// what it holds on the last day. Levels is the level at the start of the
// first day, then at the end of each; marks is what moves that are no work
// moved it by each day (Burndown.PaceMarks); days is how many of the latest
// are read, every one where it is zero or more than are held. Now is the
// moment the days were worked out at, whose day the date is counted from.
//
// The pace is the best-fit rate the line falls over the window, each day's
// level less the marks so far: a least-squares slope, so a batch of fixes or
// of disclosures on one day moves it by its share of the window, wherever in
// the window it falls. A window of fewer than two levels has no pace.
func Projected(levels, marks []int, days, target int, now time.Time) Projection {
	n := len(marks)
	start := 0
	if days > 0 {
		start = max(0, n-days)
	}
	out := Projection{Days: n - start, Target: target}
	if out.Days == 0 || len(levels) != n+1 {
		out.Days = 0
		return out
	}
	out.From, out.To = levels[start], levels[n]
	// The fitted line through (x, the level less the marks before it).
	var sumX, sumY, sumXY, sumXX float64
	adjusted := float64(levels[start])
	for x := 0; x <= out.Days; x++ {
		if x > 0 {
			out.Marks += marks[start+x-1]
			adjusted = float64(levels[start+x] - out.Marks)
		}
		fx := float64(x)
		sumX += fx
		sumY += adjusted
		sumXY += fx * adjusted
		sumXX += fx * fx
	}
	count := float64(out.Days + 1)
	slope := (count*sumXY - sumX*sumY) / (count*sumXX - sumX*sumX)
	out.PerDay = -slope
	// A fit of whole numbers leaves rounding below a millionth; a flat line
	// is flat.
	if math.Abs(out.PerDay) < 1e-9 {
		out.PerDay = 0
	}
	out.Converging = out.PerDay > 0
	if above := out.To - out.Target; out.Converging && above > 0 {
		ahead := float64(above) / out.PerDay
		if ahead <= mostProjectionDays {
			reached := now.Truncate(24 * time.Hour).Add(time.Duration(ahead*24) * time.Hour)
			out.ReachedOn = &reached
		}
	}
	return out
}

// chosenPackages is the packages the rows sit on where the narrowing chose
// them by name or identifier, with the ecosystem each is in, at most
// mostMatched, and whether there were more.
func chosenPackages(rows []trendRow, within Within) ([]ChosenPackage, bool) {
	if !within.chooses() {
		return nil, false
	}
	seen := map[string]bool{}
	var out []ChosenPackage
	for _, row := range rows {
		name := graph.PackageName(row.Purl)
		if name == "" {
			name = row.Component
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, ChosenPackage{Package: name, Ecosystem: graph.Ecosystem(row.Purl), Name: row.Component})
	}
	slices.SortFunc(out, func(a, b ChosenPackage) int {
		if a.Package < b.Package {
			return -1
		}
		if a.Package > b.Package {
			return 1
		}
		return 0
	})
	if len(out) > mostMatched {
		return out[:mostMatched], true
	}
	return out, false
}

// firstOpened is when the earliest finding the narrowing reads opened, of
// those meeting a condition, or nil where it reads none. It ignores a severity
// floor, so every floor of one selection draws from one day 0.
//
// With a prefix, grouped by component and each component's identifier read
// after: grouped on the identifier, a long text, MariaDB took 1.0 s after a
// year of history against 0.14 s on the component.
func (s *Store) firstOpened(ctx context.Context, narrow trendNarrowing, within Within, when string,
	args ...any) (*time.Time, error) {
	var read []struct {
		Purl   string    `bun:"purl"`
		Opened time.Time `bun:"opened"`
	}
	q := s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		ColumnExpr(`MIN("f"."opened_at") AS "opened"`)
	if within.byPurl() {
		q = q.ColumnExpr(`"f"."component_id" AS "component_id"`).GroupExpr(`"f"."component_id"`)
	}
	q, err := narrow(ctx, q, `"f"."opened_at" IS NOT NULL AND `+when, args...)
	if err != nil {
		return nil, err
	}
	if within.byPurl() {
		// By identifier, which is tested here rather than in the statement.
		q = s.db.NewSelect().TableExpr(`(?) AS "g"`, q).
			Join(`JOIN "component" AS "pc" ON "pc"."id" = "g"."component_id"`).
			ColumnExpr(`"g"."opened" AS "opened", COALESCE("pc"."purl", '') AS "purl"`)
	}
	if err := q.Scan(ctx, &read); err != nil {
		return nil, fmt.Errorf("read when the selection was first scanned: %w", err)
	}
	var first *time.Time
	for _, r := range read {
		if r.Opened.IsZero() || !within.keeps(r.Purl) {
			continue
		}
		if first == nil || r.Opened.Before(*first) {
			at := r.Opened
			first = &at
		}
	}
	return first, nil
}

// momentKey is one reduced moment, as the trend groups findings into them.
type momentKey struct {
	vulnerability, component, product int64
	opened, closed                    int64
	run                               int64
	because                           string
}

func (r trendRow) moment() momentKey {
	return momentOf(r.VulnerabilityID, r.ComponentID, r.ProductID, r.OpenedAt, r.ClosedAt, r.OpenedRunID,
		r.ClosedBecause)
}

// momentOf is the moment a finding's facts reduce to, for every reader keying
// on one.
func momentOf(vulnerability, component, product int64, opened time.Time, closed *time.Time, run *int64,
	because string) momentKey {

	k := momentKey{
		vulnerability: vulnerability, component: component, product: product,
		opened: opened.UnixNano(), because: because,
	}
	if closed != nil {
		k.closed = closed.UnixNano()
	}
	if run != nil {
		k.run = *run
	}
	return k
}

// heldSpan is how many findings of a moment a dismissal held, over one span.
type heldSpan struct {
	from     time.Time
	to       *time.Time
	findings int
	// decision is the dismissal holding them, zero for a span of a
	// consumer's edges.
	decision int64
}

// heldSpans is the spans dismissals held one moment's findings over.
type heldSpans []heldSpan

// covered is how many of the moment's findings were answered at a moment.
//
// Summed over the dismissals: two standing at once over the same finding count
// it twice, which is the one place this reads early.
func (a heldSpans) covered(at time.Time) int {
	n := 0
	for _, one := range a {
		if !one.from.After(at) && (one.to == nil || one.to.After(at)) {
			n += one.findings
		}
	}
	return n
}

// lastLeft is the latest moment from opened through end at which fewer than
// all of the moment's findings were answered, or the zero time where every
// moment of it was answered. Open is whether the row is open still, so its
// end is now and the moment after it counts.
func (a heldSpans) lastLeft(opened, end time.Time, findings int, open bool) time.Time {
	if len(a) == 0 {
		return end
	}
	if open && a.covered(end) < findings {
		return end
	}
	// The moments the count can change at, latest first: a span's end leaves
	// what it held, and the moment before a span's start is still unanswered.
	var edges []time.Time
	for _, one := range a {
		edges = append(edges, one.from)
		if one.to != nil {
			edges = append(edges, *one.to)
		}
	}
	slices.SortFunc(edges, func(x, y time.Time) int { return y.Compare(x) })
	for _, edge := range edges {
		if edge.After(end) || edge.Before(opened) {
			continue
		}
		// Just before a change, and at it.
		if before := edge.Add(-time.Nanosecond); !before.Before(opened) && a.covered(before) < findings {
			return before
		}
		if edge.Before(end) && a.covered(edge) < findings {
			return edge
		}
	}
	if a.covered(opened) < findings {
		return opened
	}
	return time.Time{}
}

// dismissedSpans reads, for the moments a burndown reads, or for every moment
// where rows is nil, the spans dismissals held their findings over: from
// agreement to when the agreement was taken back or the decision stopped, or
// from proposal for one needing nobody.
//
// A dismissal is matched to a finding as the deadline matches one: the
// product, the issue under any name it merged into, the occurrence, and the
// versions the finding holds, a wrong match at any version. A finding
// continues across its consumer's version, so a dismissal keyed on a
// consumer version is matched over the spans the build's edges say the
// finding sat under that version, whatever version it holds now.
func (s *Store) dismissedSpans(ctx context.Context, narrow trendNarrowing, since time.Time,
	rows []trendRow, now time.Time) (map[momentKey]heldSpans, error) {

	out := map[momentKey]heldSpans{}
	// Nil rows asks for every moment's spans.
	every := rows == nil
	if !every && len(rows) == 0 {
		return out, nil
	}
	wanted := make(map[momentKey]bool, len(rows))
	for _, row := range rows {
		wanted[row.moment()] = true
	}
	read, err := s.dismissals(ctx, narrow, since, `(`+KeyMatches+`) AND NOT (`+consumerKeyed+`)`, false)
	if err != nil {
		return nil, err
	}
	moved, err := s.dismissals(ctx, narrow, since, consumerKeyed, true)
	if err != nil {
		return nil, err
	}
	held, err := s.consumersHeld(ctx, moved)
	if err != nil {
		return nil, err
	}

	// The agreements each decision needing one was in force under.
	agreed := map[int64][]heldSpan{}
	var asked []int64
	seen := map[int64]bool{}
	for _, r := range append(append([]dismissalRow{}, read...), moved...) {
		if r.NeedsApproval && !seen[r.DecisionID] {
			seen[r.DecisionID] = true
			asked = append(asked, r.DecisionID)
		}
	}
	for start := 0; start < len(asked); start += database.BatchSize {
		chunk := asked[start:min(start+database.BatchSize, len(asked))]
		var approvals []struct {
			DecisionID  int64      `bun:"decision_id"`
			ApprovedAt  time.Time  `bun:"approved_at"`
			WithdrawnAt *time.Time `bun:"withdrawn_at"`
		}
		if err := s.db.NewSelect().TableExpr(`"decision_approval" AS "da"`).
			ColumnExpr(`"da"."decision_id", "da"."approved_at", "da"."withdrawn_at"`).
			Where(`"da"."decision_id" IN (?)`, bun.List(chunk)).
			Scan(ctx, &approvals); err != nil {
			return nil, fmt.Errorf("read when the dismissals were agreed: %w", err)
		}
		for _, a := range approvals {
			agreed[a.DecisionID] = append(agreed[a.DecisionID], heldSpan{from: a.ApprovedAt, to: a.WithdrawnAt})
		}
	}

	for _, r := range read {
		key := r.moment()
		if !every && !wanted[key] {
			continue
		}
		out[key] = append(out[key], r.spans(agreed[r.DecisionID], now)...)
	}
	for _, r := range moved {
		key := r.moment()
		if !every && !wanted[key] {
			continue
		}
		under := held[r.consumer()]
		for _, span := range r.spans(agreed[r.DecisionID], now) {
			for _, sat := range under {
				if one, overlap := span.within(sat); overlap {
					out[key] = append(out[key], one)
				}
			}
		}
	}
	return out, nil
}

// consumerKeyed says a decision occurrence `de` is keyed on a version of a
// finding `f`'s consumer `uc`, and on the version its component `c` holds. The
// row holds its consumer now and no earlier one, so whether the versions
// matched over a span is the build's edges to answer.
const consumerKeyed = `"cl"."outcome" NOT IN (` + anyVersionList + `) AND ` + componentMatches +
	` AND "uc"."id" IS NOT NULL AND COALESCE("de"."consumer_upstream_version", '') <> ''`

// dismissalRow is one group of findings a dismissal matched, as dismissals
// reads it: the moment the findings belong to and the decision's record. Under
// a consumer it also names the build, the consumer's identifying name and the
// consumer version the decision was keyed on.
type dismissalRow struct {
	VulnerabilityID int64      `bun:"vulnerability_id"`
	ComponentID     int64      `bun:"component_id"`
	ProductID       int64      `bun:"product_id"`
	OpenedAt        time.Time  `bun:"opened_at"`
	OpenedRunID     *int64     `bun:"opened_run_id"`
	ClosedAt        *time.Time `bun:"closed_at"`
	ClosedBecause   string     `bun:"closed_because"`
	DecisionID      int64      `bun:"decision_id"`
	ProposedAt      time.Time  `bun:"proposed_at"`
	EndedAt         *time.Time `bun:"ended_at"`
	State           string     `bun:"state"`
	NeedsApproval   bool       `bun:"needs_approval"`
	SentBack        int        `bun:"sent_back"`
	Findings        int        `bun:"findings"`
	BuildID         int64      `bun:"build_id"`
	ConsumerName    string     `bun:"consumer_name"`
	ConsumerVersion string     `bun:"consumer_version"`
}

func (r dismissalRow) moment() momentKey {
	return momentOf(r.VulnerabilityID, r.ComponentID, r.ProductID, r.OpenedAt, r.ClosedAt, r.OpenedRunID,
		r.ClosedBecause)
}

// consumer is where in a build the row's findings sat under the consumer
// version the decision was keyed on.
func (r dismissalRow) consumer() consumerAt {
	return consumerAt{r.BuildID, r.ComponentID, r.ConsumerName, r.ConsumerVersion}
}

// spans is when the dismissal was in force over the row's findings, given
// the agreements its decision was in force under.
func (r dismissalRow) spans(agreed []heldSpan, now time.Time) []heldSpan {
	standing := StandsInForce(r.State, r.NeedsApproval, r.SentBack != 0)
	var spans []heldSpan
	switch {
	case !r.NeedsApproval:
		// In force from its proposal, unless it was sent back, which takes it
		// out until it is revised; the record keeps only that it is.
		if r.SentBack == 0 {
			spans = []heldSpan{{from: r.ProposedAt}}
		}
	default:
		for _, a := range agreed {
			// An agreement still open on a row no longer agreed was taken back
			// by setting the row aside, which writes no withdrawal.
			if a.to == nil && !standing && r.EndedAt == nil {
				continue
			}
			spans = append(spans, a)
		}
	}
	var out []heldSpan
	for _, span := range spans {
		from := span.from
		if from.Before(r.ProposedAt) {
			from = r.ProposedAt
		}
		to := span.to
		if r.EndedAt != nil && (to == nil || r.EndedAt.Before(*to)) {
			to = r.EndedAt
		}
		if to != nil && !to.After(from) {
			continue
		}
		if from.After(now) {
			continue
		}
		out = append(out, heldSpan{from: from, to: to, findings: r.Findings, decision: r.DecisionID})
	}
	return out
}

// within is the part of a span inside another, and whether there is one. The
// findings counted are the span's own.
func (a heldSpan) within(b heldSpan) (heldSpan, bool) {
	from := a.from
	if b.from.After(from) {
		from = b.from
	}
	to := a.to
	if b.to != nil && (to == nil || b.to.Before(*to)) {
		to = b.to
	}
	if to != nil && !to.After(from) {
		return heldSpan{}, false
	}
	return heldSpan{from: from, to: to, findings: a.findings, decision: a.decision}, true
}

// dismissals reads the groups of findings dismissals matched under a
// condition on the decision occurrence `de`, the finding `f`, its component
// `c` and its consumer `uc`. Under a consumer, each group is also one build,
// one consumer name and one consumer version decided about.
func (s *Store) dismissals(ctx context.Context, narrow trendNarrowing, since time.Time,
	matching string, underConsumer bool) ([]dismissalRow, error) {

	q := s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
		// The consumer, for the version a decision is keyed on.
		Join(`LEFT JOIN "component" AS "uc" ON "uc"."id" = "f"."consumer_id"`).
		Join(`JOIN (`+DecisionOccurrences+`) ON `+DecisionOccurrenceAt(`"st"."product_id"`)).
		Join(`JOIN "decision" AS "cl" ON "cl"."id" = "de"."decision_id"`).
		Where(`"cl"."outcome" IN (?)`, bun.List(Dismissing)).
		Where(matching).
		// Ended rows held something while they stood; only those never in
		// force are left out, below.
		ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`"f"."component_id" AS "component_id"`).
		ColumnExpr(`"st"."product_id" AS "product_id"`).
		ColumnExpr(`"f"."opened_at" AS "opened_at"`).
		ColumnExpr(`"f"."opened_run_id" AS "opened_run_id"`).
		ColumnExpr(`"f"."closed_at" AS "closed_at"`).
		ColumnExpr(`COALESCE("f"."closed_because", '') AS "closed_because"`).
		ColumnExpr(`"de"."decision_id" AS "decision_id"`).
		ColumnExpr(`"de"."proposed_at" AS "proposed_at"`).
		ColumnExpr(`"de"."ended_at" AS "ended_at"`).
		ColumnExpr(`"de"."state" AS "state"`).
		ColumnExpr(`"de"."needs_approval" AS "needs_approval"`).
		ColumnExpr(`CASE WHEN "de"."sent_back_at" IS NULL THEN 0 ELSE 1 END AS "sent_back"`).
		ColumnExpr(`COUNT(DISTINCT "f"."id") AS "findings"`).
		GroupExpr(`"f"."vulnerability_id", "f"."component_id", "st"."product_id", "f"."opened_at", "f"."opened_run_id", ` +
			`"f"."closed_at", "f"."closed_because", "de"."decision_id", "de"."proposed_at", "de"."ended_at", ` +
			`"de"."state", "de"."needs_approval", "de"."sent_back_at"`)
	if underConsumer {
		q = q.ColumnExpr(`"f"."build_id" AS "build_id"`).
			ColumnExpr(graph.IdentifyingExpr("uc") + ` AS "consumer_name"`).
			ColumnExpr(`"de"."consumer_upstream_version" AS "consumer_version"`).
			GroupExpr(`"f"."build_id", ` + graph.IdentifyingExpr("uc") + `, "de"."consumer_upstream_version"`)
	}
	q, err := narrow(ctx, q, `("f"."closed_at" IS NULL OR "f"."closed_at" > ?)`, since)
	if err != nil {
		return nil, err
	}
	var read []dismissalRow
	if err := q.Scan(ctx, &read); err != nil {
		return nil, fmt.Errorf("read the dismissals over the backlog: %w", err)
	}
	return read, nil
}

// consumerAt is a component in a build under one version of a consumer,
// named by its identifying name.
type consumerAt struct {
	buildID, componentID int64
	name, version        string
}

// consumerUpstreamOfParent is the version a decision is keyed on, read of a
// parent component `pc` the way ConsumerUpstreamExpr reads a finding's
// consumer.
var consumerUpstreamOfParent = strings.ReplaceAll(ConsumerUpstreamExpr, `"uc".`, `"pc".`)

// consumersHeld reads, for each place the rows name, the spans the build's
// edges held the component under that consumer version. A span opens at the
// first run after the scan that opened the edge and closes at the first run
// after the scan that closed it, because a run is what moves a finding onto
// another consumer. An edge whose closing scan no run has read yet is still
// held.
func (s *Store) consumersHeld(ctx context.Context, rows []dismissalRow) (map[consumerAt][]heldSpan, error) {
	out := map[consumerAt][]heldSpan{}
	if len(rows) == 0 {
		return out, nil
	}
	asked := map[consumerAt]bool{}
	byBuild := map[int64][]int64{}
	for _, r := range rows {
		at := r.consumer()
		if !asked[at] {
			if !slices.Contains(byBuild[r.BuildID], r.ComponentID) {
				byBuild[r.BuildID] = append(byBuild[r.BuildID], r.ComponentID)
			}
		}
		asked[at] = true
	}
	firstRunAfter := func(scan string) string {
		return `(SELECT MIN("r"."started_at") FROM "scan_run" AS "r"
			WHERE "r"."build_id" = "e"."build_id" AND "r"."checked_scan_id" IS NULL
			  AND "r"."started_at" >= ` + scan + `."received_at")`
	}
	for buildID, components := range byBuild {
		err := database.IDsInBatches(ctx, components, func(ctx context.Context, batch []int64) error {
			var edges []struct {
				ComponentID int64      `bun:"component_id"`
				Name        string     `bun:"consumer_name"`
				Version     string     `bun:"consumer_version"`
				HeldFrom    *time.Time `bun:"held_from"`
				HeldTo      *time.Time `bun:"held_to"`
			}
			if err := s.db.NewSelect().TableExpr(`"graph_edge" AS "e"`).
				Join(`JOIN "graph_node" AS "pn" ON "pn"."id" = "e"."parent_id"`).
				Join(`JOIN "graph_node" AS "cn" ON "cn"."id" = "e"."child_id"`).
				Join(`JOIN "component" AS "pc" ON "pc"."id" = "pn"."component_id"`).
				Join(`JOIN "scan" AS "so" ON "so"."id" = "e"."opened_scan_id"`).
				Join(`LEFT JOIN "scan" AS "sc" ON "sc"."id" = "e"."closed_scan_id"`).
				ColumnExpr(`"cn"."component_id" AS "component_id"`).
				ColumnExpr(graph.IdentifyingExpr("pc")+` AS "consumer_name"`).
				ColumnExpr(consumerUpstreamOfParent+` AS "consumer_version"`).
				ColumnExpr(firstRunAfter(`"so"`)+` AS "held_from"`).
				ColumnExpr(firstRunAfter(`"sc"`)+` AS "held_to"`).
				Where(`"e"."build_id" = ?`, buildID).
				Where(`"cn"."component_id" IN (?)`, bun.List(batch)).
				Scan(ctx, &edges); err != nil {
				return err
			}
			for _, e := range edges {
				at := consumerAt{buildID, e.ComponentID, e.Name, e.Version}
				if !asked[at] || e.HeldFrom == nil {
					continue
				}
				out[at] = append(out[at], heldSpan{from: *e.HeldFrom, to: e.HeldTo})
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("read which consumers the dismissed findings sat under: %w", err)
		}
	}
	return out, nil
}
