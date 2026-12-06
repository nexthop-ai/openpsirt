// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import "time"

// burnState is an issue at one boundary of a burndown: whether it was open,
// whether one of its open findings had a fixed version, whether it was left
// in the backlog, and the severity it held, left and open.
type burnState struct {
	present, fixed, left bool
	held, heldOpen       string
	ranked, rankedOpen   int
	// leftRow and openRow are the rows the two severities were read from.
	leftRow, openRow *trendRow
}

// dayCounts is what a burndown holds each day, as differences: a stretch of
// days an issue holds one state is two writes, whatever its length.
type dayCounts struct {
	left, noFix                                          []int
	severities                                           map[string]int
	bySeverity, noFixBySeverity, answered, answeredNoFix severitySplit
}

// severitySplit is one count split by severity: differences indexed by
// severity, then by day, and the map on a day it is written to.
type severitySplit struct {
	diffs [][]int
	on    func(*BurnPoint) map[string]int
}

func newDayCounts(days int) *dayCounts {
	return &dayCounts{
		left: make([]int, days+1), noFix: make([]int, days+1), severities: map[string]int{},
		bySeverity:      severitySplit{on: func(p *BurnPoint) map[string]int { return p.BySeverity }},
		noFixBySeverity: severitySplit{on: func(p *BurnPoint) map[string]int { return p.NoFixBySeverity }},
		answered:        severitySplit{on: func(p *BurnPoint) map[string]int { return p.AnsweredBySeverity }},
		answeredNoFix:   severitySplit{on: func(p *BurnPoint) map[string]int { return p.AnsweredNoFixBySeverity }},
	}
}

// hold counts an issue in state st on each day from one through to, exclusive.
func (c *dayCounts) hold(from, to int, st burnState) {
	if from >= to {
		return
	}
	switch {
	case st.left:
		held(c.left, from, to)
		held(c.of(&c.bySeverity, st.held), from, to)
		if !st.fixed {
			held(c.noFix, from, to)
			held(c.of(&c.noFixBySeverity, st.held), from, to)
		}
	case st.present:
		held(c.of(&c.answered, st.heldOpen), from, to)
		if !st.fixed {
			held(c.of(&c.answeredNoFix, st.heldOpen), from, to)
		}
	}
}

// held counts one more on each day from one through to, exclusive.
func held(diff []int, from, to int) {
	diff[from]++
	diff[to]--
}

// of is one severity's differences in a split, made where it has none.
func (c *dayCounts) of(split *severitySplit, severity string) []int {
	n, ok := c.severities[severity]
	if !ok {
		n = len(c.severities)
		c.severities[severity] = n
	}
	for len(split.diffs) <= n {
		split.diffs = append(split.diffs, nil)
	}
	if split.diffs[n] == nil {
		split.diffs[n] = make([]int, len(c.left))
	}
	return split.diffs[n]
}

// into writes the counts into the days. A severity is named on a day that
// holds one of its issues, and on no other.
func (c *dayCounts) into(points []BurnPoint) {
	left, noFix := 0, 0
	splits := []*severitySplit{&c.bySeverity, &c.noFixBySeverity, &c.answered, &c.answeredNoFix}
	running := make([][]int, len(splits))
	for i, split := range splits {
		running[i] = make([]int, len(split.diffs))
	}
	for k := range points {
		left += c.left[k]
		noFix += c.noFix[k]
		points[k].Left, points[k].NoFix = left, noFix
		for i, split := range splits {
			for severity, n := range c.severities {
				if n >= len(split.diffs) || split.diffs[n] == nil {
					continue
				}
				running[i][n] += split.diffs[n][k]
				if count := running[i][n]; count > 0 {
					split.on(&points[k])[severity] = count
				}
			}
		}
	}
}

// firstBoundaryAfter is the first boundary, counted from since in steps of
// step, after a moment: zero for a moment before since.
func firstBoundaryAfter(since time.Time, step time.Duration, at time.Time) int {
	d := at.Sub(since)
	if d < 0 {
		return 0
	}
	return int(d/step) + 1
}
