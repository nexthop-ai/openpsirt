// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"math"
	"slices"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/analysis"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// Project is where the recent pace takes one count of a query over time:
// the count, the targets it is projected toward, the latest days the pace
// is read over, and the name of the line it draws.
type Project struct {
	// Measure is the count projected, by its column's name.
	Measure string
	// Toward is the targets, each another count of the query or a number.
	// The line runs to the first; each is answered with the day it is
	// reached.
	Toward []Target
	// Pace is the latest periods the pace is read over, nil for the
	// shipped window.
	Pace *Pace
	// As is the name of the projected line, empty for "projected".
	As string
}

// Target is one count a projection aims at: another count of the query, by
// its column's name, or a number.
type Target struct {
	Measure string
	Count   *int
}

// Pace is the latest days a pace is read over, counted in days or weeks.
type Pace struct {
	Last int
	Unit string
}

// projectedName is the name a projection's line takes where none is given.
const projectedName = "projected"

// mostPaceDays is the most days a pace is read over: a quarter. A pace over
// more says what the backlog did, never what it does.
const mostPaceDays = 91

// projectChecked is PROJECT checked: the count projected and its targets
// as indexes into the query's counts, a target number where it is one, the
// days the pace is read over, and the line's name.
type projectChecked struct {
	measure int
	targets []targetChecked
	days    int
	name    string
}

type targetChecked struct {
	// measure is the count's index, -1 for a number.
	measure int
	count   int
}

// checkProject checks PROJECT against a query over time already checked:
// a running level, read day by day, of one line, with a pace read from that
// line's fall less the whole selection's marks.
func checkProject(c *Checked, t Tree, lim Limits) error {
	p := t.Project
	e := c.every
	table := e.table
	if table.Name != Backlog && table.Name != CodeFindings {
		return refusal.Errorf("PROJECT projects a level kept from day to day, and %s counts what moved in each "+
			"period: project backlog or code_findings", table.Name)
	}
	if e.column.Name != fieldAsOf {
		return refusal.Errorf("a pace is read day by day as scans ran, and %s has no days: read EVERY %s",
			e.column.Name, fieldAsOf)
	}
	if len(c.by) > 0 {
		return refusal.Errorf("PROJECT draws one line: leave GROUP BY out, and count each part with a FILTER (WHERE …) of its own")
	}
	columns := make([]string, 0, len(c.measures))
	for _, m := range c.measures {
		columns = append(columns, m.column)
	}
	at := slices.Index(columns, p.Measure)
	if at < 0 {
		return refusal.Errorf("PROJECT names %q, which is none of the counts: project one of %s",
			p.Measure, joined(columns))
	}
	if len(c.measures[at].where) > 0 {
		return refusal.Errorf("the pace takes out the marks of the whole selection, so the count projected has "+
			"no FILTER of its own: move the conditions of %s into the query's WHERE", p.Measure)
	}
	if table.Name == Backlog {
		if e.dismissed == nil || *e.dismissed {
			return refusal.Errorf("the pace is read from the backlog no dismissal answers: " +
				"add dismissed = FALSE to WHERE")
		}
		if e.fixReleased != nil {
			return refusal.Errorf("a fix_released condition moves the line when a fix is published, which is no work " +
				"done: leave it out of WHERE, and name that side as a target, such as " +
				"COUNT(*) FILTER (WHERE fix_released = FALSE) AS no_fix_yet")
		}
	}
	out := &projectChecked{measure: at, days: finding.ProjectionDays, name: projectedName}
	if len(p.Toward) == 0 {
		return refusal.Errorf("PROJECT names no target: send TOWARD another count or a number, such as TOWARD 0")
	}
	if len(p.Toward) > lim.FilterValues {
		return refusal.Errorf("PROJECT names %d targets, and it takes at most %d", len(p.Toward), lim.FilterValues)
	}
	for _, target := range p.Toward {
		var each targetChecked
		switch {
		case target.Count != nil && target.Measure != "":
			return refusal.Errorf("a target is a count or a number, never both")
		case target.Count != nil:
			if *target.Count < 0 {
				return refusal.Errorf("a target number is 0 or more, and %d is below 0", *target.Count)
			}
			each = targetChecked{measure: -1, count: *target.Count}
		default:
			i := slices.Index(columns, target.Measure)
			if i < 0 {
				return refusal.Errorf("the target %q is none of the counts: aim at one of %s, or at a number",
					target.Measure, joined(columns))
			}
			if i == at {
				return refusal.Errorf("%s is projected, so it is no target of itself: aim at another count or a number",
					p.Measure)
			}
			each = targetChecked{measure: i}
		}
		if slices.Contains(out.targets, each) {
			return refusal.Errorf("a target is named twice: name each once")
		}
		out.targets = append(out.targets, each)
	}
	if p.Pace != nil {
		days := map[string]int{UnitDay: 1, UnitWeek: 7}[p.Pace.Unit]
		if days == 0 {
			return refusal.Errorf("PACE counts days or weeks: send LAST n DAYS or LAST n WEEKS")
		}
		if p.Pace.Last < 1 || p.Pace.Last > mostPaceDays/days {
			return refusal.Errorf("PACE reads from 1 to %d days, or %d weeks, back: send a number in that range",
				mostPaceDays, mostPaceDays/7)
		}
		out.days = p.Pace.Last * days
	}
	if p.As != "" {
		if !asName.MatchString(p.As) {
			return refusal.Errorf("%q is no name a projection takes: send a letter, then letters, digits and "+
				"underscores, 60 at most", p.As)
		}
		out.name = p.As
	}
	if slices.Contains(columns, out.name) || overTimeTable(table).takes(out.name) {
		return refusal.Errorf("%s names a column already: name the projection something else with AS", out.name)
	}
	c.project = out
	return nil
}

// takes is whether a name is one of the table's own columns.
func (t measureTable) takes(name string) bool { return slices.Contains(t.taken, name) }

// Projected is where an answer's pace takes one of its counts: the count,
// the line's name, what it holds today and held at day 0's start where the
// table holds that, the pace, each target, and the line's points from today
// to the first target or the chart's edge.
type Projected struct {
	Measure string
	Name    string
	Left    int
	Start   *int
	Pace    finding.Projection
	Targets []Reached
	Points  []ProjectedPoint
}

// Reached is one target of a projection: the count it names, empty for a
// number, what it stands for today and at day 0's start, and the day the
// pace reaches it, where it does within ten years.
type Reached struct {
	Measure   string
	Count     int
	Start     *int
	ReachedOn *time.Time
}

// ProjectedPoint is one point of a projected line: the day, and the count
// the pace takes the level to by its end.
type ProjectedPoint struct {
	At    string
	Count float64
}

// ofBacklog projects a count of the backlog from its daily burndown.
func (p *projectChecked) ofBacklog(e *everyChecked, measures []checkedMeasure, b *finding.Burndown) *Projected {
	kept := e.backlogKept()
	last := snapshotOf(b.Points[len(b.Points)-1])
	start := snapshotOf(finding.BurnPoint{BySeverity: b.StartBySeverity, NoFixBySeverity: b.StartNoFixBySeverity})
	today := func(i int) int { return int(last.count(measures[i], kept)) }
	then := func(i int) *int {
		n := int(start.count(measures[i], kept))
		return &n
	}
	// The projected count's own line, from day 0's start, and the marks in
	// the bands it keeps.
	levels := make([]int, 0, len(b.Points)+1)
	levels = append(levels, *then(p.measure))
	marks := make([]int, len(b.Points))
	bands := kept[fieldSeverity]
	for i := range b.Points {
		levels = append(levels, int(snapshotOf(b.Points[i]).count(measures[p.measure], kept)))
		marks[i] = b.Points[i].Marked(func(band string) bool {
			return slices.Contains(bands, any(band))
		})
	}
	return p.project(e, measures, today, then, levels, marks, b.Since, b.Now)
}

// ofCodeFindings projects code findings not fixed from their daily trend.
// The trend holds no count before its first day, so no start is given, and
// the first day's level is where the pace may start from. A code finding
// table has no marks.
func (p *projectChecked) ofCodeFindings(e *everyChecked, measures []checkedMeasure, points []analysis.TrendPoint,
	since, now time.Time) *Projected {
	notFixed := int(points[len(points)-1].NotFixed)
	levels := make([]int, len(points))
	for i, point := range points {
		levels[i] = point.NotFixed
	}
	today := func(int) int { return notFixed }
	return p.project(e, measures, today, func(int) *int { return nil }, levels, make([]int, len(points)-1), since, now)
}

// project is the projection of the count at p.measure from what each count
// holds today and at day 0's start, the projected count's level at day 0's
// start and each day's end, and what first scans and returns after a gap
// brought into it each day. The line runs from today toward the first
// target at the pace, a point at each period's end, to the day it reaches
// it, or to the chart's edge where that is later: as far past today as day
// 0 is before it, a period at least.
func (p *projectChecked) project(e *everyChecked, measures []checkedMeasure, today func(int) int,
	then func(int) *int, levels, marks []int, since, now time.Time) *Projected {
	left := today(p.measure)
	out := &Projected{Measure: measures[p.measure].column, Name: p.name, Left: left, Start: then(p.measure)}
	for _, t := range p.targets {
		reached := Reached{Count: t.count}
		if t.measure >= 0 {
			reached.Measure, reached.Count, reached.Start = measures[t.measure].column, today(t.measure), then(t.measure)
		}
		pace := finding.Projected(levels, marks, p.days, reached.Count, now)
		reached.ReachedOn = pace.ReachedOn
		out.Targets = append(out.Targets, reached)
	}
	first := out.Targets[0]
	out.Pace = finding.Projected(levels, marks, p.days, first.Count, now)
	out.Pace.ReachedOn = nil
	pace := out.Pace
	if !pace.Converging || pace.PerDay <= 0 || left <= first.Count {
		return out
	}
	day := 24 * time.Hour
	from := now.UTC().Truncate(day)
	edge := from.Add(max(day, from.Sub(since.UTC().Truncate(day))))
	end, endCount := edge, math.Max(float64(first.Count), float64(left)-edge.Sub(from).Hours()/24*pace.PerDay)
	if first.ReachedOn != nil {
		if reached := first.ReachedOn.UTC().Truncate(day); !reached.After(edge) {
			end, endCount = reached, float64(first.Count)
		}
	}
	// The slope from today to the end, so the line meets the end it is drawn
	// to on a whole day.
	perDay := (float64(left) - endCount) / math.Max(1, end.Sub(from).Hours()/24)
	at := func(when time.Time) ProjectedPoint {
		return ProjectedPoint{At: when.UTC().Format(time.DateOnly),
			Count: math.Max(endCount, float64(left)-when.Sub(from).Hours()/24*perDay)}
	}
	step := unitSteps[e.unit]
	for when := from; !when.After(end); {
		out.Points = append(out.Points, at(when))
		next := when.Add(time.Duration(max(step.Days, 1)) * day)
		if step.Month {
			// The last day of the month the next day falls in.
			d := when.Add(day)
			next = time.Date(d.Year(), d.Month()+1, 1, 0, 0, 0, 0, time.UTC).Add(-day)
		}
		if next.After(end) && when.Before(end) {
			next = end
		}
		when = next
	}
	return out
}

// joined is names as a refusal lists them.
func joined(names []string) string {
	out := ""
	for i, name := range names {
		if i > 0 {
			out += ", "
		}
		out += name
	}
	return out
}
