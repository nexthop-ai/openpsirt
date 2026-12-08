// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"context"
	"slices"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/analysis"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// The tables a query reads FROM. Only open_findings is read by a
// statement; the tables read over time are never stored. Backlog and moves
// are answered by the burndown's own computation, with its identity and
// dismissal rules, and code_findings and code_moves by the code finding trend's.
const (
	OpenFindings = "open_findings"
	Backlog      = "backlog"
	Moves        = "moves"
)

// TimeKind is what a time column's moment is, which decides what EVERY
// does with the rows of a period.
type TimeKind string

const (
	// Event is a moment something happened: EVERY groups every row whose
	// moment falls in the period.
	Event TimeKind = "event"
	// Snapshot is a moment the table was read at: EVERY takes the period's
	// last snapshot, so a week is not counted seven times.
	Snapshot TimeKind = "snapshot"
)

// TimeKinds is every kind of time column, in the order a client reads them.
func TimeKinds() []TimeKind { return []TimeKind{Event, Snapshot} }

// The units EVERY divides a time column into.
const (
	UnitDay   = "day"
	UnitWeek  = "week"
	UnitMonth = "month"
)

// unitSteps is how each unit divides a trend's days: a day, seven days
// counted back from today, or a calendar month in UTC.
var unitSteps = map[string]finding.Step{
	UnitDay: finding.Daily, UnitWeek: {Days: 7}, UnitMonth: finding.Monthly,
}

// TimeColumn is a column of a table holding a moment, which EVERY divides
// into periods.
type TimeColumn struct {
	Name        string
	Label       string
	Description string
	Kind        TimeKind
	// Units is the units the column is divided into.
	Units []string
	// lacks is the fields of its table a query over it may neither break
	// down by nor filter on, and why where any are.
	lacks []string
	why   string
}

// Lacks is the fields of its table a query over the column may neither break
// down by nor filter on.
func (c TimeColumn) Lacks() []string {
	return append([]string{}, c.lacks...)
}

// VirtualTable is a table a query reads FROM that is never stored: its row
// measure, its columns and its time columns.
type VirtualTable struct {
	Name  string
	Label string
	// Summary is one line saying what the table answers, as a screen offers
	// it beside the table's label.
	Summary     string
	Description string
	Measures    []Measure
	Fields      []Field
	Time        []TimeColumn
	// codeFindings is a table of code findings, read only over a bounded
	// window and only by a reader of security testing material, and
	// oneBreakdown one broken down one way at a time.
	codeFindings bool
	oneBreakdown bool
	// current is a table read now, never over time.
	current bool
}

// OneBreakdown is whether a query of the table breaks it down one way at
// most.
func (t *VirtualTable) OneBreakdown() bool { return t.oneBreakdown }

// Windowed is whether EVERY over the table names SINCE or LAST.
func (t *VirtualTable) Windowed() bool { return t.codeFindings && !t.current }

// Current is whether the table is read now, never over time.
func (t *VirtualTable) Current() bool { return t.current }

// measure is the table's measure of this name, or nil.
func (t *VirtualTable) measure(name string) *Measure {
	for i := range t.Measures {
		if t.Measures[i].Name == name {
			return &t.Measures[i]
		}
	}
	return nil
}

// field is the table's field of this name, or nil.
func (t *VirtualTable) field(name string) *Field {
	for i := range t.Fields {
		if t.Fields[i].Name == name {
			return &t.Fields[i]
		}
	}
	return nil
}

// timeColumn is the table's time column of this name, or nil.
func (t *VirtualTable) timeColumn(name string) *TimeColumn {
	for i := range t.Time {
		if t.Time[i].Name == name {
			return &t.Time[i]
		}
	}
	return nil
}

// The column names of backlog and moves beyond the open findings'.
const (
	fieldAsOf             = "as_of"
	fieldMovedAt          = "moved_at"
	fieldBuiltAt          = "built_at"
	fieldMove             = "move"
	fieldFixReleased      = "fix_released"
	fieldDismissed        = "dismissed"
	fieldComponent        = "component"
	fieldPurl             = "purl"
	fieldBeneath          = "beneath"
	fieldBeneathVersion   = "beneath_version"
	fieldBeneathEcosystem = "beneath_ecosystem"
	fieldBeneathNamespace = "beneath_namespace"
	fieldBeneathPurl      = "beneath_purl"
)

// The row measures of backlog and moves, each COUNT(*) of its table.
const (
	measureMoves = "moves"
)

// The moves, in the order a chart draws them. A baseline, a return after a
// gap and a departure not done are moves of their own, counted in no other,
// so new, returned, fixed and dismissed keep meaning what the burndown means
// by them.
const (
	moveNew              = "new"
	moveReturned         = "returned"
	moveFixed            = "fixed"
	moveDismissed        = "dismissed"
	moveBaseline         = "baseline"
	moveReturnedAfterGap = "returned_after_gap"
	moveLeftNotDone      = "left_not_done"
)

// moveValues is every move, in the order a chart draws them.
var moveValues = []string{moveNew, moveReturned, moveFixed, moveDismissed, moveBaseline, moveReturnedAfterGap,
	moveLeftNotDone}

// moveLabels is the words each move is shown by.
var moveLabels = map[string]string{
	moveNew: "New", moveReturned: "Returned", moveFixed: "Fixed", moveDismissed: "Dismissed",
	moveBaseline: "First scan", moveReturnedAfterGap: "Returned after a gap", moveLeftNotDone: "Left, not done",
}

// selection is the columns backlog and moves filter on alike: the scope,
// the ecosystem, and the narrowings to part of a tree.
func selection() []Field {
	beneath := "beside a filter naming one product, one branch or tag and one variant, since a subtree is a walk over one build's edges"
	return []Field{
		{
			Name: fieldProduct, Label: "Product", Kind: Text, Filter: true, One: true,
			Description: "The product, by name. One you cannot read contributes no rows, as one never declared",
		},
		{
			Name: fieldBranchOrTag, Label: "Branch or tag", Kind: Text, Filter: true, One: true, NeedsProduct: true,
			Description: "The branch or tag, by name, beside a filter naming one product",
		},
		{
			Name: fieldVariant, Label: "Variant", Kind: Text, Filter: true, One: true, NeedsProduct: true,
			Description: "The variant, by name, beside a filter naming one product",
		},
		{
			Name: fieldEcosystem, Label: "Ecosystem", Kind: Text, Filter: true, Excludes: true,
			Description: "The type the component's package identifier names, such as deb, golang or pypi. " +
				"A component with no package identifier is in no ecosystem this filter names, so leaving " +
				"ecosystems out keeps it",
		},
		{
			Name: fieldComponent, Label: "Component", Kind: Text, Filter: true, Excludes: true, Wildcard: true,
			Description: "Components of these names, at any version: the name a component holds, or one a build " +
				"stated it under. A name ending in * chooses every name starting with the " + startLength +
				" or more characters before it",
		},
		{
			Name: fieldPurl, Label: "Package identifier prefix", Kind: Text, Filter: true, Excludes: true, Wildcard: true,
			Description: "Components whose package identifier one of these prefixes chooses, at any version and " +
				"qualifiers: a package such as pkg:github/sonic-net/sonic-swss, everything under a path ending " +
				"in a slash, or every package starting with the text before a closing *, such as " +
				"pkg:deb/debian/linux-image-*. Matched without regard to capitals. A component with no package identifier is chosen " +
				"by no prefix, so leaving prefixes out keeps it",
		},
		{
			Name: fieldBeneath, Label: "At or under", Kind: Text, Filter: true, One: true, Typed: true,
			Description: "What sits at the component of this name or anywhere under it, " + beneath,
		},
		{
			Name: fieldBeneathVersion, Label: "At or under, version", Kind: Text, Filter: true, One: true, Typed: true,
			Needs: fieldBeneath, Description: "The version of the component beneath names, where the build holds it at several",
		},
		{
			Name: fieldBeneathEcosystem, Label: "At or under, ecosystem", Kind: Text, Filter: true, One: true, Typed: true,
			Needs: fieldBeneath, Description: "The ecosystem of the component beneath names, where the build holds the name at one version as two components",
		},
		{
			Name: fieldBeneathNamespace, Label: "At or under, namespace", Kind: Text, Filter: true, One: true, Typed: true,
			Needs: fieldBeneath, Description: "The namespace of the component beneath names, where the build holds the name at one version in one ecosystem as two components",
		},
		{
			Name: fieldBeneathPurl, Label: "At or under a package", Kind: Text, Filter: true, One: true, Typed: true,
			Description: "What sits at a component of this package, at any version the build ships it, or anywhere under one, " + beneath,
		},
	}
}

// severityOf is severity as backlog and moves hold it: the band each issue
// at a component held, filtered as a band and every worse one.
func severityOf(breakdown bool, held string) Field {
	return Field{
		Name: fieldSeverity, Label: "Severity", Kind: Text, Values: finding.Bands(),
		Breakdown: breakdown, Filter: true, AndWorse: true, Counted: breakdown, Labels: bandLabels(),
		Description: "The band each issue at a component held " + held + ". An issue no rating names counts as medium. " +
			"As a filter, a band and every worse one: critical alone, critical and high, and so on",
	}
}

// Tables is the catalog's tables beyond open_findings.
func Tables() []VirtualTable {
	backlog := VirtualTable{
		Name: Backlog, Label: "Open findings over time",
		Summary: "Open issues as they stood each day or at each build, once per component",
		Description: "One row for each issue at a component open at a snapshot moment, counted by identity, with " +
			"whether a dismissal in force answers it. Read only over time",
		Measures: []Measure{{
			Name: measureIssuesAtComponents, Label: "Issues at components",
			Description: "Issues at components open at the period's last snapshot",
			Supports:    []string{fieldSeverity, fieldFixReleased, fieldDismissed},
		}},
		Fields: append([]Field{
			severityOf(true, "at the snapshot"),
			{
				Name: fieldFixReleased, Label: "Fix released", Kind: Boolean, Breakdown: true, Filter: true, One: true,
				Counted: true, Labels: yesNo("Fix released", "No fix yet"),
				Description: "Whether an open finding of the issue at the component held a fixed version at the snapshot. " +
					"False is the floor of what no upgrade can clear",
			},
			{
				Name: fieldDismissed, Label: "Dismissed", Kind: Boolean, Breakdown: true, Filter: true, One: true,
				Counted: true, Labels: yesNo("Dismissed", "Not dismissed"),
				Description: "Whether a dismissal in force, or a publisher's statement that it is not affected, answers " +
					"every open finding of the issue at the component at the snapshot. False is the backlog a burndown " +
					"draws; true is off it and still open",
			},
		}, selection()...),
		Time: []TimeColumn{
			{
				Name: fieldAsOf, Label: "Scan date", Kind: Snapshot, Units: []string{UnitDay, UnitWeek, UnitMonth},
				Description: "The moment the backlog is read at: each day's end, midnight UTC, through today's coming one. " +
					"A period holds its last snapshot",
			},
			{
				Name: fieldBuiltAt, Label: "Build date", Kind: Snapshot, Units: []string{UnitDay, UnitWeek, UnitMonth},
				Description: "The build date the backlog is read at: at each period's end, every build is read as its newest " +
					"upload built by then leaves it, a replaced upload as of its last scan and the current one now. An issue " +
					"counts from the later of its upload's build date and the earlier of its publication date and its first " +
					"sighting here, or from the build date where " +
					"it has none. A period holds its last snapshot, so a period holding no build time reads the uploads the " +
					"one before read. Neither fix_released nor dismissed is known by build date",
				lacks: []string{fieldFixReleased, fieldDismissed},
				why:   "by build date an upload is read as of its last scan, which keeps no fixed versions or dismissals",
			},
		},
	}
	moves := VirtualTable{
		Name: Moves, Label: "New and fixed findings",
		Summary: "Issues that came in, came back, got fixed or got dismissed, by when it happened",
		Description: "One row for each move of an issue at a component into or out of the backlog a burndown draws, " +
			"the open issues no dismissal answers, counted by identity. A move out is counted only where it has held " +
			"through now. Read only over time",
		Measures: []Measure{{
			Name: measureMoves, Label: "Moves",
			Description: "Moves in the period",
			Supports:    []string{fieldMove, fieldSeverity},
		}},
		Fields: append([]Field{
			{
				Name: fieldMove, Label: "Move", Kind: Text, Values: moveValues, Breakdown: true, Filter: true, Excludes: true,
				Counted: true, Labels: moveLabels,
				Description: "new is in for the first time other than through a build's first scan; returned is back after " +
					"having been in, a dismissal that lapsed or was withdrawn included; fixed is out by a fix; dismissed is " +
					"out by a dismissal or a statement that it is not affected; baseline is in through a build's first scan; " +
					"returned_after_gap is back after an upload that removed a sharp share of its build's inventory; " +
					"left_not_done is out by a closure that is no progress, or out and since back. Refused by build date. By " +
					"build date, an issue published and first seen after its upload was built is new at the earlier of the " +
					"two, never baseline",
			},
			severityOf(true, "when it moved: on the way in, at the day's end; on the way out, at the day before's"),
		}, selection()...),
		Time: []TimeColumn{
			{
				Name: fieldMovedAt, Label: "Date moved", Kind: Event, Units: []string{UnitDay, UnitWeek, UnitMonth},
				Description: "The day the move happened, midnight UTC to midnight UTC. A period holds every move in it",
			},
			{
				Name: fieldBuiltAt, Label: "Build date", Kind: Event, Units: []string{UnitDay, UnitWeek, UnitMonth},
				Description: "The build date a move is seen at: each move between one period's snapshot of the backlog by " +
					"build date and the next, which holds every open issue at a component, dismissed or not. A dismissal is " +
					"no move by build date, and fixed counts an issue that left by a fix whether a dismissal answered it. " +
					"An issue published and first seen after its upload was built moves in at the earlier of the two. " +
					"The first period has nothing before it, so only its baseline moves. Moves are not split by severity " +
					"by build date",
				lacks: []string{fieldSeverity},
				why:   "by build date only new, returned and fixed are counted by band",
			},
		},
	}
	return append(append([]VirtualTable{backlog, moves}, codeFindingsTables()...), codeReleasesTable())
}

// Narrowing is the selection a query over a table of the burndown names,
// for the caller to resolve after authorizing the asker: names it looks up
// in the catalog of products and in one build's tree.
type Narrowing struct {
	Product, BranchOrTag, Variant string
	// Component is the one source package a code finding table names.
	Component        string
	ComponentVersion string
	// Components and Purls are the names and prefixes backlog and moves
	// choose packages by, kept or left out.
	Components       []string
	LeaveComponents  bool
	Purls            []graph.PurlPrefix
	LeavePurls       bool
	Beneath          string
	BeneathVersion   string
	BeneathEcosystem string
	BeneathNamespace string
	BeneathPurl      string
}

// Every is the selection a query over a table read over time names, and
// whether it is one.
func (c Checked) Every() (Narrowing, bool) {
	if c.every == nil {
		return Narrowing{}, false
	}
	return c.every.narrowing, true
}

// Notes is what an answer says about itself that is not a row.
type Notes struct {
	// DayZero is the start of the first period, as used: the day asked,
	// moved to the earliest one a burndown reaches, or the day the earliest
	// finding in the selection opened.
	DayZero *time.Time
	// Chosen is the packages a name or a prefix chose, and MoreChosen
	// whether it chose more than are named.
	Chosen     []finding.ChosenPackage
	MoreChosen bool
	// AnalyzerChanges is the runs that changed what a code finding table
	// compares, oldest first, and NoLongerDetected how many code findings a
	// comparable run did not see, now. Both are set on a code finding table
	// alone.
	AnalyzerChanges  []analysis.Marker
	NoLongerDetected *int
}

// RunEvery answers a checked query over backlog or moves across a resolved
// selection: the scope its product, branch or tag and variant name, and the
// narrowing within it. The burndown is worked out once, narrowed to what the
// subject reads, and the query's periods are read from its days.
func (s *Store) RunEvery(ctx context.Context, subject access.Subject, q Checked, scope finding.Scope,
	within finding.Within) (Table, error) {
	out := Table{Columns: columnsEvery(q)}
	e := q.every
	if e == nil {
		return out, errNotEvery
	}
	if e.column.Name == fieldBuiltAt {
		return s.runBuilt(ctx, subject, q, scope, within)
	}
	var levels *finding.Step
	if e.levelsOnly(q) {
		step := unitSteps[e.unit]
		levels = &step
	}
	b, err := s.burndown(ctx, subject, scope, e.since, e.least, within, e.splitsFix(q.measures), levels)
	if err != nil {
		return Table{}, err
	}
	day0 := b.Since
	out.Notes = Notes{DayZero: &day0, Chosen: b.Chosen, MoreChosen: b.MoreChosen}
	if len(b.Points) == 0 {
		return out, nil
	}
	ends := make([]time.Time, len(b.Points))
	for i, p := range b.Points {
		ends[i] = p.At
	}
	for _, period := range periods(ends, unitSteps[e.unit]) {
		at := lastDay(b.Points[period.to-1].At)
		if e.table.Name == Backlog {
			out.Rows = append(out.Rows, e.backlogRows(q.measures, at, b.Points[period.to-1])...)
		} else {
			out.Rows = append(out.Rows, e.moveRows(q.measures, at, b.Points[period.from:period.to], nil)...)
		}
	}
	if q.project != nil {
		out.Projection = q.project.ofBacklog(e, q.measures, b)
	}
	return out, nil
}

// runBuilt answers a checked query over built_at: the trend by build date,
// a point a period, read as backlog snapshots or as the moves between them.
func (s *Store) runBuilt(ctx context.Context, subject access.Subject, q Checked, scope finding.Scope,
	within finding.Within) (Table, error) {
	out := Table{Columns: columnsEvery(q)}
	e := q.every
	trended, err := s.builtTrend(ctx, subject, scope, within, unitSteps[e.unit], e.since)
	if err != nil {
		return Table{}, err
	}
	day0 := trended.Since
	out.Notes = Notes{DayZero: &day0}
	// A departure not done is no flow between snapshots by build date, so
	// it is no move here: naming it is refused, and a count keeping it
	// through an exclusion reads the other moves.
	built := *e
	if len(e.moves) == 0 {
		built.moves = moveValues
	}
	built.moves = slices.DeleteFunc(slices.Clone(built.moves), func(m string) bool { return m == moveLeftNotDone })
	for i, p := range trended.Points {
		at := lastDay(p.At)
		if e.table.Name == Backlog {
			out.Rows = append(out.Rows, e.backlogRows(q.measures, at, finding.BurnPoint{BySeverity: p.BySeverity})...)
			continue
		}
		// Severity by build date is refused, because baseline and a return
		// after a gap carry no band, so each move is counted under one.
		moved := map[string]map[string]int{
			finding.MovedNew: {"": p.New}, finding.MovedReturned: {"": p.Returned},
			finding.MovedFixed: {"": p.Corrected}, finding.MovedBaseline: {"": p.Baseline},
			finding.MovedRestored: {"": p.Restored},
		}
		// The first period has no snapshot before it, so only what a first
		// scan brought is compared; the rest are unknown, never zero.
		var unknown []string
		if i == 0 {
			unknown = []string{moveNew, moveReturned, moveFixed, moveDismissed, moveReturnedAfterGap}
		}
		out.Rows = append(out.Rows, built.moveRows(q.measures, at, []finding.BurnPoint{{Moved: moved}}, unknown)...)
	}
	return out, nil
}

// span is a period as indexes into the burndown's days: from, inclusive,
// to to, exclusive.
type span struct{ from, to int }

// periods divides a trend's days, each given by the midnight ending it and
// the last ending today, into the periods of a step: the days each period
// holds, oldest first. Days in periods of several end on the last day and
// every whole period before it, so the first holds what is left over; a
// month holds the days of its calendar month.
func periods(ends []time.Time, step finding.Step) []span {
	var out []span
	if len(ends) == 0 {
		return out
	}
	last := ends[len(ends)-1]
	for i, end := range ends {
		if i > 0 && step.End(end, last).Equal(step.End(ends[i-1], last)) {
			out[len(out)-1].to = i + 1
			continue
		}
		out = append(out, span{from: i, to: i + 1})
	}
	return out
}

// lastDay is the day a period ending at a midnight is dated by.
func lastDay(end time.Time) string {
	return end.Add(-time.Nanosecond).UTC().Format(time.DateOnly)
}

// snapshot is one backlog snapshot as counts by band, whether a fix was
// released and whether a dismissal answers it.
type snapshot map[snapshotPart]int

type snapshotPart struct {
	band                string
	released, dismissed bool
}

// snapshotOf splits a burndown's day into its parts.
func snapshotOf(p finding.BurnPoint) snapshot {
	held := snapshot{}
	add := func(all, noFix map[string]int, dismissed bool) {
		for word, n := range all {
			held[snapshotPart{finding.Band(word), true, dismissed}] += n
		}
		for word, n := range noFix {
			band := finding.Band(word)
			held[snapshotPart{band, true, dismissed}] -= n
			held[snapshotPart{band, false, dismissed}] += n
		}
	}
	add(p.BySeverity, p.NoFixBySeverity, false)
	add(p.AnsweredBySeverity, p.AnsweredNoFixBySeverity, true)
	return held
}

// splitsFix is whether a query over the backlog tells an issue with a fixed
// version from one without: a filter, a breakdown or a count's own condition
// on fix_released. Only then is the floor worked out, since it is read from
// the fix columns of every finding.
func (e *everyChecked) splitsFix(measures []checkedMeasure) bool {
	if e.table.Name != Backlog {
		return false
	}
	if e.fixReleased != nil || slices.Contains(e.by, fieldFixReleased) {
		return true
	}
	for _, m := range measures {
		for _, c := range m.where {
			if c.field.Name == fieldFixReleased {
				return true
			}
		}
	}
	return false
}

// readsBurndown is whether a query is answered from a burndown: backlog or
// moves by as_of or moved_at, never by build date.
func (e *everyChecked) readsBurndown() bool {
	return (e.table.Name == Backlog || e.table.Name == Moves) && e.column.Name != fieldBuiltAt
}

// levelsOnly is whether a query reads a burndown for its levels at its
// periods' ends alone: a backlog by as_of with no projection. A move, a
// projection's pace and the trend by build date each read the history before
// the first period's end.
func (e *everyChecked) levelsOnly(q Checked) bool {
	return e.readsBurndown() && e.table.Name == Backlog && q.project == nil
}

// backlogKept is the values of each backlog field a query keeps: the bands
// its severity filter keeps, and both values of a boolean it does not filter.
func (e *everyChecked) backlogKept() map[string][]any {
	kept := map[string][]any{fieldSeverity: {}, fieldFixReleased: {}, fieldDismissed: {}}
	for _, band := range e.bands() {
		kept[fieldSeverity] = append(kept[fieldSeverity], band)
	}
	for _, r := range []bool{true, false} {
		if e.fixReleased == nil || *e.fixReleased == r {
			kept[fieldFixReleased] = append(kept[fieldFixReleased], r)
		}
	}
	for _, d := range []bool{false, true} {
		if e.dismissed == nil || *e.dismissed == d {
			kept[fieldDismissed] = append(kept[fieldDismissed], d)
		}
	}
	return kept
}

// count is one count of a snapshot over the values chosen, kept to its own
// conditions.
func (held snapshot) count(m checkedMeasure, chosen map[string][]any) int64 {
	total := 0
	for _, band := range chosen[fieldSeverity] {
		if !keeps(m.where, fieldSeverity, band) {
			continue
		}
		for _, r := range chosen[fieldFixReleased] {
			if !keeps(m.where, fieldFixReleased, r) {
				continue
			}
			for _, d := range chosen[fieldDismissed] {
				if keeps(m.where, fieldDismissed, d) {
					total += held[snapshotPart{band.(string), r.(bool), d.(bool)}]
				}
			}
		}
	}
	return int64(total)
}

// backlogRows is one snapshot as rows: one, or one for each value of the
// breakdowns, in the order the query names them, each holding every count.
func (e *everyChecked) backlogRows(measures []checkedMeasure, at string, p finding.BurnPoint) [][]any {
	held := snapshotOf(p)
	return e.walk(at, e.backlogKept(), func(chosen map[string][]any) []any {
		out := make([]any, 0, len(measures))
		for _, m := range measures {
			out = append(out, held.count(m, chosen))
		}
		return out
	})
}

// walk is a row for each combination of the breakdowns' values chosen, in
// the order the query names the breakdowns, the period first and the counts
// of each combination last.
func (e *everyChecked) walk(at string, kept map[string][]any, counts func(map[string][]any) []any) [][]any {
	var out [][]any
	var walk func(i int, row []any, chosen map[string][]any)
	walk = func(i int, row []any, chosen map[string][]any) {
		if i == len(e.by) {
			out = append(out, append(append([]any{at}, row...), counts(chosen)...))
			return
		}
		name := e.by[i]
		for _, value := range chosen[name] {
			narrowed := map[string][]any{}
			for k, v := range chosen {
				narrowed[k] = v
			}
			narrowed[name] = []any{value}
			walk(i+1, append(row[:len(row):len(row)], value), narrowed)
		}
	}
	walk(0, nil, kept)
	return out
}

// bands is the bands a query keeps, worst first: every band, or the least
// a severity filter keeps and every worse one.
func (e *everyChecked) bands() []string {
	all := finding.Bands()
	for i, band := range all {
		if band == e.least {
			return all[:i+1]
		}
	}
	return all
}

// moveRows is one period's moves as rows: their sum over the moves kept,
// or one row for each value of the breakdowns, in the order the query names
// them, each holding every count. A count over a move the period cannot
// compare is unknown, written as nil.
func (e *everyChecked) moveRows(measures []checkedMeasure, at string, days []finding.BurnPoint,
	unknown []string) [][]any {
	// The field of a burndown's day counting each move.
	counted := map[string]string{
		moveNew: finding.MovedNew, moveReturned: finding.MovedReturned, moveFixed: finding.MovedFixed,
		moveDismissed: finding.MovedDismissed, moveBaseline: finding.MovedBaseline,
		moveReturnedAfterGap: finding.MovedRestored, moveLeftNotDone: finding.MovedDeparted,
	}
	sum := map[string]map[string]int{}
	for _, p := range days {
		for m, field := range counted {
			if sum[m] == nil {
				sum[m] = map[string]int{}
			}
			for word, n := range p.Moved[field] {
				sum[m][finding.Band(word)] += n
			}
		}
	}
	moves := e.moves
	if len(moves) == 0 {
		moves = moveValues
	}
	kept := map[string][]any{fieldMove: {}, fieldSeverity: {}}
	for _, m := range moves {
		kept[fieldMove] = append(kept[fieldMove], m)
	}
	for _, band := range e.bands() {
		kept[fieldSeverity] = append(kept[fieldSeverity], band)
	}
	return e.walk(at, kept, func(chosen map[string][]any) []any {
		out := make([]any, 0, len(measures))
		for _, measure := range measures {
			total, known := 0, true
			for _, m := range chosen[fieldMove] {
				if !keeps(measure.where, fieldMove, m) {
					continue
				}
				if slices.Contains(unknown, m.(string)) {
					known = false
				}
				for _, band := range chosen[fieldSeverity] {
					if keeps(measure.where, fieldSeverity, band) {
						total += sum[m.(string)][band.(string)]
					}
				}
			}
			if known {
				out = append(out, int64(total))
			} else {
				out = append(out, nil)
			}
		}
		return out
	})
}

// Nothing is the answer a query over a table read over time gets where its
// selection names nothing the asker reads: its columns, and no rows.
func Nothing(q Checked) Table {
	return Table{Columns: columnsEvery(q)}
}

// columnsEvery is the columns of an answer over a table of the burndown:
// the time column, each breakdown, then the measure.
func columnsEvery(q Checked) []Column {
	if q.every == nil {
		return nil
	}
	return append([]Column{{Name: q.every.column.Name, Kind: Date, Label: q.every.column.Label}}, columnsOf(q)...)
}
