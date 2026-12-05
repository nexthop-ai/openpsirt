// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/finding"
)

// burndownText is the burndown written out, as the screen sends it.
const burndownText = "SELECT as_of, COUNT(*) AS open, COUNT(*) FILTER (WHERE fix_released = FALSE) AS no_fix_yet " +
	"FROM backlog WHERE dismissed = FALSE EVERY as_of DAY PROJECT open TOWARD no_fix_yet, 0 PACE LAST 14 DAYS AS at_this_pace"

func checkedText(t *testing.T, text string) (Checked, error) {
	t.Helper()
	tree, err := Parse(text)
	if err != nil {
		return Checked{}, err
	}
	return Check(Shipped(), tree, Limits{Groups: 500, FilterValues: 3, Breakdowns: 3})
}

func TestTheBurndownWrittenOutChecks(t *testing.T) {
	q, err := checkedText(t, burndownText)
	if err != nil {
		t.Fatal(err)
	}
	p := q.project
	if p == nil || p.measure != 0 || p.days != 14 || p.name != "at_this_pace" || len(p.targets) != 2 ||
		p.targets[0] != (targetChecked{measure: 1}) || p.targets[1] != (targetChecked{measure: -1}) {
		t.Errorf("the burndown checked as %+v", p)
	}
	columns := columnsEvery(q)
	var labels []string
	for _, c := range columns {
		labels = append(labels, c.Label)
	}
	if strings.Join(labels, "|") != "Scan date|Open|No fix yet" {
		t.Errorf("the burndown's columns are headed %v, want Scan date, Open and No fix yet", labels)
	}
}

func TestACountsOwnWhereIsRefusedWhatItCannotCount(t *testing.T) {
	const over = " FROM backlog EVERY as_of DAY"
	for _, c := range []struct {
		text, says string
	}{
		{"SELECT as_of, COUNT(*) FILTER (WHERE product = 'x') AS mine" + over,
			`a count's own FILTER on backlog takes severity, fix_released, dismissed, and "product" is not one of them`},
		{"SELECT as_of, COUNT(*) FILTER (WHERE dismissed = FALSE AND dismissed = TRUE) AS both" + over,
			"the count both conditions dismissed twice"},
		{"SELECT as_of, COUNT(*) FILTER (WHERE severity IN ('critical', 'high', 'medium', 'low')) AS all_bands" + over,
			"names 4 values"},
		{"SELECT as_of, COUNT(*), COUNT(*)" + over, "the measure issues_at_components is named twice"},
		{"SELECT as_of, COUNT(*) AS open, COUNT(*) FILTER (WHERE severity = 'low') AS open" + over, "two counts are named open"},
		{"SELECT as_of, COUNT(*) AS severity" + over, "severity is a column of backlog"},
		{"SELECT as_of, COUNT(*) AS as_of" + over, "as_of is a column of backlog"},
		{"SELECT as_of, COUNT(*) AS " + strings.Repeat("n", 61) + over, "60 at most"},
		{"SELECT built_at, COUNT(*) FILTER (WHERE fix_released = FALSE) AS no_fix FROM backlog EVERY built_at DAY",
			"fix_released over built_at is not offered"},
		{"SELECT COUNT(*) FILTER (WHERE product = 'x') AS mine FROM open_findings",
			`a count's own FILTER on open_findings takes severity, and "product" is not one of them`},
		{"SELECT as_of, COUNT(*) FILTER (WHERE severity = 'low') AS low FROM code_findings WHERE product = 'x' EVERY as_of DAY LAST 2 DAYS",
			"a count's own FILTER on code_findings takes no field"},
	} {
		if _, err := checkedText(t, c.text); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s answered %v, want a refusal saying %q", c.text, err, c.says)
		}
	}
}

func TestProjectIsRefusedWhatCannotBeProjected(t *testing.T) {
	const counts = "SELECT as_of, COUNT(*) AS open, COUNT(*) FILTER (WHERE fix_released = FALSE) AS no_fix_yet FROM backlog "
	const kept = counts + "WHERE dismissed = FALSE EVERY as_of DAY "
	for _, c := range []struct {
		text, says string
	}{
		{"SELECT moved_at, COUNT(*) AS moved FROM moves EVERY moved_at DAY PROJECT moved TOWARD 0",
			"moves counts what moved in each period: project backlog or code_findings"},
		{"SELECT built_at, COUNT(*) AS open FROM backlog WHERE dismissed = FALSE EVERY built_at DAY PROJECT open TOWARD 0",
			"read EVERY as_of"},
		{"SELECT as_of, severity, COUNT(*) AS open FROM backlog WHERE dismissed = FALSE EVERY as_of DAY " +
			"PROJECT open TOWARD 0 GROUP BY severity", "PROJECT draws one line"},
		{kept + "PROJECT remaining TOWARD 0", `PROJECT names "remaining", which is none of the counts: project one of open, no_fix_yet`},
		{kept + "PROJECT no_fix_yet TOWARD 0", "the count projected has no FILTER of its own"},
		{counts + "EVERY as_of DAY PROJECT open TOWARD 0", "add dismissed = FALSE to WHERE"},
		{counts + "WHERE dismissed = TRUE EVERY as_of DAY PROJECT open TOWARD 0", "add dismissed = FALSE to WHERE"},
		{"SELECT as_of, COUNT(*) AS open FROM backlog WHERE dismissed = FALSE AND fix_released = TRUE EVERY as_of DAY " +
			"PROJECT open TOWARD 0", "name that side as a target"},
		{kept + "PROJECT open TOWARD nothing", `the target "nothing" is none of the counts`},
		{kept + "PROJECT open TOWARD open", "open is projected, so it is no target of itself"},
		{kept + "PROJECT open TOWARD 0, 0", "a target is named twice"},
		{kept + "PROJECT open TOWARD no_fix_yet, no_fix_yet", "a target is named twice"},
		{kept + "PROJECT open TOWARD 0, 1, 2, 3", "PROJECT names 4 targets, and it takes at most 3"},
		{kept + "PROJECT open TOWARD 0 PACE LAST 0 DAYS", "PACE reads from 1 to 91 days, or 13 weeks, back"},
		{kept + "PROJECT open TOWARD 0 PACE LAST 92 DAYS", "PACE reads from 1 to 91 days"},
		{kept + "PROJECT open TOWARD 0 PACE LAST 14 WEEKS", "PACE reads from 1 to 91 days"},
		{kept + "PROJECT open TOWARD 0 AS open", "open names a column already"},
		{kept + "PROJECT open TOWARD 0 AS severity", "severity names a column already"},
		{"SELECT as_of, COUNT(*) AS open, COUNT(*) FILTER (WHERE severity = 'low') AS projected FROM backlog " +
			"WHERE dismissed = FALSE EVERY as_of DAY PROJECT open TOWARD 0", "projected names a column already"},
		{kept + "PROJECT open TOWARD 0 PACE LAST 2635249153387078803 WEEKS", "PACE reads from 1 to 91 days"},
		{"SELECT severity, COUNT(*) AS open FROM open_findings GROUP BY severity", ""},
	} {
		_, err := checkedText(t, c.text)
		if c.says == "" {
			if err != nil {
				t.Errorf("%s was refused: %v", c.text, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s answered %v, want a refusal saying %q", c.text, err, c.says)
		}
	}
	// A tree sent as members reaches the checks the text cannot write.
	minus, open := -1, Counts(measureIssuesAtComponents)
	open[0].As = "open"
	for _, c := range []struct {
		p    Project
		says string
	}{
		{Project{Measure: "open"}, "PROJECT names no target"},
		{Project{Measure: "open", Toward: []Target{{Count: &minus}}}, "a target number is 0 or more"},
		{Project{Measure: "open", Toward: []Target{{Measure: "x", Count: &minus}}}, "a target is a count or a number, never both"},
		{Project{Measure: "open", Toward: []Target{{Count: new(int)}}, Pace: &Pace{Last: 2, Unit: UnitMonth}},
			"PACE counts days or weeks"},
		{Project{Measure: "open", Toward: []Target{{Count: new(int)}}, As: "At pace"}, `"At pace" is no name a projection takes`},
	} {
		tree := Tree{From: Backlog, Measures: open, Every: &Every{Column: fieldAsOf, Unit: UnitDay},
			Where: []Condition{{Field: fieldDismissed, Values: []any{false}}}, Project: &c.p}
		if _, err := Check(Shipped(), tree, Limits{Groups: 500, FilterValues: 3, Breakdowns: 3}); err == nil ||
			!strings.Contains(err.Error(), c.says) {
			t.Errorf("%+v answered %v, want a refusal saying %q", c.p, err, c.says)
		}
	}
	tree := Tree{Measures: Counts(measureFindings), Project: &Project{Measure: measureFindings, Toward: []Target{{Count: new(int)}}}}
	if _, err := Check(Shipped(), tree, roomy); err == nil || !strings.Contains(err.Error(), "read FROM backlog EVERY as_of DAY") {
		t.Errorf("a projection of open_findings answered %v", err)
	}
}

func TestACountsOwnWhereKeepsOnlyTheRowsItNames(t *testing.T) {
	q, err := checkedText(t, "SELECT as_of, COUNT(*) AS all_open, COUNT(*) FILTER (WHERE severity IN ('critical', 'high')) AS worst, "+
		"COUNT(*) FILTER (WHERE fix_released = FALSE AND severity = 'low') AS low_no_fix FROM backlog WHERE dismissed = FALSE EVERY as_of DAY")
	if err != nil {
		t.Fatal(err)
	}
	p := finding.BurnPoint{
		BySeverity:         map[string]int{"critical": 1, "high": 2, "medium": 4, "low": 8},
		NoFixBySeverity:    map[string]int{"high": 1, "low": 3},
		AnsweredBySeverity: map[string]int{"critical": 16},
	}
	rows := q.every.backlogRows(q.measures, "d", p)
	if len(rows) != 1 || rows[0][1] != int64(15) || rows[0][2] != int64(3) || rows[0][3] != int64(3) {
		t.Errorf("counted %v, want 15 open, 3 critical or high, and 3 low with no fix", rows)
	}
}

func TestAMoveThePeriodCannotCompareIsUnknown(t *testing.T) {
	q, err := checkedText(t, "SELECT moved_at, COUNT(*) FILTER (WHERE move = 'baseline') AS first, COUNT(*) FILTER (WHERE move IN ('new', 'baseline')) AS came "+
		"FROM moves EVERY moved_at DAY")
	if err != nil {
		t.Fatal(err)
	}
	days := []finding.BurnPoint{{Moved: map[string]map[string]int{
		finding.MovedBaseline: {"": 2}, finding.MovedNew: {"": 1},
	}}}
	got := q.every.moveRows(q.measures, "d", days, []string{moveNew})
	if len(got) != 1 || got[0][1] != int64(2) || got[0][2] != nil {
		t.Errorf("a first period answered %v, want two first scans and an unknown sum", got)
	}
}

func TestTheProjectedLineRunsFromTodayToTheFirstTarget(t *testing.T) {
	q, err := checkedText(t, burndownText)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 20, 15, 0, 0, 0, time.UTC)
	today := now.Truncate(24 * time.Hour)
	// The line falling by two a day over fourteen to thirty, ten with no
	// fix: ten days to the floor, inside the edge twenty days out.
	falling := func(perDay, end int) (levels, marks []int) {
		for i := range 15 {
			levels = append(levels, end+(14-i)*perDay)
		}
		return levels, make([]int, 14)
	}
	levels, marks := falling(2, 30)
	counts := map[int]int{0: 30, 1: 10}
	got := q.project.project(q.every, q.measures, func(i int) int { return counts[i] },
		func(int) *int { return nil }, levels, marks, today.AddDate(0, 0, -20), now)
	if len(got.Targets) != 2 || got.Targets[0].Measure != "no_fix_yet" || got.Targets[0].Count != 10 ||
		got.Targets[0].ReachedOn == nil || !got.Targets[0].ReachedOn.Equal(today.AddDate(0, 0, 10)) ||
		got.Targets[1].ReachedOn == nil || !got.Targets[1].ReachedOn.Equal(today.AddDate(0, 0, 15)) {
		t.Fatalf("targets %+v, want the floor in ten days and zero in fifteen", got.Targets)
	}
	if len(got.Points) != 11 || got.Points[0].At != today.Format(time.DateOnly) || got.Points[0].Count != 30 ||
		got.Points[10].At != today.AddDate(0, 0, 10).Format(time.DateOnly) || got.Points[10].Count != 10 ||
		got.Points[5].Count != 20 {
		t.Errorf("the line is %+v, want a point a day from 30 today to 10 in ten days", got.Points)
	}
	// Far from the floor, the line stops at the edge: as far past today as
	// day 0 is before it.
	counts[0] = 100
	levels, marks = falling(2, 100)
	far := q.project.project(q.every, q.measures, func(i int) int { return counts[i] },
		func(int) *int { return nil }, levels, marks, today.AddDate(0, 0, -5), now)
	if last := far.Points[len(far.Points)-1]; last.At != today.AddDate(0, 0, 5).Format(time.DateOnly) || last.Count != 90 {
		t.Errorf("the line ends at %+v, want 90 five days out", last)
	}
	// Not converging, no line.
	levels, marks = falling(-2, 100)
	stuck := q.project.project(q.every, q.measures, func(i int) int { return counts[i] },
		func(int) *int { return nil }, levels, marks, today.AddDate(0, 0, -5), now)
	if len(stuck.Points) != 0 || stuck.Pace.Converging {
		t.Errorf("a level gaining drew %+v", stuck)
	}
}
