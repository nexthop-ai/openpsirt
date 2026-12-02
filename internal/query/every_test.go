// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/finding"
)

func TestEveryColumnOfATableOverTimeIsOneACheckedQueryTakes(t *testing.T) {
	// Each measure, breakdown, filter, time column and unit a table lists is
	// asked of a query the way the catalog offers it, so one the checker or
	// the runner cannot use is caught here.
	cat := Shipped()
	checked := 0
	one := 1
	for _, table := range cat.Tables {
		// A table read now has no time column, and its own test checks it.
		if table.current {
			continue
		}
		for _, column := range table.Time {
			for _, unit := range column.Units {
				for _, m := range table.Measures {
					// A table split one way at a time is asked each way.
					ways := [][]string{m.Supports}
					if table.oneBreakdown {
						ways = nil
						for _, by := range m.Supports {
							ways = append(ways, []string{by})
						}
					}
					for _, by := range ways {
						for _, lacked := range column.lacks {
							by = slices.DeleteFunc(slices.Clone(by), func(name string) bool { return name == lacked })
						}
						tree := Tree{From: table.Name, Measures: Counts(m.Name), By: by,
							Where: []Condition{{Field: fieldProduct, Values: []any{"x"}}},
							Every: &Every{Column: column.Name, Unit: unit, Last: &one},
						}
						q, err := Check(cat, tree, roomy)
						if err != nil {
							t.Errorf("%s %s by %v every %s %s was refused: %v", table.Name, m.Name, by, column.Name, unit, err)
							continue
						}
						columns := columnsEvery(q)
						if columns[0].Name != column.Name || columns[len(columns)-1].Name != m.Name {
							t.Errorf("%s %s answers the columns %+v", table.Name, m.Name, columns)
						}
						checked++
					}
				}
			}
		}
		for _, f := range table.Fields {
			if !f.Filter {
				continue
			}
			where := []Condition{{Field: fieldProduct, Values: []any{"x"}}}
			if f.Needs != "" {
				where = append(where, Condition{Field: f.Needs, Values: []any{"x"}})
			}
			value := any("x")
			switch {
			case f.Name == fieldPurl:
				value = "pkg:deb/"
			case f.Kind == Boolean:
				value = false
			case len(f.Values) > 0:
				value = f.Values[0]
			}
			if f.Name != fieldProduct {
				where = append(where, Condition{Field: f.Name, Values: []any{value}})
			}
			q, err := Check(cat, Tree{From: table.Name, Measures: Counts(table.Measures[0].Name), Where: where,
				Every: &Every{Column: table.Time[0].Name, Unit: UnitDay, Last: &one}}, roomy)
			if err != nil {
				t.Errorf("%s filtered on %s was refused: %v", table.Name, f.Name, err)
				continue
			}
			if n, _ := q.Every(); n.Product != "x" {
				t.Errorf("%s filtered on %s named the product %q", table.Name, f.Name, n.Product)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no table over time was found in the catalog, so this checked nothing")
	}
}

func TestASeverityFilterOverTimeKeepsABandAndEveryWorseOne(t *testing.T) {
	cat := Shipped()
	for _, c := range []struct {
		values []any
		least  string
	}{
		{[]any{"critical"}, "critical"},
		{[]any{"high", "critical"}, "high"},
		{[]any{"critical", "high", "medium", "low"}, "low"},
		{[]any{"high"}, ""},
		{[]any{"critical", "medium"}, ""},
	} {
		q, err := Check(cat, Tree{From: Backlog, Measures: Counts(measureIssuesAtComponents),
			Every: &Every{Column: fieldAsOf, Unit: UnitDay},
			Where: []Condition{{Field: fieldSeverity, Values: c.values}}}, Limits{Groups: 1, FilterValues: 4, Breakdowns: 1})
		switch {
		case c.least == "" && err == nil:
			t.Errorf("%v was taken as %q and worse", c.values, q.every.least)
		case c.least != "" && (err != nil || q.every.least != c.least):
			t.Errorf("%v answered %v, want %s and worse", c.values, err, c.least)
		}
	}
}

func TestEveryIsRefusedWhatItsTableCannotCompute(t *testing.T) {
	cat := Shipped()
	two := 2
	tooMany := finding.MostBurndownDays/7 + 1
	backlog := func(every *Every, by ...string) Tree {
		return Tree{From: Backlog, Measures: Counts(measureIssuesAtComponents), By: by, Every: every}
	}
	codeFindings := func(every *Every, where ...Condition) Tree {
		return Tree{From: CodeFindings, Measures: Counts(measureCodeFindings), Where: where, Every: every}
	}
	for _, c := range []struct {
		tree Tree
		says string
	}{
		{backlog(nil), "backlog is read only over time"},
		{Tree{Measures: Counts("findings"), Every: &Every{Column: fieldAsOf, Unit: UnitDay}},
			`EVERY divides a time column of open_findings, and "as_of" is none: send opened_at`},
		{Tree{From: "trend", Measures: Counts("open")}, `no table is called "trend"`},
		{backlog(&Every{Column: fieldMovedAt, Unit: UnitDay}), `"moved_at" is none: send as_of`},
		{backlog(&Every{Column: fieldAsOf, Unit: "release"}), "as_of is divided by day, week or month"},
		{backlog(&Every{Column: fieldAsOf, Unit: "hour"}), "as_of is divided by day, week or month"},
		{backlog(&Every{Column: fieldAsOf, Unit: UnitWeek, Last: &tooMany}), "LAST takes from 1 to 104 periods of a week"},
		{backlog(&Every{Column: fieldAsOf, Unit: UnitDay, Last: &two, Since: "2026-01-01"}), "SINCE and LAST both bound"},
		{backlog(&Every{Column: fieldAsOf, Unit: UnitDay, Since: "2026-1-1"}), "SINCE takes a date"},
		{backlog(&Every{Column: fieldAsOf, Unit: UnitDay}, fieldAsOf), "as_of is a time column"},
		{backlog(&Every{Column: fieldAsOf, Unit: UnitDay}, fieldProduct), "backlog breaks down by severity, fix_released, dismissed alone"},
		{Tree{From: Moves, Measures: Counts(measureMoves), By: []string{fieldFixReleased},
			Every: &Every{Column: fieldMovedAt, Unit: UnitDay}}, "moves breaks down by move, severity alone"},
		{Tree{From: Moves, Measures: Counts(measureIssuesAtComponents),
			Every: &Every{Column: fieldMovedAt, Unit: UnitDay}}, `no measure is called "issues_at_components" on moves`},
		{Tree{From: Backlog, Measures: Counts(measureIssuesAtComponents), Every: &Every{Column: fieldAsOf, Unit: UnitDay},
			Where: []Condition{{Field: fieldEcosystem, Values: []any{"deb"}}, {Field: fieldPurl, Values: []any{"pkg:deb/"}}}},
			"ecosystem and purl both choose packages"},
		{Tree{From: Backlog, Measures: Counts(measureIssuesAtComponents), Every: &Every{Column: fieldAsOf, Unit: UnitDay},
			Where: []Condition{{Field: fieldEcosystem, Values: []any{"none"}}}}, "ecosystem over time names a package type"},
		{Tree{From: Backlog, Measures: Counts(measureIssuesAtComponents), Every: &Every{Column: fieldAsOf, Unit: UnitDay},
			Where: []Condition{{Field: fieldAsOf, Values: []any{"2026-01-01"}}}}, "as_of is bounded by EVERY's SINCE or LAST"},
		{Tree{From: Backlog, Measures: Counts(measureIssuesAtComponents), Every: &Every{Column: fieldAsOf, Unit: UnitDay},
			Limit: &two}, "an answer over time holds every period EVERY names"},
		{Tree{From: CodeMoves, Measures: Counts(measureCodeMoves), By: []string{fieldTier},
			Every: &Every{Column: fieldMovedAt, Unit: UnitDay, Last: &two}}, "code_moves breaks down by move alone"},
		{Tree{From: CodeMoves, Measures: Counts(measureCodeMoves), Every: &Every{Column: fieldMovedAt, Unit: UnitDay},
			Where: []Condition{{Field: fieldMove, Values: []any{"returned"}}}}, "code_moves is read over the periods"},
		{codeFindings(&Every{Column: fieldAsOf, Unit: UnitDay}, Condition{Field: fieldProduct, Values: []any{"x"}}),
			"code_findings is read over the periods SINCE or LAST names"},
		{codeFindings(&Every{Column: fieldAsOf, Unit: UnitDay, Last: &two}, Condition{Field: fieldProduct, Values: []any{"x"}},
			Condition{Field: fieldTier, Values: []any{"other"}}), `code_findings takes no filter called "tier"`},
		{Tree{From: CodeFindings, Measures: Counts(measureCodeFindings), By: []string{fieldTier, fieldMethod},
			Where: []Condition{{Field: fieldProduct, Values: []any{"x"}}}, Every: &Every{Column: fieldAsOf, Unit: UnitDay, Last: &two}},
			"code_findings is split one way at a time"},
	} {
		_, err := Check(cat, c.tree, roomy)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%+v answered %v, want a refusal saying %q", c.tree, err, c.says)
		}
	}
}

func TestLastCountsPeriodsEndingToday(t *testing.T) {
	three := 3
	for unit, days := range map[string]int{UnitDay: 3, UnitWeek: 21} {
		q, err := Check(Shipped(), Tree{From: Moves, Measures: Counts(measureMoves),
			Every: &Every{Column: fieldMovedAt, Unit: unit, Last: &three}}, roomy)
		if err != nil {
			t.Fatalf("LAST 3 every %s was refused: %v", unit, err)
		}
		today := time.Now().UTC().Truncate(24 * time.Hour)
		if want := today.AddDate(0, 0, 1-days); !q.every.since.Equal(want) {
			t.Errorf("LAST 3 every %s starts on %s, want %s", unit, q.every.since, want)
		}
	}
	// Three months are this one to date and the two calendar months before.
	q, err := Check(Shipped(), Tree{From: Moves, Measures: Counts(measureMoves),
		Every: &Every{Column: fieldMovedAt, Unit: UnitMonth, Last: &three}}, roomy)
	if err != nil {
		t.Fatalf("LAST 3 every month was refused: %v", err)
	}
	today := time.Now().UTC()
	if want := time.Date(today.Year(), today.Month()-2, 1, 0, 0, 0, 0, time.UTC); !q.every.since.Equal(want) {
		t.Errorf("LAST 3 every month starts on %s, want %s", q.every.since, want)
	}
}

// daysEnding is the midnight ending each of n days, the last ending at last.
func daysEnding(n int, last string) []time.Time {
	end, _ := time.Parse(time.DateOnly, last)
	out := make([]time.Time, n)
	for i := range out {
		out[i] = end.AddDate(0, 0, i+1-n)
	}
	return out
}

func TestAWeekEndsOnTheLastDayAndTheFirstHoldsWhatIsLeftOver(t *testing.T) {
	days := daysEnding(10, "2026-03-21")
	if got, want := periods(days, unitSteps[UnitWeek]), []span{{0, 3}, {3, 10}}; !reflect.DeepEqual(got, want) {
		t.Errorf("ten days in weeks are %v, want %v", got, want)
	}
	if got, want := periods(days[8:], unitSteps[UnitDay]), []span{{0, 1}, {1, 2}}; !reflect.DeepEqual(got, want) {
		t.Errorf("two days in days are %v, want %v", got, want)
	}
}

func TestAMonthHoldsTheDaysOfItsCalendarMonth(t *testing.T) {
	// From 2028-01-30 through 2028-03-02: two days of January, a leap
	// February's 29, and March to date.
	days := daysEnding(33, "2028-03-03")
	if got, want := periods(days, unitSteps[UnitMonth]), []span{{0, 2}, {2, 31}, {31, 33}}; !reflect.DeepEqual(got, want) {
		t.Errorf("the days since 2028-01-30 in months are %v, want %v", got, want)
	}
	// December into January.
	days = daysEnding(3, "2027-01-02")
	if got, want := periods(days, unitSteps[UnitMonth]), []span{{0, 2}, {2, 3}}; !reflect.DeepEqual(got, want) {
		t.Errorf("2026-12-30 through 2027-01-01 in months are %v, want %v", got, want)
	}
}

func TestASnapshotSplitsIntoBandsAndFixesThatSumToWhatIsLeft(t *testing.T) {
	q, err := Check(Shipped(), Tree{From: Backlog, Measures: Counts(measureIssuesAtComponents),
		By: []string{fieldFixReleased, fieldSeverity}, Every: &Every{Column: fieldAsOf, Unit: UnitDay}}, roomy)
	if err != nil {
		t.Fatal(err)
	}
	p := finding.BurnPoint{Left: 5, NoFix: 2,
		BySeverity:      map[string]int{"critical": 1, "unrated": 2, "medium": 1, "low": 1},
		NoFixBySeverity: map[string]int{"unrated": 1, "low": 1}}
	rows := q.every.backlogRows(q.measures, "2026-01-05", p)
	if len(rows) != 2*len(finding.Bands()) {
		t.Fatalf("a snapshot by fix and band is %d rows, want %d", len(rows), 2*len(finding.Bands()))
	}
	total, noFix := int64(0), int64(0)
	for _, r := range rows {
		n := r[3].(int64)
		total += n
		if r[1] == false {
			noFix += n
		}
		if r[1] == true && r[2] == "medium" && n != 2 {
			t.Errorf("medium with a fix is %d, want 2: unrated is counted as medium", n)
		}
	}
	if total != int64(p.Left) || noFix != int64(p.NoFix) {
		t.Errorf("the rows sum to %d left and %d with no fix, want %d and %d", total, noFix, p.Left, p.NoFix)
	}
}

func TestAMovesFilterKeepsOnlyTheMovesItNames(t *testing.T) {
	q, err := Check(Shipped(), Tree{From: Moves, Measures: Counts(measureMoves),
		Where: []Condition{{Field: fieldMove, Values: []any{"dismissed", "fixed"}}},
		Every: &Every{Column: fieldMovedAt, Unit: UnitWeek}}, roomy)
	if err != nil {
		t.Fatal(err)
	}
	days := []finding.BurnPoint{
		{Moved: map[string]map[string]int{finding.MovedNew: {"high": 4}, finding.MovedFixed: {"high": 1},
			finding.MovedDismissed: {"low": 2}}},
		{Moved: map[string]map[string]int{finding.MovedFixed: {"critical": 3}, finding.MovedBaseline: {"low": 9}}},
	}
	if got := q.every.moveRows(q.measures, "2026-01-05", days, nil); !reflect.DeepEqual(got, [][]any{{"2026-01-05", int64(6)}}) {
		t.Errorf("fixed and dismissed over two days are %v, want 6", got)
	}
}

func TestAMoveSplitsByTheBandItsIssueHeld(t *testing.T) {
	q, err := Check(Shipped(), Tree{From: Moves, Measures: Counts(measureMoves),
		By: []string{fieldMove, fieldSeverity}, Where: []Condition{{Field: fieldMove, Values: []any{"new"}}},
		Every: &Every{Column: fieldMovedAt, Unit: UnitDay}}, roomy)
	if err != nil {
		t.Fatal(err)
	}
	days := []finding.BurnPoint{{Moved: map[string]map[string]int{
		finding.MovedNew: {"critical": 1, "unrated": 2, "medium": 1}, finding.MovedFixed: {"medium": 5}}}}
	want := [][]any{
		{"2026-01-05", "new", "critical", int64(1)}, {"2026-01-05", "new", "high", int64(0)},
		{"2026-01-05", "new", "medium", int64(3)}, {"2026-01-05", "new", "low", int64(0)},
	}
	if got := q.every.moveRows(q.measures, "2026-01-05", days, nil); !reflect.DeepEqual(got, want) {
		t.Errorf("new moves by band are %v, want %v: unrated is counted as medium", got, want)
	}
}

func TestASnapshotSplitsIntoWhatIsLeftAndWhatADismissalAnswers(t *testing.T) {
	p := finding.BurnPoint{Left: 3, NoFix: 1,
		BySeverity: map[string]int{"high": 2, "low": 1}, NoFixBySeverity: map[string]int{"low": 1},
		AnsweredBySeverity:      map[string]int{"high": 1, "critical": 3},
		AnsweredNoFixBySeverity: map[string]int{"critical": 2}}
	for _, c := range []struct {
		where []Condition
		by    []string
		want  [][]any
	}{
		{nil, nil, [][]any{{"d", int64(7)}}},
		{[]Condition{{Field: fieldDismissed, Values: []any{false}}}, nil, [][]any{{"d", int64(3)}}},
		{nil, []string{fieldDismissed}, [][]any{{"d", false, int64(3)}, {"d", true, int64(4)}}},
		{[]Condition{{Field: fieldDismissed, Values: []any{true}}, {Field: fieldFixReleased, Values: []any{false}}},
			[]string{fieldSeverity}, [][]any{
				{"d", "critical", int64(2)}, {"d", "high", int64(0)}, {"d", "medium", int64(0)}, {"d", "low", int64(0)}}},
	} {
		q, err := Check(Shipped(), Tree{From: Backlog, Measures: Counts(measureIssuesAtComponents), By: c.by,
			Where: c.where, Every: &Every{Column: fieldAsOf, Unit: UnitDay}}, roomy)
		if err != nil {
			t.Fatal(err)
		}
		if got := q.every.backlogRows(q.measures, "d", p); !reflect.DeepEqual(got, c.want) {
			t.Errorf("where %v by %v is %v, want %v", c.where, c.by, got, c.want)
		}
	}
}
