// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"reflect"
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
	for _, table := range cat.Tables {
		for _, column := range table.Time {
			for _, unit := range column.Units {
				for _, m := range table.Measures {
					tree := Tree{From: table.Name, Measures: []string{m.Name}, By: m.Supports,
						Every: &Every{Column: column.Name, Unit: unit}}
					q, err := Check(cat, tree, roomy)
					if err != nil {
						t.Errorf("%s %s by %v every %s was refused: %v", table.Name, m.Name, m.Supports, unit, err)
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
			q, err := Check(cat, Tree{From: table.Name, Measures: []string{table.Measures[0].Name}, Where: where,
				Every: &Every{Column: table.Time[0].Name, Unit: UnitDay}}, roomy)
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
		q, err := Check(cat, Tree{From: Backlog, Measures: []string{measureIssuesAtComponents},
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
		return Tree{From: Backlog, Measures: []string{measureIssuesAtComponents}, By: by, Every: every}
	}
	for _, c := range []struct {
		tree Tree
		says string
	}{
		{backlog(nil), "backlog is read only over time"},
		{Tree{Measures: []string{"findings"}, Every: &Every{Column: fieldAsOf, Unit: UnitDay}}, "open_findings holds what is open now"},
		{Tree{From: "trend", Measures: []string{"open"}}, `no table is called "trend"`},
		{backlog(&Every{Column: fieldMovedAt, Unit: UnitDay}), `"moved_at" is none: send as_of`},
		{backlog(&Every{Column: fieldAsOf, Unit: UnitRelease}), "as_of by release is not offered"},
		{backlog(&Every{Column: fieldAsOf, Unit: "hour"}), "as_of is divided by day or week"},
		{backlog(&Every{Column: fieldAsOf, Unit: UnitWeek, Last: &tooMany}), "LAST takes from 1 to 104 periods of a week"},
		{backlog(&Every{Column: fieldAsOf, Unit: UnitDay, Last: &two, Since: "2026-01-01"}), "SINCE and LAST both bound"},
		{backlog(&Every{Column: fieldAsOf, Unit: UnitDay, Since: "2026-1-1"}), "SINCE takes a date"},
		{backlog(&Every{Column: fieldAsOf, Unit: UnitDay}, fieldAsOf), "as_of is a time column"},
		{backlog(&Every{Column: fieldAsOf, Unit: UnitDay}, fieldProduct), "backlog breaks down by severity, fix_released alone"},
		{Tree{From: Moves, Measures: []string{measureMoves}, By: []string{fieldSeverity},
			Every: &Every{Column: fieldMovedAt, Unit: UnitDay}}, "moves breaks down by move alone"},
		{Tree{From: Moves, Measures: []string{measureIssuesAtComponents},
			Every: &Every{Column: fieldMovedAt, Unit: UnitDay}}, `moves has no measure called "issues_at_components"`},
		{Tree{From: Backlog, Measures: []string{measureIssuesAtComponents}, Every: &Every{Column: fieldAsOf, Unit: UnitDay},
			Where: []Condition{{Field: fieldEcosystem, Values: []any{"deb"}}, {Field: fieldPurl, Values: []any{"pkg:deb/"}}}},
			"ecosystem and purl both choose packages"},
		{Tree{From: Backlog, Measures: []string{measureIssuesAtComponents}, Every: &Every{Column: fieldAsOf, Unit: UnitDay},
			Where: []Condition{{Field: fieldEcosystem, Values: []any{"none"}}}}, "ecosystem over time names a package type"},
		{Tree{From: Backlog, Measures: []string{measureIssuesAtComponents}, Every: &Every{Column: fieldAsOf, Unit: UnitDay},
			Where: []Condition{{Field: fieldAsOf, Values: []any{"2026-01-01"}}}}, "as_of is bounded by EVERY's SINCE or LAST"},
		{Tree{From: Backlog, Measures: []string{measureIssuesAtComponents}, Every: &Every{Column: fieldAsOf, Unit: UnitDay},
			Limit: &two}, "an answer over time holds every period EVERY names"},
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
		q, err := Check(Shipped(), Tree{From: Moves, Measures: []string{measureMoves},
			Every: &Every{Column: fieldMovedAt, Unit: unit, Last: &three}}, roomy)
		if err != nil {
			t.Fatalf("LAST 3 every %s was refused: %v", unit, err)
		}
		today := time.Now().UTC().Truncate(24 * time.Hour)
		if want := today.AddDate(0, 0, 1-days); !q.every.since.Equal(want) {
			t.Errorf("LAST 3 every %s starts on %s, want %s", unit, q.every.since, want)
		}
	}
}

func TestAWeekEndsOnTheLastDayAndTheFirstHoldsWhatIsLeftOver(t *testing.T) {
	if got, want := periods(10, 7), []span{{0, 3}, {3, 10}}; !reflect.DeepEqual(got, want) {
		t.Errorf("ten days in weeks are %v, want %v", got, want)
	}
	if got, want := periods(2, 1), []span{{0, 1}, {1, 2}}; !reflect.DeepEqual(got, want) {
		t.Errorf("two days in days are %v, want %v", got, want)
	}
}

func TestASnapshotSplitsIntoBandsAndFixesThatSumToWhatIsLeft(t *testing.T) {
	q, err := Check(Shipped(), Tree{From: Backlog, Measures: []string{measureIssuesAtComponents},
		By: []string{fieldFixReleased, fieldSeverity}, Every: &Every{Column: fieldAsOf, Unit: UnitDay}}, roomy)
	if err != nil {
		t.Fatal(err)
	}
	p := finding.BurnPoint{Left: 5, NoFix: 2,
		BySeverity:      map[string]int{"critical": 1, "unrated": 2, "medium": 1, "low": 1},
		NoFixBySeverity: map[string]int{"unrated": 1, "low": 1}}
	rows := q.every.backlogRows("2026-01-05", p)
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
	q, err := Check(Shipped(), Tree{From: Moves, Measures: []string{measureMoves},
		Where: []Condition{{Field: fieldMove, Values: []any{"dismissed", "fixed"}}},
		Every: &Every{Column: fieldMovedAt, Unit: UnitWeek}}, roomy)
	if err != nil {
		t.Fatal(err)
	}
	days := []finding.BurnPoint{{New: 4, Fixed: 1, Dismissed: 2}, {Fixed: 3, Baseline: 9}}
	if got := q.every.moveRows("2026-01-05", days); !reflect.DeepEqual(got, [][]any{{"2026-01-05", int64(6)}}) {
		t.Errorf("fixed and dismissed over two days are %v, want 6", got)
	}
}
