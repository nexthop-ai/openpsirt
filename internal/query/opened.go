// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"context"
	"fmt"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// openedPeriods is how a statement divides open findings by when they
// opened: the day each opened on, the first day counted, and the last day of
// the period holding a day, all as day numbers.
type openedPeriods struct {
	day    string
	from   int64
	period func(day string) string
}

// openedOver is the periods of a query over open_findings by opened_at and the
// day number of today, the last period's end: the chart and the list behind
// one of its counts read the same periods from it.
func (s *Store) openedOver(p *period) (*openedPeriods, int64) {
	step := unitSteps[p.unit]
	today := time.Now().UTC().Truncate(24 * time.Hour)
	last := dayNumber(today)
	earliest := today.AddDate(0, 0, 1-finding.MostBurndownDays)
	from := p.since
	if from.IsZero() || from.Before(earliest) {
		from = earliest
	}
	return &openedPeriods{day: database.DayNumber(s.db, database.Composed(`"f"."opened_at"`)), from: dayNumber(from),
		period: func(day string) string {
			if step.Month {
				return database.MonthEnd(s.db, database.Composed(day))
			}
			return database.PeriodEnd(database.Composed(day), last, step.Days)
		}}, last
}

// dayNumber is the whole days from 1970-01-01 to a midnight UTC.
func dayNumber(day time.Time) int64 { return day.Unix() / (24 * 60 * 60) }

// dayOf is the date a day number names.
func dayOf(n int64) string {
	return time.Unix(n*24*60*60, 0).UTC().Format(time.DateOnly)
}

// runOpened answers a query over open_findings divided by opened_at: the
// statement Run builds, also grouped by the period each finding opened in,
// then every period from day 0 through today, each value of the breakdowns in
// every one, zeros included.
//
// An issue at a component, by identifying name, is in the period its earliest
// open finding opened in, its later findings with it, and in no period where
// that is before the first.
func (s *Store) runOpened(ctx context.Context, subject access.Subject, q Checked) (Table, error) {
	p := q.opened
	over, last := s.openedOver(p)
	out := Table{Columns: append([]Column{{Name: p.column.Name, Kind: Date, Label: p.column.Label}}, columnsOf(q)...)}

	type cell struct{ measures []any }
	var combos [][]any
	seen := map[string]int{}
	counts := map[int64]map[int]cell{}
	first := int64(-1)

	if readable, ok := finding.NewStore(s.db).OpenReadable(subject); ok {
		second := s.levels(q, subject, readable, over, nil)
		third := s.db.NewSelect().TableExpr(`(?) AS "answer"`, second).
			ColumnExpr(`"answer"."period"`).ColumnExpr(`"answer"."first_day"`)
		for _, f := range q.by {
			third = third.ColumnExpr(`"answer"."` + breakdownColumn(f) + `"`)
		}
		for _, m := range q.measures {
			third = third.ColumnExpr(`"answer"."` + measureColumn(m) + `"`)
		}
		// The breakdowns first, so each value of them is met in the order
		// a chart draws them.
		for _, f := range q.by {
			third = third.OrderExpr(ordered(breakdownColumn(f), f, false))
		}
		third = third.OrderExpr(`"answer"."period" ASC`)

		rows, err := third.Rows(ctx)
		if err != nil {
			return Table{}, fmt.Errorf("answer the query: %w", err)
		}
		defer func() { _ = rows.Close() }()
		read := append([]Column{{Kind: Count}, {Kind: Count}}, columnsOf(q)...)
		for rows.Next() {
			row, err := scanRow(rows, read)
			if err != nil {
				return Table{}, err
			}
			// The month holding today ends on today.
			end, opened := min(row[0].(int64), last), row[1].(int64)
			if first < 0 || opened < first {
				first = opened
			}
			values := row[2 : 2+len(q.by)]
			key := fmt.Sprintf("%q", values)
			i, held := seen[key]
			if !held {
				i = len(combos)
				seen[key] = i
				combos = append(combos, values)
			}
			if counts[end] == nil {
				counts[end] = map[int]cell{}
			}
			counts[end][i] = cell{measures: row[2+len(q.by):]}
		}
		if err := rows.Err(); err != nil {
			return Table{}, fmt.Errorf("read the query's answer: %w", err)
		}
	}
	if len(combos) > q.limit {
		return Table{}, refusal.Errorf("the query holds more than %d values of its breakdowns in its periods, the most "+
			"an answer holds: narrow it with WHERE, or drop a breakdown", q.limit)
	}
	if len(q.by) == 0 {
		combos = [][]any{nil}
	}

	// Day 0 is the day asked, or the day the earliest finding counted opened.
	start := over.from
	switch {
	case !p.since.IsZero():
	case first >= 0:
		start = first
	default:
		start = last
	}
	zero := time.Unix(start*24*60*60, 0).UTC()
	out.Notes.DayZero = &zero
	day := 24 * time.Hour
	today := time.Unix(last*24*60*60, 0).UTC()
	for _, at := range unitSteps[p.unit].Ends(zero, today.Add(day)) {
		end := dayNumber(at.Add(-day))
		for k, values := range combos {
			row := append([]any{dayOf(end)}, values...)
			if c, held := counts[end][k]; held {
				row = append(row, c.measures...)
			} else {
				row = append(row, zeros(q)...)
			}
			out.Rows = append(out.Rows, row)
		}
	}
	if err := s.labelReleases(ctx, q, &out); err != nil {
		return Table{}, err
	}
	return out, nil
}
