// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// Column is one column of an answer: the time column, a breakdown or a
// count, by its name, with the words a screen heads it with and, for a
// breakdown, shows each of its values by.
type Column struct {
	Name  string
	Kind  Kind
	Label string
	// Labels is the words for each value a breakdown takes that has words
	// of its own, keyed by the value as a row writes it.
	Labels map[string]string
}

// Table is a query's answer: the breakdown columns, then the measure
// columns, and a row per group.
type Table struct {
	Columns []Column
	// Rows hold a string for a text column, a bool for a boolean one and an
	// int64 for a count.
	Rows [][]any
	// Truncated is that more groups matched than the limit let through.
	Truncated bool
	// Notes is what an answer over time says beside its rows.
	Notes Notes
	// Projection is where the pace takes the count PROJECT names, nil
	// where the query names none.
	Projection *Projected
}

// errNotEvery and errEvery are a checked query handed to the runner of the
// other kind.
var (
	errNotEvery = fmt.Errorf("answer a query over open_findings as one over time")
	errEvery    = fmt.Errorf("answer a query over time as one over open_findings")
)

// Store answers checked queries.
type Store struct {
	db bun.IDB
	// shared is the work the queries of one request have in common, nil
	// where each query works out its own.
	shared *Shared
}

// NewStore answers queries through db.
func NewStore(db bun.IDB) *Store { return &Store{db: db} }

// Run answers a checked query over the open findings a subject may read.
//
// One statement, three levels deep. The first groups the open findings the
// finding store hands over, already narrowed to what the subject reads, on
// their own columns: the product, the issue, the component, and each
// breakdown a finding row holds, filtered on each filter it holds, a product,
// branch or tag and variant by name. The second joins what the rest read and
// groups by the breakdowns, counting each measure. The third orders
// the groups and keeps the limit and one more, which says whether the answer
// was cut.
func (s *Store) Run(ctx context.Context, subject access.Subject, q Checked) (Table, error) {
	if len(q.measures) == 0 {
		return Table{}, fmt.Errorf("answer a query that was never checked")
	}
	if q.every != nil {
		return Table{}, errEvery
	}
	out := Table{Columns: columnsOf(q)}
	if q.opened != nil {
		return s.runOpened(ctx, subject, q)
	}
	first, ok := finding.NewStore(s.db).OpenReadable(subject)
	if !ok {
		if len(q.by) == 0 {
			out.Rows = [][]any{zeros(q)}
		}
		return out, nil
	}
	second := s.levels(q, subject, first, nil, nil)
	third := s.db.NewSelect().TableExpr(`(?) AS "answer"`, second)
	for _, f := range q.by {
		third = third.ColumnExpr(`"answer"."` + breakdownColumn(f) + `"`)
	}
	for _, m := range q.measures {
		third = third.ColumnExpr(`"answer"."` + measureColumn(m) + `"`)
	}
	third = third.OrderExpr(ordered(q.sortBy, q.sortField, q.descending))
	for _, f := range q.by {
		if breakdownColumn(f) != q.sortBy {
			third = third.OrderExpr(ordered(breakdownColumn(f), f, false))
		}
	}
	third = third.Limit(int64(q.limit) + 1)

	rows, err := third.Rows(ctx)
	if err != nil {
		return Table{}, fmt.Errorf("answer the query: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		row, err := scanRow(rows, out.Columns)
		if err != nil {
			return Table{}, err
		}
		out.Rows = append(out.Rows, row)
	}
	if err := rows.Err(); err != nil {
		return Table{}, fmt.Errorf("read the query's answer: %w", err)
	}
	if len(out.Rows) > q.limit {
		out.Rows, out.Truncated = out.Rows[:q.limit], true
	}
	if err := s.labelReleases(ctx, q, &out); err != nil {
		return Table{}, err
	}
	return out, nil
}

// labelReleases gives a release breakdown the name each tag is shown by,
// where it has one other than its own. A breakdown by release names one
// product, and its rows already passed visibility, so only tags the answer
// holds of that product are read.
func (s *Store) labelReleases(ctx context.Context, q Checked, out *Table) error {
	at := slices.IndexFunc(out.Columns, func(c Column) bool { return c.Name == fieldRelease && c.Kind != Count })
	var product string
	for _, c := range q.where {
		if c.field.Name == fieldProduct && len(c.values) == 1 && !c.exclude {
			product, _ = c.values[0].(string)
		}
	}
	if at < 0 || product == "" || len(out.Rows) == 0 {
		return nil
	}
	tags := make([]string, 0, len(out.Rows))
	for _, row := range out.Rows {
		if tag, ok := row[at].(string); ok {
			tags = append(tags, tag)
		}
	}
	var named []struct {
		Name  string `bun:"name"`
		Shown string `bun:"shown"`
	}
	if err := s.db.NewSelect().
		TableExpr(`"branch_or_tag" AS "st"`).
		Join(`JOIN "product" AS "p" ON "p"."id" = "st"."product_id"`).
		ColumnExpr(`"st"."name" AS "name"`).
		ColumnExpr(`"st"."display_name" AS "shown"`).
		Where(`"p"."name" = ?`, product).
		Where(`"st"."kind" = ?`, catalog.Tag).
		Where(`"st"."name" IN (?)`, bun.List(tags)).
		Scan(ctx, &named); err != nil {
		return fmt.Errorf("read the names releases are shown by: %w", err)
	}
	shown := map[string]string{}
	for _, each := range named {
		if each.Shown != "" && each.Shown != each.Name {
			shown[each.Name] = each.Shown
		}
	}
	if len(shown) > 0 {
		out.Columns[at].Labels = shown
	}
	return nil
}

// levels is the first two levels of a query's statement over the open
// findings first selects: the first grouped to an issue at a component in a
// product, carrying each breakdown a finding row holds and filtered on each
// filter it holds; the second joining what the rest read, grouped by the
// breakdowns and counting each measure. Over time, both also group by the
// period each finding opened in, and carry the earliest day one opened on.
//
// A trend (Checked.byIdentity) groups the first level by each component's
// identifying name in place of its row, so one package at two versions in
// one release is one issue at a component (REQ-54 and REQ-89). A field read
// from the component row is then carried from the first level, because no
// one row stands for the name.
//
// Given a cell, the second level is the first level's rows the cell counts
// instead: each one holding the cell's breakdown values, in its periods, kept
// to its count's own conditions, ungrouped.
func (s *Store) levels(q Checked, subject access.Subject, first *bun.SelectQuery,
	over *openedPeriods, cell *cellRows) *bun.SelectQuery {
	identity := q.byIdentity()
	// fromRow is a field the first level carries in a trend: one whose value
	// reads the component row.
	fromRow := func(f *Field) bool {
		if !identity {
			return false
		}
		for _, j := range f.joins {
			if j.alias == joinComponent.alias {
				return true
			}
		}
		return false
	}
	carriedOf := func(f *Field) string {
		if fromRow(f) {
			return f.value(s.db)
		}
		return f.carried
	}
	for _, f := range q.by {
		if c := carriedOf(f); c != "" {
			first = first.ColumnExpr(c + ` AS "k_` + f.Name + `"`).GroupExpr(c)
		}
	}
	for _, c := range q.where {
		switch {
		case c.field.components:
			names := make([]string, 0, len(c.values))
			for _, v := range c.values {
				names = append(names, v.(string))
			}
			condition, args := finding.OnComponentsNamed(s.db, subject, names, c.exclude)
			first = first.Where(condition, args...)
		case c.field.named != nil:
			first = first.Where(c.field.named.filter(c.exclude), bun.List(c.values))
			// A release is a tag, so leaving releases out keeps the other
			// tags, never a branch.
			if c.exclude && c.field.Name == fieldRelease {
				first = first.Where(`"st"."kind" = ?`, catalog.Tag)
			}
		case carriedOf(c.field) != "":
			first = first.Where(in(carriedOf(c.field), c.exclude), bun.List(c.values))
		}
	}
	first = first.
		ColumnExpr(`"st"."product_id" AS "product_id"`).
		ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`COUNT(*) AS "occurrences"`).
		GroupExpr(`"st"."product_id", "f"."vulnerability_id"`)
	if identity {
		key := graph.IdentifyingExpr(joinComponent.alias)
		first = first.
			Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
			ColumnExpr(key + ` AS "component_key"`).GroupExpr(key)
	} else {
		first = first.
			ColumnExpr(`"f"."component_id" AS "component_id"`).GroupExpr(`"f"."component_id"`)
	}

	// A release holds tags alone, so a breakdown by it reads no finding on a
	// branch; dropped here, a branch's findings are never grouped by name.
	for _, f := range q.by {
		if f.Name == fieldRelease {
			first = first.Where(`"st"."kind" = ?`, catalog.Tag)
		}
	}
	// A list names each row by one finding of it, and the finding orders the
	// rows: a breakdown the cell leaves out splits one issue at a component
	// into a row per value, and only a finding tells those apart.
	if cell != nil {
		first = first.ColumnExpr(`MIN("f"."id") AS "named"`)
	}
	// Over time, an issue at a component is placed at the day its earliest
	// open finding opened, its later findings with it, so a version bump is
	// no new opening (REQ-54). One opened before the window is in none.
	if over != nil {
		first = first.
			ColumnExpr(`MIN(`+over.day+`) AS "first_day"`).
			Having(`MIN(`+over.day+`) >= ?`, over.from)
	}
	second := s.db.NewSelect().TableExpr(`(?) AS "grouped"`, first)
	if over != nil && cell == nil {
		period := over.period(`"grouped"."first_day"`)
		second = second.
			ColumnExpr(period + ` AS "period"`).GroupExpr(period).
			ColumnExpr(`MIN("grouped"."first_day") AS "first_day"`)
	}
	joined := map[string]bool{}
	joinFor := func(f *Field) {
		for _, j := range f.joins {
			if !joined[j.alias] {
				joined[j.alias] = true
				second = second.Join(j.sql)
			}
		}
	}
	for _, f := range q.by {
		value := carriedValue(f.Name)(s.db)
		if !fromRow(f) {
			joinFor(f)
			value = f.value(s.db)
		}
		if cell != nil {
			if v, ok := cell.values[f.Name]; ok {
				second = second.Where(value+` = ?`, v)
			}
			continue
		}
		second = second.ColumnExpr(value + ` AS "` + breakdownColumn(f) + `"`).GroupExpr(value)
		if f.order != "" {
			second = second.ColumnExpr(f.order + ` AS "` + orderColumn(f) + `"`).GroupExpr(f.order)
		}
	}
	for _, c := range q.where {
		if c.field.carried == "" && c.field.named == nil && !c.field.components && !fromRow(c.field) {
			joinFor(c.field)
			second = second.Where(in(c.field.value(s.db), c.exclude), bun.List(c.values))
		}
	}
	if cell != nil {
		return s.cellRows(second, q, cell, over, identity, joinFor)
	}
	for _, m := range q.measures {
		if len(m.where) == 0 {
			second = second.ColumnExpr(m.count(identity, "") + ` AS "` + measureColumn(m) + `"`)
			continue
		}
		// A count's own conditions keep rows inside its aggregate; each
		// field it names is read after the first level.
		var when []string
		var args []any
		for _, c := range m.where {
			joinFor(c.field)
			when = append(when, c.field.value(s.db)+` IN (?)`)
			args = append(args, bun.List(c.values))
		}
		second = second.ColumnExpr(m.count(identity, strings.Join(when, " AND "))+` AS "`+measureColumn(m)+`"`, args...)
	}

	return second
}

// in is the condition keeping the rows whose expression holds one of a bound
// list, or leaving them out. Every field a filter reads holds a value on every
// row, an unrated issue a band and a component with no identifier none, so NOT
// IN drops no row it should keep.
func in(expr string, exclude bool) string {
	if exclude {
		return expr + ` NOT IN (?)`
	}
	return expr + ` IN (?)`
}

// columnsOf is the columns of a query's answer: each breakdown, then each
// measure.
func columnsOf(q Checked) []Column {
	columns := make([]Column, 0, len(q.by)+len(q.measures))
	for _, f := range q.by {
		columns = append(columns, Column{Name: f.Name, Kind: f.Kind, Label: f.Label, Labels: f.Labels})
	}
	for _, m := range q.measures {
		columns = append(columns, Column{Name: m.column, Kind: Count, Label: m.label()})
	}
	return columns
}

// zeros is the one row of a query with no breakdown over nothing.
func zeros(q Checked) []any {
	row := make([]any, 0, len(q.measures))
	for range q.measures {
		row = append(row, int64(0))
	}
	return row
}

// breakdownColumn and measureColumn are the names a statement gives a
// breakdown's and a measure's column. Apart, so a field and a measure sharing
// a name cannot meet.
func breakdownColumn(f *Field) string       { return "by_" + f.Name }
func measureColumn(m checkedMeasure) string { return "m_" + m.column }

// label is the words a screen heads a count's column with: its own name
// made readable where it was given one, the measure's label otherwise.
func (m checkedMeasure) label() string {
	if m.column != m.Name {
		return Readable(m.column)
	}
	return m.Label
}

// orderColumn is the name a statement gives the column a breakdown is
// ordered by, where the field names one.
func orderColumn(f *Field) string { return "o_" + f.Name }

// ordered is one ordering over a column of the answer. A field naming its
// own order, such as a release's day, orders by it, then by its value; a
// closed field by its catalog order, which is the order a chart draws it in;
// anything else by its value.
func ordered(column string, f *Field, descending bool) string {
	expr := `"answer"."` + column + `"`
	if f != nil && f.order != "" {
		direction := " ASC"
		if descending {
			direction = " DESC"
		}
		return `"answer"."` + orderColumn(f) + `"` + direction + ", " + expr + direction
	}
	if f != nil && len(f.Values) > 0 {
		var b strings.Builder
		b.WriteString("CASE " + expr)
		for i, v := range f.Values {
			fmt.Fprintf(&b, " WHEN '%s' THEN %d", v, i)
		}
		fmt.Fprintf(&b, " ELSE %d END", len(f.Values))
		expr = b.String()
	}
	if descending {
		return expr + " DESC"
	}
	return expr + " ASC"
}

// scanRow reads one row of the answer into the types its columns hold.
func scanRow(rows *sql.Rows, columns []Column) ([]any, error) {
	held := make([]any, len(columns))
	for i, c := range columns {
		switch c.Kind {
		case Text, Date:
			held[i] = new(string)
		default:
			held[i] = new(int64)
		}
	}
	if err := rows.Scan(held...); err != nil {
		return nil, fmt.Errorf("read a row of the query's answer: %w", err)
	}
	row := make([]any, len(columns))
	for i, c := range columns {
		switch c.Kind {
		case Text, Date:
			row[i] = *held[i].(*string)
		case Boolean:
			row[i] = *held[i].(*int64) != 0
		default:
			row[i] = *held[i].(*int64)
		}
	}
	return row, nil
}
