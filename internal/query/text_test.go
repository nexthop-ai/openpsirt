// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"errors"
	"math/rand/v2"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// The worked examples of the chart query design document and the published
// guide, as text and as the tree each writes.
var documented = []struct {
	text string
	tree Tree
}{
	{"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity",
		Tree{Measures: Counts("findings"), By: []string{"severity"}}},
	{`SELECT ecosystem, fix_state, COUNT(DISTINCT issue)
FROM open_findings
WHERE severity IN ('critical', 'high') AND product = 'mine' AND branch_or_tag = 'master'
GROUP BY ecosystem, fix_state
ORDER BY COUNT(DISTINCT issue) DESC
LIMIT 10`,
		Tree{
			Measures: Counts("issues"), By: []string{"ecosystem", "fix_state"},
			Where: []Condition{
				{Field: "severity", Values: []any{"critical", "high"}},
				{Field: "product", Values: []any{"mine"}},
				{Field: "branch_or_tag", Values: []any{"master"}},
			},
			Sort: &Sort{By: "issues", Descending: true}, Limit: ten(),
		}},
	{"SELECT product, COUNT(DISTINCT component) FROM open_findings WHERE exploited = TRUE GROUP BY product",
		Tree{Measures: Counts("components"), By: []string{"product"},
			Where: []Condition{{Field: "exploited", Values: []any{true}}}}},
	{`SELECT as_of, severity, fix_released, COUNT(*)
FROM backlog
WHERE product = 'mine' AND severity IN ('critical', 'high') AND dismissed = FALSE
EVERY as_of DAY SINCE DATE '2026-01-05'
GROUP BY severity, fix_released`,
		Tree{
			From: Backlog, Measures: Counts("issues_at_components"), By: []string{"severity", "fix_released"},
			Where: []Condition{
				{Field: "product", Values: []any{"mine"}},
				{Field: "severity", Values: []any{"critical", "high"}},
				{Field: "dismissed", Values: []any{false}},
			},
			Every: &Every{Column: "as_of", Unit: "day", Since: "2026-01-05"},
		}},
	{"SELECT moved_at, move, COUNT(*) FROM moves WHERE product = 'mine' EVERY moved_at WEEK LAST 12 WEEKS GROUP BY move",
		Tree{
			From: Moves, Measures: Counts("moves"), By: []string{"move"},
			Where: []Condition{{Field: "product", Values: []any{"mine"}}},
			Every: &Every{Column: "moved_at", Unit: "week", Last: twelve()},
		}},
	{"SELECT built_at, severity, COUNT(*) FROM backlog WHERE product = 'mine' EVERY built_at WEEK GROUP BY severity",
		Tree{
			From: Backlog, Measures: Counts("issues_at_components"), By: []string{"severity"},
			Where: []Condition{{Field: "product", Values: []any{"mine"}}},
			Every: &Every{Column: "built_at", Unit: "week"},
		}},
	{"SELECT release, COUNT(*) FROM open_findings WHERE product = 'mine' GROUP BY release ORDER BY release DESC LIMIT 12",
		Tree{
			Measures: Counts("findings"), By: []string{"release"},
			Where: []Condition{{Field: "product", Values: []any{"mine"}}},
			Sort:  &Sort{By: "release", Descending: true}, Limit: twelve(),
		}},
	{"SELECT opened_at, severity, COUNT(*) FROM open_findings EVERY opened_at WEEK LAST 12 WEEKS GROUP BY severity",
		Tree{
			Measures: Counts("findings"), By: []string{"severity"},
			Every: &Every{Column: "opened_at", Unit: "week", Last: twelve()},
		}},
}

func twelve() *int {
	n := 12
	return &n
}

func ten() *int {
	n := 10
	return &n
}

func TestTheDocumentedTextWritesTheDocumentedTree(t *testing.T) {
	for _, c := range documented {
		got, err := Parse(c.text)
		if err != nil {
			t.Errorf("%s was refused: %v", c.text, err)
			continue
		}
		if !reflect.DeepEqual(got, c.tree) {
			t.Errorf("%s wrote %+v, want %+v", c.text, got, c.tree)
		}
		if _, err := Check(Shipped(), got, Limits{Groups: 500, FilterValues: 50, Breakdowns: 3}); err != nil {
			t.Errorf("%s does not check: %v", c.text, err)
		}
	}
}

// Every rule of the grammar, each with the tree it writes.
func TestEachGrammarRuleWritesItsTree(t *testing.T) {
	one, twelve := 1, 12
	for text, want := range map[string]Tree{
		// Aggregates, each mapped to its measure, in the order written.
		"SELECT COUNT(*) FROM open_findings": {Measures: Counts("findings")},
		"SELECT COUNT(DISTINCT issue), COUNT(DISTINCT component), COUNT(*) FROM open_findings": {
			Measures: Counts("issues", "components", "findings")},
		"SELECT COUNT(DISTINCT product, issue, component) FROM open_findings": {
			Measures: Counts("issues_at_components")},
		"SELECT COUNT(DISTINCT component, product, issue) FROM open_findings": {
			Measures: Counts("issues_at_components")},
		// Grouped columns in SELECT order, whatever GROUP BY's order.
		"SELECT fix_state, severity, COUNT(*) FROM open_findings GROUP BY severity, fix_state": {
			Measures: Counts("findings"), By: []string{"fix_state", "severity"}},
		// = and IN both write values; TRUE and FALSE are booleans.
		"SELECT COUNT(*) FROM open_findings WHERE held = FALSE AND exploited IN (TRUE, FALSE) AND severity IN ('low')": {
			Measures: Counts("findings"), Where: []Condition{
				{Field: "held", Values: []any{false}},
				{Field: "exploited", Values: []any{true, false}},
				{Field: "severity", Values: []any{"low"}}}},
		// NOT IN writes the values left out, one or several, in WHERE and in
		// a count's own FILTER.
		"SELECT COUNT(*) FROM open_findings WHERE component NOT IN ('linux') AND severity not in ('low', 'medium')": {
			Measures: Counts("findings"), Where: []Condition{
				{Field: "component", Values: []any{"linux"}, Exclude: true},
				{Field: "severity", Values: []any{"low", "medium"}, Exclude: true}}},
		"SELECT COUNT(*) FILTER (WHERE severity NOT IN ('low')) AS worse FROM open_findings": {
			Measures: []MeasureAsked{{Name: "findings", As: "worse", Where: []Condition{
				{Field: "severity", Values: []any{"low"}, Exclude: true}}}}},
		// A doubled quote is one quote; anything else inside a string is kept.
		"SELECT COUNT(*) FROM open_findings WHERE product = 'it''s -- not /* a */ comment; \"x\"'": {
			Measures: Counts("findings"), Where: []Condition{
				{Field: "product", Values: []any{`it's -- not /* a */ comment; "x"`}}}},
		"SELECT COUNT(*) FROM open_findings WHERE product IN ('', '''', 'ünïcödé 製品')": {
			Measures: Counts("findings"), Where: []Condition{
				{Field: "product", Values: []any{"", "'", "ünïcödé 製品"}}}},
		// ORDER BY a column or an aggregate, ascending unless DESC.
		"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity ORDER BY severity": {
			Measures: Counts("findings"), By: []string{"severity"}, Sort: &Sort{By: "severity"}},
		"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity ORDER BY severity ASC": {
			Measures: Counts("findings"), By: []string{"severity"}, Sort: &Sort{By: "severity"}},
		"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity ORDER BY COUNT(*) DESC": {
			Measures: Counts("findings"), By: []string{"severity"}, Sort: &Sort{By: "findings", Descending: true}},
		"SELECT COUNT(*) FROM open_findings ORDER BY COUNT(DISTINCT product, component, issue)": {
			Measures: Counts("findings"), Sort: &Sort{By: "issues_at_components"}},
		"SELECT COUNT(*) FROM open_findings LIMIT 1":    {Measures: Counts("findings"), Limit: &one},
		"SELECT COUNT(*) FROM open_findings LIMIT 0001": {Measures: Counts("findings"), Limit: &one},
		// One closing semicolon, and whitespace anywhere between tokens.
		"SELECT COUNT(*) FROM open_findings;":                 {Measures: Counts("findings")},
		"\t\r\n SELECT\fCOUNT ( * )\vFROM open_findings ; \n": {Measures: Counts("findings")},
		// Keywords and names regardless of capitals, names folded to lower
		// case, values as written.
		"select Severity, count(distinct ISSUE) from Open_Findings where PRODUCT in ('Mine') group by SEVERITY order by severity desc limit 1": {
			Measures: Counts("issues"), By: []string{"severity"},
			Where: []Condition{{Field: "product", Values: []any{"Mine"}}},
			Sort:  &Sort{By: "severity", Descending: true}, Limit: &one},
		// A duplicated GROUP BY column groups as one, as in SQL.
		"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity, severity": {
			Measures: Counts("findings"), By: []string{"severity"}},
		// EVERY's column is grouped on without GROUP BY, selected or not, and
		// COUNT(*) counts the table's own rows.
		"SELECT COUNT(*) FROM backlog EVERY as_of DAY": {
			From: Backlog, Measures: Counts("issues_at_components"), Every: &Every{Column: "as_of", Unit: "day"}},
		"SELECT as_of, COUNT(*) FROM backlog EVERY as_of week last 1 week GROUP BY as_of": {
			From: Backlog, Measures: Counts("issues_at_components"),
			Every: &Every{Column: "as_of", Unit: "week", Last: &one}},
		"SELECT move, COUNT(*) FROM moves EVERY moved_at DAY LAST 1 DAYS GROUP BY move ORDER BY COUNT(*)": {
			From: Moves, Measures: Counts("moves"), By: []string{"move"}, Sort: &Sort{By: "moves"},
			Every: &Every{Column: "moved_at", Unit: "day", Last: &one}},
		"SELECT as_of, tier, COUNT(*) FROM code_findings EVERY as_of WEEK LAST 1 WEEK GROUP BY tier": {
			From: CodeFindings, Measures: Counts("code_findings"), By: []string{"tier"},
			Every: &Every{Column: "as_of", Unit: "week", Last: &one}},
		"SELECT moved_at, move, COUNT(*) FROM code_moves EVERY moved_at WEEK LAST 12 WEEKS GROUP BY move": {
			From: CodeMoves, Measures: Counts("code_moves"), By: []string{"move"},
			Every: &Every{Column: "moved_at", Unit: "week", Last: &twelve}},
		"SELECT as_of, COUNT(*) FROM backlog EVERY as_of MONTH LAST 12 MONTHS": {
			From: Backlog, Measures: Counts("issues_at_components"),
			Every: &Every{Column: "as_of", Unit: "month", Last: &twelve}},
		"SELECT COUNT(*) FROM open_findings EVERY opened_at month last 1 month": {
			Measures: Counts("findings"), Every: &Every{Column: "opened_at", Unit: "month", Last: &one}},
		"SELECT COUNT(*) FROM moves EVERY moved_at MONTH SINCE DATE '2026-01-15'": {
			From: Moves, Measures: Counts("moves"), Every: &Every{Column: "moved_at", Unit: "month", Since: "2026-01-15"}},
		// Names the catalog does not hold are written into the tree, for the
		// checker to refuse.
		"SELECT colour, COUNT(*) FROM open_findings WHERE shape = 'x' GROUP BY colour": {
			Measures: Counts("findings"), By: []string{"colour"},
			Where: []Condition{{Field: "shape", Values: []any{"x"}}}},
	} {
		got, err := Parse(text)
		if err != nil {
			t.Errorf("%q was refused: %v", text, err)
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q wrote %+v, want %+v", text, got, want)
		}
	}
}

// refused parses text and answers where and why it was refused, failing a
// test where it was not refused as a syntax error.
func refused(t *testing.T, text string) *SyntaxError {
	t.Helper()
	_, err := Parse(text)
	var syntax *SyntaxError
	if !errors.As(err, &syntax) {
		t.Errorf("%q answered %v, not a syntax error", text, err)
		return &SyntaxError{}
	}
	if !refusal.In(err) {
		t.Errorf("%q was refused in words a caller may not read", text)
	}
	return syntax
}

// Every SQL construct the grammar does not offer is refused by name, at the
// character it starts, never accepted with another meaning or ignored.
func TestEverySQLConstructNotOfferedIsRefusedByName(t *testing.T) {
	const s = "SELECT COUNT(*) FROM open_findings "
	const grouped = "SELECT severity, COUNT(*) FROM open_findings "
	for _, c := range []struct {
		text string
		at   int
		says string
	}{
		{s + "WHERE severity = 'high' OR exploited = TRUE", 60, "OR is not offered"},
		{s + "WHERE NOT exploited = TRUE", 42, "NOT is offered only as NOT IN after a column"},
		{s + "WHERE severity NOT = 'high'", 51, "NOT is offered only as NOT IN"},
		{s + "WHERE severity NOT LIKE 'h%'", 51, "NOT is offered only as NOT IN"},
		{s + "WHERE severity <> 'high'", 51, "the comparison <> is not offered: leave values out with NOT IN"},
		{s + "WHERE severity != 'high'", 51, "the comparison != is not offered"},
		{s + "WHERE severity < 'high'", 51, "the comparison < is not offered"},
		{s + "WHERE severity >= 'high'", 51, "the comparison >= is not offered"},
		{s + "WHERE severity LIKE 'h%'", 51, "LIKE is not offered"},
		{s + "WHERE severity BETWEEN 'a' AND 'b'", 51, "BETWEEN is not offered"},
		{s + "WHERE severity IS NULL", 51, "IS is not offered"},
		{s + "WHERE severity = NULL", 53, "NULL is not offered"},
		{s + "JOIN other_table ON TRUE", 36, "JOIN is not offered"},
		{s + "LEFT JOIN other_table ON TRUE", 36, "LEFT is not offered"},
		{"SELECT COUNT(*) FROM open_findings, other_table", 35, "a second table is not offered"},
		{"SELECT COUNT(*) FROM other_table", 22, "expected open_findings, backlog, moves, code_findings, code_moves or code_releases, found other_table"},
		{"SELECT COUNT(*) FROM (SELECT COUNT(*) FROM open_findings)", 22, "a subquery is not offered"},
		{s + "WHERE product IN (SELECT product FROM open_findings)", 54, "a subquery is not offered"},
		{"WITH x AS (SELECT 1) " + s, 1, "WITH is not offered"},
		{s + "UNION " + s, 36, "UNION is not offered"},
		{s + "INTERSECT " + s, 36, "INTERSECT is not offered"},
		{s + "EXCEPT " + s, 36, "EXCEPT is not offered"},
		{grouped + "GROUP BY severity HAVING COUNT(*) > 5", 64, "HAVING is not offered"},
		{s + "LIMIT 5 OFFSET 5", 44, "OFFSET is not offered"},
		{s + "LIMIT 5, 5", 43, "LIMIT with an offset is not offered"},
		{grouped + "GROUP BY severity ORDER BY severity NULLS FIRST", 82, "NULLS is not offered"},
		{"SELECT DISTINCT severity, COUNT(*) FROM open_findings", 8, "DISTINCT outside COUNT is not offered"},
		{"SELECT * FROM open_findings", 8, "SELECT * is not offered"},
		{"SELECT COUNT(*), * FROM open_findings", 18, "SELECT * is not offered"},
		{"SELECT severity AS s, COUNT(*) FROM open_findings GROUP BY severity", 17, "an alias for a column is not offered: AS names a count"},
		{"SELECT COUNT(*) n FROM open_findings", 17, "a count is named with AS"},
		{"SELECT COUNT(*) FROM open_findings AS o", 36, "an alias for a table is not offered: AS names a count"},
		{"SELECT COUNT(*) FROM open_findings PROJECT x TOWARD 0", 36, "PROJECT follows EVERY"},
		{"SELECT severity s, COUNT(*) FROM open_findings", 17, "an alias for a column is not offered"},
		{s + "f", 36, "an alias for a table is not offered"},
		{"SELECT SUM(held) FROM open_findings", 8, "SUM(…) is not offered: COUNT is the one function"},
		{"SELECT COUNT(*) FROM open_findings WHERE LOWER(severity) = 'high'", 42, "LOWER(…) is not offered"},
		{"SELECT COUNT(*) + 1 FROM open_findings", 17, "an expression is not offered"},
		{"SELECT COUNT(*) * 2 FROM open_findings", 17, `expected "," or FROM, found "*"`},
		{"SELECT COUNT(*) || 'x' FROM open_findings", 17, "an expression is not offered"},
		{s + "WHERE severity = 'a' || 'b'", 57, "an expression is not offered"},
		{"SELECT CASE WHEN TRUE THEN 1 END, COUNT(*) FROM open_findings", 8, "CASE is not offered"},
		{grouped + "GROUP BY severity ORDER BY severity, product", 81, "a second ORDER BY key is not offered"},
		{grouped + "GROUP BY 1", 55, "a column named by its position is not offered"},
		{grouped + "GROUP BY severity ORDER BY 2", 73, "a column named by its position is not offered"},
		{`SELECT "severity", COUNT(*) FROM open_findings`, 8, "a double-quoted identifier is not offered"},
		{"SELECT `severity`, COUNT(*) FROM open_findings", 8, "a quoted identifier is not offered"},
		{"SELECT [severity], COUNT(*) FROM open_findings", 8, "a quoted identifier is not offered"},
		{s + "-- a comment", 36, "a comment is not offered"},
		{s + "/* a comment */", 36, "a comment is not offered"},
		{s + "# a comment", 36, "a comment is not offered"},
		{s + "; " + s, 38, "a second statement is not offered"},
		{s + "; DROP TABLE finding", 38, "a second statement is not offered"},
		{s + "WHERE USER = 'x'", 42, "USER is not offered"},
		{s + "WHERE severity = CURRENT_USER", 53, "CURRENT_USER is not offered"},
		{"SELECT CURRENT_DATE, COUNT(*) FROM open_findings", 8, "CURRENT_DATE is not offered"},
		{"DELETE FROM other_table", 1, "DELETE is not offered: a query is one SELECT"},
		{s + "WHERE open_findings.severity = 'high'", 42, "expected a column name, found open_findings"},
		{s + "WHERE severity.x = 'high'", 50, "a qualified name is not offered"},
		{s + "WHERE severity = ?", 53, "a parameter or variable is not offered"},
		{s + "WHERE severity = $1", 53, "a parameter or variable is not offered"},
		{s + "WHERE severity = @v", 53, "a parameter or variable is not offered"},
		{s + "WHERE (severity = 'high')", 42, "parentheses around a condition are not offered"},
		{s + "WHERE severity = 'high' AND (held = TRUE)", 64, "parentheses around a condition are not offered"},
		{"SELECT COUNT(severity) FROM open_findings", 14, "expected * or DISTINCT, found severity"},
		{"SELECT COUNT(1) FROM open_findings", 14, "expected * or DISTINCT, found the number 1"},
		{"SELECT COUNT(ALL severity) FROM open_findings", 14, "ALL is not offered"},
		{"SELECT COUNT(*) OVER () FROM open_findings", 17, "OVER is not offered"},
		{"SELECT COUNT(*) WHERE severity = 'high' AS high FROM open_findings", 17,
			"expected FROM, found WHERE: the query's WHERE follows FROM, and a count's own conditions are written FILTER (WHERE …)"},
		{"SELECT COUNT(*) FILTER (severity = 'high') FROM open_findings", 25, `expected WHERE, found severity`},
		{"SELECT COUNT(*) FILTER (WHERE severity = 'high' FROM open_findings", 49, `expected AND or ")", found FROM`},
		{s + "LIMIT ALL", 42, "ALL is not offered"},
		{s + "LIMIT 1.5", 42, "a number other than a whole number is not offered"},
		{s + "LIMIT 1e3", 42, "a number other than a whole number is not offered"},
		{s + "LIMIT 0x10", 42, "a number other than a whole number is not offered"},
		{s + "LIMIT -1", 42, "an expression is not offered"},
	} {
		got := refused(t, c.text)
		if got.Position != c.at || !strings.Contains(got.Reason, c.says) {
			t.Errorf("%q was refused at %d saying %q, want %d saying %q", c.text, got.Position, got.Reason, c.at, c.says)
		}
	}
}

// What the grammar expects is named, at the character a token was not what
// it expected, and a rule joining two clauses names the column breaking it.
func TestATokenNotExpectedIsRefusedWithWhatWasExpected(t *testing.T) {
	for _, c := range []struct {
		text string
		at   int
		says string
	}{
		{"", 1, "expected SELECT, found the end of the query"},
		{"   ", 4, "expected SELECT, found the end of the query"},
		{"SELECT", 7, "expected a column name or COUNT, found the end of the query"},
		{"SELECT COUNT(*)", 16, `expected "," or FROM, found the end of the query`},
		{"SELECT COUNT(*) FROM", 21, "expected open_findings, backlog, moves, code_findings, code_moves or code_releases, found the end of the query"},
		{"SELECT COUNT(*) FROM open_findings WHERE", 41, "expected a column name, found the end of the query"},
		{"SELECT COUNT(*) FROM open_findings WHERE held", 46, "expected =, IN or NOT IN, found the end of the query"},
		{"SELECT COUNT(*) FROM open_findings WHERE held =", 48, "expected a string in single quotes, TRUE or FALSE"},
		{"SELECT COUNT(*) FROM open_findings WHERE held = 1", 49, "a number is not a value any column takes"},
		{"SELECT COUNT(*) FROM open_findings WHERE severity = high", 53, "expected a string in single quotes, TRUE or FALSE, found high"},
		{"SELECT COUNT(*) FROM open_findings WHERE held IN TRUE", 50, `expected "(", found TRUE`},
		{"SELECT COUNT(*) FROM open_findings WHERE held IN ()", 51, "expected a string in single quotes, TRUE or FALSE"},
		{"SELECT COUNT(*) FROM open_findings WHERE held IN (TRUE", 55, `expected "," or ")", found the end of the query`},
		{"SELECT COUNT(*) FROM open_findings WHERE held = TRUE AND", 57, "expected a column name"},
		{"SELECT COUNT(*) FROM open_findings WHERE held = TRUE held", 54, "expected AND, EVERY, GROUP BY, ORDER BY, LIMIT"},
		{"SELECT COUNT(*) FROM backlog EVERY", 35, "expected a time column, found the end of the query"},
		{"SELECT COUNT(*) FROM backlog EVERY as_of HOUR", 42, "expected DAY, WEEK or MONTH, found HOUR"},
		{"SELECT COUNT(*) FROM backlog EVERY as_of DAY LAST 3 WEEKS", 53, "expected DAYS, the unit EVERY divides by, found WEEKS"},
		{"SELECT COUNT(*) FROM backlog EVERY as_of MONTH LAST 3 WEEKS", 55, "expected MONTHS, the unit EVERY divides by, found WEEKS"},
		{"SELECT COUNT(*) FROM backlog EVERY as_of DAY LAST DAYS", 51, "expected a whole number of periods, found DAYS"},
		{"SELECT COUNT(*) FROM backlog EVERY as_of DAY SINCE '2026-01-05'", 52, "expected DATE and a date in single quotes"},
		{"SELECT COUNT(*) FROM backlog EVERY as_of DAY SINCE DATE 20260105", 57, "expected a date in single quotes"},
		{"SELECT COUNT(*) FROM backlog EVERY as_of DAY SINCE DATE '2026-13-05'", 57, "a date is written as '2026-03-31'"},
		{"SELECT COUNT(*) FROM backlog EVERY as_of DAY LAST 3 DAYS SINCE DATE '2026-01-05'", 58, "expected PROJECT, GROUP BY, ORDER BY, LIMIT"},
		{"SELECT COUNT(*) FROM backlog EVERY as_of DAY held", 46, "expected SINCE, LAST, PROJECT, GROUP BY"},
		{"SELECT COUNT(DISTINCT issue) FROM backlog EVERY as_of DAY", 14, "COUNT(DISTINCT …) is not offered on backlog"},
		{"SELECT COUNT(*) FROM open_findings GROUP severity", 42, "expected BY, found severity"},
		{"SELECT COUNT(*) FROM open_findings ORDER COUNT(*)", 42, "expected BY"},
		{"SELECT COUNT(*) FROM open_findings ORDER BY COUNT(*) LIMIT", 59, "expected a whole number, found the end of the query"},
		{"SELECT COUNT(*) FROM open_findings ORDER BY COUNT(*) DESC DESC", 59, `expected LIMIT, ";" or the end of the query`},
		{"SELECT COUNT(*) FROM open_findings LIMIT 5 ORDER BY COUNT(*)", 44, `expected ";" or the end of the query, found ORDER`},
		{"SELECT COUNT(*) FROM open_findings GROUP BY severity WHERE held = TRUE", 54, `expected ",", ORDER BY, LIMIT`},
		{"SELECT COUNT(*) FROM open_findings LIMIT 99999999999999999999", 42, "the limit 99999999999999999999 is past any bound"},
		{"SELECT COUNT(DISTINCT severity) FROM open_findings", 23, "COUNT(DISTINCT …) counts issue, component, or product, issue and component"},
		{"SELECT COUNT(DISTINCT issue, component) FROM open_findings", 23, "COUNT(DISTINCT …) counts issue"},
		{"SELECT COUNT(DISTINCT issue, issue) FROM open_findings", 30, "issue is counted twice"},
		{"SELECT COUNT(DISTINCT) FROM open_findings", 22, "expected issue, component or product"},
		{"SELECT COUNT(*, *) FROM open_findings", 15, `expected ")", found ","`},
		{"SELECT COUNT(*) FROM open_findings", 0, ""},
		{"SELECT severity FROM open_findings GROUP BY severity", 17, `expected "," and an aggregate, found FROM`},
		{"SELECT COUNT(*), severity FROM open_findings GROUP BY severity", 18, "a grouped column comes before the aggregates"},
		{"SELECT severity, COUNT(*) FROM open_findings", 8, "severity is selected and not grouped by"},
		{"SELECT severity, held, COUNT(*) FROM open_findings GROUP BY severity", 18, "held is selected and not grouped by"},
		{"SELECT COUNT(*) FROM open_findings GROUP BY severity", 45, "severity is grouped by and not selected"},
		{"SELECT COUNT(*) FROM open_findings ORDER BY severity", 45, "severity is not a grouped column of this query"},
		{"SELECT COUNT(*) FROM open_findings ORDER BY findings", 45, "findings is not a grouped column of this query"},
		{"SELECT open_findings, COUNT(*) FROM open_findings", 8, "expected a column name or COUNT, found open_findings"},
		{"SELECT FROM open_findings", 8, "expected a column name or COUNT, found FROM"},
	} {
		if c.says == "" {
			if _, err := Parse(c.text); err != nil {
				t.Errorf("%q was refused: %v", c.text, err)
			}
			continue
		}
		got := refused(t, c.text)
		if got.Position != c.at || !strings.Contains(got.Reason, c.says) {
			t.Errorf("%q was refused at %d saying %q, want %d saying %q", c.text, got.Position, got.Reason, c.at, c.says)
		}
	}
}

// Text written to break a parser is refused at a character it names, or
// read as the grammar says, and never takes longer than its length.
func TestHostileTextIsRefusedWhereItBreaksTheGrammar(t *testing.T) {
	const s = "SELECT COUNT(*) FROM open_findings "
	for _, c := range []struct {
		name string
		text string
		at   int
		says string
	}{
		{"a string left open", s + "WHERE product = 'mine", 52, "the string opened here is not closed"},
		{"a string closed by its escape", s + "WHERE product = 'mine''", 52, "the string opened here is not closed"},
		{"a backslash before the closing quote", s + `WHERE product = 'mine\' AND held = TRUE`, 0, ""},
		{"a space at the start of a value", s + "WHERE product = ' mine'", 52, "a value with a space at either end"},
		{"a space at the end of a value", s + "WHERE product = 'mine '", 52, "a value with a space at either end"},
		{"a no-break space at the end of a value", s + "WHERE product = 'mine\u00a0'", 52, "a value with a space at either end"},
		{"deep parentheses", s + "WHERE " + strings.Repeat("(", 4000), 42, "parentheses around a condition"},
		{"deep parentheses in COUNT", "SELECT COUNT(" + strings.Repeat("(", 4000), 14, "expected * or DISTINCT"},
		{"a NUL between tokens", "SELECT\x00COUNT(*) FROM open_findings", 7, "the character U+0000 is not part of the syntax"},
		{"a NUL inside a value", s + "WHERE product = 'a\x00b'", 0, ""},
		{"a byte that is not UTF-8", s + "WHERE product = 'mine'\xff", 58, "the text is not UTF-8"},
		{"a byte that is not UTF-8 inside a value", s + "WHERE product = 'mi\xffne'", 55, "the text is not UTF-8"},
		{"a letter outside ASCII in a name", "SELECT sévérité, COUNT(*) FROM open_findings", 9, "names are ASCII letters"},
		{"a zero-width space", "SELECT\u200bCOUNT(*) FROM open_findings", 7, "U+200B"},
		{"a right-to-left override", "SELECT COUNT(*)\u202e FROM open_findings", 16, "U+202E"},
		{"a name beginning with an underscore", "SELECT _x, COUNT(*) FROM open_findings", 8, "a name begins with a letter"},
		{"positions counted past a doubled quote", s + "WHERE product = 'it''s' AND <", 64, "the comparison <"},
		{"positions counted in characters", s + "WHERE product = '製品' AND <", 61, "the comparison <"},
	} {
		if c.says == "" {
			if _, err := Parse(c.text); err != nil {
				t.Errorf("%s was refused: %v", c.name, err)
			}
			continue
		}
		got := refused(t, c.text)
		if got.Position != c.at || !strings.Contains(got.Reason, c.says) {
			t.Errorf("%s was refused at %d saying %q, want %d saying %q", c.name, got.Position, got.Reason, c.at, c.says)
		}
	}

	// Text past the bound is refused before it is read.
	long := s + "WHERE product = '" + strings.Repeat("é", TextLength) + "'"
	_, err := Parse(long)
	if err == nil || !refusal.In(err) || !strings.Contains(err.Error(), "past the bound of 4096") {
		t.Errorf("text past the bound answered %v", err)
	}
	var syntax *SyntaxError
	if errors.As(err, &syntax) {
		t.Errorf("text past the bound was read: %v", err)
	}
	// Exactly the bound is read.
	exact := s + "WHERE product = '" + strings.Repeat("é", TextLength-len(s)-len("WHERE product = ''")) + "'"
	if n := utf8.RuneCountInString(exact); n != TextLength {
		t.Fatalf("the text at the bound is %d characters", n)
	}
	if _, err := Parse(exact); err != nil {
		t.Errorf("text at the bound was refused: %v", err)
	}
}

// render writes a tree as the text that writes it, for holding Parse to
// writing back what it read.
func render(t Tree) string {
	aggregates := map[string]string{
		"findings": "COUNT(*)", "issues": "COUNT(DISTINCT issue)", "components": "COUNT(DISTINCT component)",
		"issues_at_components": "COUNT(DISTINCT product, issue, component)",
	}
	from := OpenFindings
	if t.From != "" {
		from = t.From
		aggregates = map[string]string{measureIssuesAtComponents: "COUNT(*)", measureMoves: "COUNT(*)"}
	}
	literal := func(v any) string {
		switch v := v.(type) {
		case bool:
			if v {
				return "TRUE"
			}
			return "FALSE"
		case string:
			return "'" + strings.ReplaceAll(v, "'", "''") + "'"
		}
		return "?"
	}
	conditions := func(where []Condition) string {
		var b strings.Builder
		for i, c := range where {
			if i == 0 {
				b.WriteString(" WHERE ")
			} else {
				b.WriteString(" AND ")
			}
			values := make([]string, 0, len(c.Values))
			for _, v := range c.Values {
				values = append(values, literal(v))
			}
			b.WriteString(c.Field + " IN (" + strings.Join(values, ", ") + ")")
		}
		return b.String()
	}
	var b strings.Builder
	b.WriteString("SELECT ")
	var columns []string
	columns = append(columns, t.By...)
	for _, m := range t.Measures {
		column := aggregates[m.Name]
		if len(m.Where) > 0 {
			column += " FILTER (" + strings.TrimPrefix(conditions(m.Where), " ") + ")"
		}
		if m.As != "" {
			column += " AS " + m.As
		}
		columns = append(columns, column)
	}
	b.WriteString(strings.Join(columns, ", ") + " FROM " + from)
	b.WriteString(conditions(t.Where))
	if e := t.Every; e != nil {
		b.WriteString(" EVERY " + e.Column + " " + strings.ToUpper(e.Unit))
		switch {
		case e.Since != "":
			b.WriteString(" SINCE DATE '" + e.Since + "'")
		case e.Last != nil:
			b.WriteString(" LAST " + strconv.Itoa(*e.Last) + " " + strings.ToUpper(e.Unit) + "S")
		}
	}
	if p := t.Project; p != nil {
		var toward []string
		for _, target := range p.Toward {
			if target.Count != nil {
				toward = append(toward, strconv.Itoa(*target.Count))
			} else {
				toward = append(toward, target.Measure)
			}
		}
		b.WriteString(" PROJECT " + p.Measure + " TOWARD " + strings.Join(toward, ", "))
		if p.Pace != nil {
			b.WriteString(" PACE LAST " + strconv.Itoa(p.Pace.Last) + " " + strings.ToUpper(p.Pace.Unit) + "S")
		}
		if p.As != "" {
			b.WriteString(" AS " + p.As)
		}
	}
	if len(t.By) > 0 {
		b.WriteString(" GROUP BY " + strings.Join(t.By, ", "))
	}
	if t.Sort != nil {
		key := t.Sort.By
		if a, ok := aggregates[key]; ok {
			key = a
		}
		b.WriteString(" ORDER BY " + key)
		if t.Sort.Descending {
			b.WriteString(" DESC")
		}
	}
	if t.Limit != nil {
		b.WriteString(" LIMIT " + strconv.Itoa(*t.Limit))
	}
	return b.String()
}

// parsedWell holds what any text Parse reads or refuses must satisfy: a
// refusal names a character within the text or just past it, and text read
// writes a tree with a measure and lower-case names that its rendering
// reads back as.
func parsedWell(t *testing.T, text string) {
	t.Helper()
	tree, err := Parse(text)
	if err != nil {
		if !refusal.In(err) {
			t.Fatalf("%q was refused in words a caller may not read: %v", text, err)
		}
		var syntax *SyntaxError
		if errors.As(err, &syntax) && (syntax.Position < 1 || syntax.Position > utf8.RuneCountInString(text)+1) {
			t.Fatalf("%q was refused at %d, outside its %d characters", text, syntax.Position, utf8.RuneCountInString(text))
		}
		return
	}
	if len(tree.Measures) == 0 {
		t.Fatalf("%q wrote a tree with no measure", text)
	}
	names := append([]string{}, tree.By...)
	for _, m := range tree.Measures {
		names = append(names, m.Name, m.As)
	}
	for _, n := range names {
		if n != strings.ToLower(n) {
			t.Fatalf("%q wrote the name %q", text, n)
		}
	}
	again, err := Parse(render(tree))
	if err != nil || !reflect.DeepEqual(again, tree) {
		t.Fatalf("%q wrote %+v, and its rendering %q read back as %+v, %v", text, tree, render(tree), again, err)
	}
}

func FuzzParse(f *testing.F) {
	for _, c := range documented {
		f.Add(c.text)
	}
	f.Add("SELECT COUNT(*) FROM open_findings WHERE product = 'it''s' AND held IN (TRUE, FALSE) LIMIT 5;")
	f.Add("SELECT COUNT(DISTINCT product, issue, component) FROM open_findings ORDER BY COUNT(*) ASC")
	f.Add("SELECT severity, COUNT(*) FROM open_findings WHERE severity = 'high' OR held = TRUE GROUP BY severity")
	f.Fuzz(parsedWell)
}

// A short fuzzing run in every test pass: the documented text mutated at
// random, a character inserted, deleted or replaced at a time, each held to
// what FuzzParse holds.
func TestMutatedTextIsReadOrRefusedWell(t *testing.T) {
	pieces := []string{"SELECT", "COUNT", "(", ")", "*", ",", "=", "'", "''", ";", " ", "IN", "AND", "OR",
		"DISTINCT", "issue", "product", "GROUP BY", "ORDER BY", "DESC", "LIMIT", "1", "TRUE", "--", "\x00", "é", "\xff"}
	random := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: reproducible test input, not a secret
	examined := 0
	for _, c := range documented {
		text := c.text
		for range 2000 {
			at := 0
			if len(text) > 0 {
				at = random.IntN(len(text))
			}
			switch random.IntN(3) {
			case 0:
				text = text[:at] + pieces[random.IntN(len(pieces))] + text[at:]
			case 1:
				if len(text) > 0 {
					text = text[:at] + text[at+1:]
				}
			default:
				if len(text) > 0 {
					text = text[:at] + pieces[random.IntN(len(pieces))] + text[at+1:]
				}
			}
			if len(text) > 2*TextLength {
				text = c.text
			}
			parsedWell(t, text)
			examined++
		}
	}
	if examined == 0 {
		t.Fatal("no text was examined, so this checked nothing")
	}
}
