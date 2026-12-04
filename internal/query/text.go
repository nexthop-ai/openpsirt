// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// TextLength is the most characters a query's text holds, the length a file
// link carries a query in.
const TextLength = 4096

// SyntaxError is text the grammar refuses: the character it was refused at,
// counted from one, and why.
type SyntaxError struct {
	Position int
	Reason   string
}

// Error is the refusal as a caller reads it.
func (e *SyntaxError) Error() string {
	return fmt.Sprintf("at character %d: %s", e.Position, e.Reason)
}

// Refused marks the error as a sentence for the caller.
func (e *SyntaxError) Refused() {}

// Parse reads a query written as text into the tree it writes, refusing
// anything outside the grammar before any name in it is looked up. The tree
// is checked by Check like any other.
//
// The text is a strict subset of SQL over one table, open_findings, backlog
// or moves, and one clause of this product's own, EVERY: every SQL keyword
// does what it does in SQL, and every construct SQL offers beyond the grammar
// is refused by name. Nothing nests, so reading it is one pass over its
// tokens.
func Parse(text string) (Tree, error) {
	if n := utf8.RuneCountInString(text); n > TextLength {
		return Tree{}, refusal.Errorf("it is %d characters, past the bound of %d: send fewer filter values",
			n, TextLength)
	}
	p := parser{tokens: lex(text)}
	return p.query()
}

type tokenKind int

const (
	tokenEnd tokenKind = iota
	tokenWord
	tokenString
	tokenInteger
	tokenMark
	// tokenRefused is where the text stops being tokens: what follows is a
	// character the grammar has no use for, refused when the parser reaches
	// it, so a construct refused earlier in the text is named first.
	tokenRefused
)

// token is one piece of the text: its kind, the character it starts at, and
// what it holds: a word or a number as written, a string's value, or a
// punctuation mark. A word is also held in capitals, the form keywords
// compare in, and a refused token holds why.
type token struct {
	kind    tokenKind
	pos     int
	text    string
	word    string
	refused *SyntaxError
}

// marks is every punctuation mark the grammar uses.
const marks = "(),*=;"

// lex splits text into tokens. At a character the grammar has no use for it
// stops, with a last token naming the construct it starts where SQL gives it
// one.
func lex(text string) []token {
	var out []token
	pos := 0
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		here := pos + 1
		switch {
		case r == utf8.RuneError && size == 1:
			return append(out, stopAt(&SyntaxError{here, "the text is not UTF-8"}))
		case isSpace(r):
			i += size
			pos++
		case isLetter(r):
			j := i
			for j < len(text) && isWordByte(text[j]) {
				j++
			}
			out = append(out, token{kind: tokenWord, pos: here, text: text[i:j], word: strings.ToUpper(text[i:j])})
			pos += j - i
			i = j
		case isDigit(r):
			j := i
			for j < len(text) && isDigit(rune(text[j])) {
				j++
			}
			if j < len(text) && (isWordByte(text[j]) || text[j] == '.') {
				return append(out, stopAt(&SyntaxError{here, "a number other than a whole number is not offered"}))
			}
			out = append(out, token{kind: tokenInteger, pos: here, text: text[i:j]})
			pos += j - i
			i = j
		case r == '\'':
			value, chars, bytes, err := quoted(text[i:], here)
			if err != nil {
				return append(out, stopAt(err))
			}
			out = append(out, token{kind: tokenString, pos: here, text: value})
			pos += chars
			i += bytes
		case strings.ContainsRune(marks, r):
			out = append(out, token{kind: tokenMark, pos: here, text: string(r)})
			i += size
			pos++
		default:
			return append(out, stopAt(&SyntaxError{here, unexpected(text[i:], r)}))
		}
	}
	return append(out, token{kind: tokenEnd, pos: pos + 1})
}

// stopAt is the token text stops at.
func stopAt(err *SyntaxError) token {
	return token{kind: tokenRefused, pos: err.Position, refused: err}
}

// quoted reads the string literal text opens with: its value, with each
// doubled quote read as one, and its length in characters and in bytes,
// closing quote included. A string left
// open is refused at its opening quote, and one with a space at either end
// is refused, since the tree trims values and SQL compares them as written.
func quoted(text string, at int) (string, int, int, *SyntaxError) {
	var b strings.Builder
	length := 1
	for j := 1; j < len(text); {
		r, size := utf8.DecodeRuneInString(text[j:])
		if r == utf8.RuneError && size == 1 {
			return "", 0, 0, &SyntaxError{at + length, "the text is not UTF-8"}
		}
		if r == '\'' {
			if j+1 < len(text) && text[j+1] == '\'' {
				b.WriteByte('\'')
				j += 2
				length += 2
				continue
			}
			value := b.String()
			first, _ := utf8.DecodeRuneInString(value)
			last, _ := utf8.DecodeLastRuneInString(value)
			if value != "" && (unicode.IsSpace(first) || unicode.IsSpace(last)) {
				return "", 0, 0, &SyntaxError{at, "a value with a space at either end is not offered: " +
					"values are compared trimmed, so write it without the space"}
			}
			return value, length + 1, j + 1, nil
		}
		b.WriteString(text[j : j+size])
		j += size
		length++
	}
	return "", 0, 0, &SyntaxError{at, "the string opened here is not closed: end it with a single quote, " +
		"and write a quote inside it as two"}
}

// unexpected names what a character the grammar has no use for starts.
func unexpected(rest string, r rune) string {
	switch {
	case strings.HasPrefix(rest, "--"), strings.HasPrefix(rest, "/*"), r == '#':
		return "a comment is not offered"
	case r == '"':
		return "a double-quoted identifier is not offered: write the name bare"
	case r == '`', r == '[':
		return "a quoted identifier is not offered: write the name bare"
	case strings.HasPrefix(rest, "<>"), strings.HasPrefix(rest, "!="),
		strings.HasPrefix(rest, "<="), strings.HasPrefix(rest, ">="):
		if strings.HasPrefix(rest, "<>") || strings.HasPrefix(rest, "!=") {
			return "the comparison " + rest[:2] + " is not offered: leave values out with NOT IN (…)"
		}
		return "the comparison " + rest[:2] + " is not offered: compare a column with = or IN"
	case r == '<', r == '>':
		return "the comparison " + string(r) + " is not offered: compare a column with = or IN"
	case r == '.':
		return "a qualified name is not offered: write the column name alone"
	case strings.ContainsRune("+-/%|&^~!", r):
		return "an expression is not offered"
	case strings.ContainsRune("?$:@", r):
		return "a parameter or variable is not offered: write the value in single quotes"
	case r == '_':
		return "a name begins with a letter"
	case r < utf8.RuneSelf && unicode.IsPrint(r):
		return fmt.Sprintf("the character %q is not part of the syntax", string(r))
	case unicode.IsPrint(r):
		return fmt.Sprintf("the character %q (U+%04X) is not part of the syntax: names are ASCII letters, digits and underscores",
			string(r), r)
	}
	return fmt.Sprintf("the character U+%04X is not part of the syntax", r)
}

// isSpace is whitespace between tokens: the ASCII spaces SQL separates
// tokens with.
func isSpace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\f' || r == '\v'
}

func isLetter(r rune) bool { return r < utf8.RuneSelf && (r|0x20) >= 'a' && (r|0x20) <= 'z' }

func isDigit(r rune) bool { return r >= '0' && r <= '9' }

func isWordByte(b byte) bool { return isLetter(rune(b)) || isDigit(rune(b)) || b == '_' }

// keywords is every word the grammar uses. None is a name.
var keywords = map[string]bool{
	"SELECT": true, "FROM": true, "WHERE": true, "AND": true, "GROUP": true, "BY": true, "ORDER": true,
	"ASC": true, "DESC": true, "LIMIT": true, "COUNT": true, "DISTINCT": true, "IN": true,
	"TRUE": true, "FALSE": true,
	// EVERY and the words of its clause are this product's own; SQL has no
	// equivalent.
	"EVERY": true, "SINCE": true, "LAST": true, "DATE": true,
	"DAY": true, "DAYS": true, "WEEK": true, "WEEKS": true, "MONTH": true, "MONTHS": true,
	// FILTER (WHERE …) holds a count's own conditions and AS names its
	// column, as in SQL; PROJECT and the words of its clause are this
	// product's own.
	"FILTER": true, "AS": true, "PROJECT": true, "TOWARD": true, "PACE": true,
}

// tables is every table a query reads FROM, in capitals, with its name.
var tables = map[string]string{
	"OPEN_FINDINGS": OpenFindings, "BACKLOG": Backlog, "MOVES": Moves, "CODE_FINDINGS": CodeFindings,
	"CODE_MOVES": CodeMoves, "CODE_RELEASES": CodeReleases,
}

// units is every unit EVERY divides by, in capitals, and LAST's plural of it.
var units = map[string]string{"DAY": "DAYS", "WEEK": "WEEKS", "MONTH": "MONTHS"}

// notOffered is every SQL word the grammar refuses, with why or what to
// write instead. None is a name, so a word SQL gives a meaning is never read
// as a column.
var notOffered = func() map[string]string {
	out := map[string]string{
		"OR":  "OR is not offered: join conditions with AND, and name several values of one column with IN",
		"NOT": "NOT is offered only as NOT IN after a column: name the values kept with = or IN, or those left out with NOT IN",
	}
	for reason, words := range map[string][]string{
		"is not offered: compare a column with = or IN": {"LIKE", "BETWEEN", "IS", "NULL", "REGEXP", "RLIKE",
			"SIMILAR", "GLOB", "MATCH", "ESCAPE", "COLLATE", "SOUNDS"},
		"is not offered: a query reads one table": {"JOIN", "INNER", "LEFT", "RIGHT", "FULL", "OUTER", "CROSS",
			"NATURAL", "ON", "USING", "LATERAL", "STRAIGHT_JOIN"},
		"is not offered: a query is one SELECT": {"WITH", "RECURSIVE", "UNION", "INTERSECT", "EXCEPT", "MINUS",
			"INSERT", "UPDATE", "DELETE", "DROP", "CREATE", "ALTER", "TRUNCATE", "GRANT", "REVOKE", "MERGE",
			"REPLACE", "CALL", "EXEC", "EXECUTE", "SET", "SHOW", "DESCRIBE", "EXPLAIN", "VALUES", "TABLE",
			"INTO", "LOCK", "FOR", "COPY", "LOAD", "HANDLER", "DO", "PREPARE", "DECLARE"},
		"is not offered": {"HAVING", "OFFSET", "NULLS", "FETCH", "WINDOW", "OVER", "PARTITION", "QUALIFY",
			"ROLLUP", "CUBE", "GROUPING", "TOP", "ROWS", "CASE", "WHEN", "THEN", "ELSE", "END", "CAST", "EXISTS",
			"ALL", "ANY", "SOME", "INTERVAL", "DIV", "MOD", "XOR", "UNKNOWN", "SAMPLE", "TABLESAMPLE"},
		"is not offered: a column is named by its catalog name": {"CURRENT_USER", "CURRENT_ROLE", "SESSION_USER",
			"SYSTEM_USER", "USER", "CURRENT_DATE", "CURRENT_TIME", "CURRENT_TIMESTAMP", "LOCALTIME",
			"LOCALTIMESTAMP", "CURRENT_CATALOG", "CURRENT_SCHEMA", "DEFAULT"},
	} {
		for _, w := range words {
			out[w] = w + " " + reason
		}
	}
	return out
}()

// parser reads tokens in order. The grammar nests nothing, so it never
// recurses and reads each token once.
type parser struct {
	tokens []token
	at     int
	// distinct is where the first COUNT(DISTINCT …) was written, nil where
	// none was.
	distinct *placed
}

func (p *parser) peek() token { return p.tokens[p.at] }

func (p *parser) isWord(w string) bool {
	t := p.peek()
	return t.kind == tokenWord && t.word == w
}

func (p *parser) isMark(m string) bool {
	t := p.peek()
	return t.kind == tokenMark && t.text == m
}

// isName is whether the next token is a word the grammar would read as a
// name: neither a keyword nor a word refused.
func (p *parser) isName() bool {
	t := p.peek()
	return t.kind == tokenWord && !keywords[t.word] && notOffered[t.word] == "" && tables[t.word] == ""
}

// fail refuses the next token, naming the construct it starts where the
// grammar refuses one, and what was expected there otherwise.
func (p *parser) fail(expected string) error {
	t := p.peek()
	if t.kind == tokenRefused {
		return t.refused
	}
	if t.kind == tokenWord {
		if reason := notOffered[t.word]; reason != "" {
			return &SyntaxError{t.pos, reason}
		}
		switch t.word {
		case "DISTINCT":
			return &SyntaxError{t.pos, "DISTINCT outside COUNT is not offered"}
		case "SELECT":
			return &SyntaxError{t.pos, "a subquery is not offered"}
		}
	}
	return &SyntaxError{t.pos, "expected " + expected + ", found " + found(t)}
}

// found is a token as a refusal names it.
func found(t token) string {
	switch t.kind {
	case tokenEnd:
		return "the end of the query"
	case tokenString:
		return "a string"
	case tokenInteger:
		return "the number " + t.text
	case tokenMark:
		return `"` + t.text + `"`
	}
	return t.text
}

// placed is a name and the character it was written at.
type placed struct {
	name string
	pos  int
}

// name reads a column name, folded to lower case as an unquoted SQL
// identifier is matched. A name followed by a parenthesis is a function, and
// COUNT is the one the grammar offers.
func (p *parser) name(expected string) (placed, error) {
	if !p.isName() {
		return placed{}, p.fail(expected)
	}
	t := p.peek()
	p.at++
	if p.isMark("(") {
		return placed{}, &SyntaxError{t.pos, t.text + "(…) is not offered: COUNT is the one function"}
	}
	return placed{name: strings.ToLower(t.text), pos: t.pos}, nil
}

// countName reads the name of a count: a name, or a table's name, which is
// the name of COUNT(*) on that table where AS gives none.
func (p *parser) countName(expected string) (placed, error) {
	if t := p.peek(); t.kind == tokenWord && tables[t.word] != "" {
		p.at++
		return placed{name: strings.ToLower(t.text), pos: t.pos}, nil
	}
	return p.name(expected)
}

// noAlias refuses a name written after a column or a table, which SQL reads
// as an alias, and AS after either: AS names a count alone.
func (p *parser) noAlias(of string) error {
	if p.isName() {
		if of == "count" {
			return &SyntaxError{p.peek().pos, "a count is named with AS, such as COUNT(*) AS open"}
		}
		return &SyntaxError{p.peek().pos, "an alias for a " + of + " is not offered"}
	}
	if p.isWord("AS") {
		return &SyntaxError{p.peek().pos, "an alias for a " + of + " is not offered: AS names a count"}
	}
	return nil
}

// noPosition refuses a column named by its position, which SQL offers in
// GROUP BY and ORDER BY.
func (p *parser) noPosition() error {
	if t := p.peek(); t.kind == tokenInteger {
		return &SyntaxError{t.pos, "a column named by its position is not offered: name the column"}
	}
	return nil
}

// query reads the whole text. The rules joining SELECT and GROUP BY are held
// once the text has been read whole, so a construct refused anywhere is
// refused first.
func (p *parser) query() (Tree, error) {
	var t Tree
	if !p.isWord("SELECT") {
		return t, p.fail("SELECT")
	}
	p.at++
	selected, err := p.columns(&t)
	if err != nil {
		return t, err
	}

	if !p.isWord("FROM") {
		return t, p.fail(`"," or FROM`)
	}
	p.at++
	if p.isMark("(") {
		return t, &SyntaxError{p.peek().pos, "a subquery is not offered"}
	}
	table := tables[p.peek().word]
	if p.peek().kind != tokenWord || table == "" {
		return t, p.fail("open_findings, backlog, moves, code_findings, code_moves or code_releases")
	}
	if table != OpenFindings {
		t.From = table
	}
	p.at++
	if p.isMark(",") {
		return t, &SyntaxError{p.peek().pos, "a second table is not offered: a query reads one table"}
	}
	if err := p.noAlias("table"); err != nil {
		return t, err
	}
	next := "WHERE, EVERY, GROUP BY, ORDER BY, LIMIT, "

	if p.isWord("WHERE") {
		p.at++
		for {
			c, err := p.condition()
			if err != nil {
				return t, err
			}
			t.Where = append(t.Where, c)
			if !p.isWord("AND") {
				break
			}
			p.at++
		}
		next = "AND, EVERY, GROUP BY, ORDER BY, LIMIT, "
	}

	var every *placed
	if p.isWord("EVERY") {
		column, err := p.every(&t)
		if err != nil {
			return t, err
		}
		every = &column
		next = "SINCE, LAST, PROJECT, GROUP BY, ORDER BY, LIMIT, "
		if t.Every.Since != "" || t.Every.Last != nil {
			next = "PROJECT, GROUP BY, ORDER BY, LIMIT, "
		}
		if p.isWord("PROJECT") {
			if err := p.project(&t); err != nil {
				return t, err
			}
			next = "GROUP BY, ORDER BY, LIMIT, "
		}
	}
	if p.isWord("PROJECT") {
		return t, &SyntaxError{p.peek().pos, "PROJECT follows EVERY: a projection runs over periods"}
	}

	var grouped []placed
	if p.isWord("GROUP") {
		p.at++
		if !p.isWord("BY") {
			return t, p.fail("BY")
		}
		p.at++
		for {
			if err := p.noPosition(); err != nil {
				return t, err
			}
			n, err := p.name("a column name")
			if err != nil {
				return t, err
			}
			grouped = append(grouped, n)
			if !p.isMark(",") {
				break
			}
			p.at++
		}
		next = `",", ORDER BY, LIMIT, `
	}

	var ordered *placed
	if p.isWord("ORDER") {
		n, direction, err := p.order(&t)
		if err != nil {
			return t, err
		}
		ordered = n
		next = "ASC, DESC, LIMIT, "
		if direction {
			next = "LIMIT, "
		}
	}

	if p.isWord("LIMIT") {
		p.at++
		n := p.peek()
		if n.kind != tokenInteger {
			return t, p.fail("a whole number")
		}
		limit, err := strconv.Atoi(n.text)
		if err != nil {
			return t, &SyntaxError{n.pos, "the limit " + n.text + " is past any bound: " +
				"send a limit from 1 to the groups bound the catalog states"}
		}
		t.Limit = &limit
		p.at++
		if p.isMark(",") {
			return t, &SyntaxError{p.peek().pos, "LIMIT with an offset is not offered"}
		}
		next = ""
	}

	if p.isMark(";") {
		p.at++
		if p.peek().kind != tokenEnd {
			return t, &SyntaxError{p.peek().pos, "a second statement is not offered"}
		}
	}
	if p.peek().kind != tokenEnd {
		return t, p.fail(next + `";" or the end of the query`)
	}
	if every != nil {
		// EVERY groups by its column, so the column is selected without a
		// GROUP BY, and grouping by it as well changes nothing.
		selected = slices.DeleteFunc(selected, func(n placed) bool { return n.name == every.name })
		grouped = slices.DeleteFunc(grouped, func(n placed) bool { return n.name == every.name })
		t.By = slices.DeleteFunc(t.By, func(name string) bool { return name == every.name })
		if len(t.By) == 0 {
			t.By = nil
		}
	}
	if err := counted(&t, p.distinct); err != nil {
		return t, err
	}
	var named []string
	for _, m := range t.Measures {
		if m.As != "" {
			named = append(named, m.As)
		}
	}
	return t, grouping(selected, grouped, ordered, named)
}

// project reads PROJECT: the count projected, TOWARD one or more targets,
// each a count's name or a whole number, then PACE LAST a number of days or
// weeks, and AS the line's name, both optional.
func (p *parser) project(t *Tree) error {
	p.at++
	n, err := p.countName("the name of a count")
	if err != nil {
		return err
	}
	t.Project = &Project{Measure: n.name}
	if !p.isWord("TOWARD") {
		return p.fail("TOWARD")
	}
	p.at++
	for {
		switch target := p.peek(); target.kind {
		case tokenInteger:
			count, err := strconv.Atoi(target.text)
			if err != nil {
				return &SyntaxError{target.pos, "the number " + target.text + " is past any count"}
			}
			t.Project.Toward = append(t.Project.Toward, Target{Count: &count})
			p.at++
		default:
			named, err := p.countName("the name of a count, or a whole number")
			if err != nil {
				return err
			}
			t.Project.Toward = append(t.Project.Toward, Target{Measure: named.name})
		}
		if !p.isMark(",") {
			break
		}
		p.at++
	}
	if p.isWord("PACE") {
		p.at++
		if !p.isWord("LAST") {
			return p.fail("LAST")
		}
		p.at++
		count := p.peek()
		if count.kind != tokenInteger {
			return p.fail("a whole number of days or weeks")
		}
		last, err := strconv.Atoi(count.text)
		if err != nil {
			return &SyntaxError{count.pos, "the number " + count.text + " is past any bound"}
		}
		p.at++
		unit := p.peek()
		switch {
		case unit.kind == tokenWord && (unit.word == "DAY" || unit.word == "DAYS"):
			t.Project.Pace = &Pace{Last: last, Unit: UnitDay}
		case unit.kind == tokenWord && (unit.word == "WEEK" || unit.word == "WEEKS"):
			t.Project.Pace = &Pace{Last: last, Unit: UnitWeek}
		default:
			return p.fail("DAYS or WEEKS")
		}
		p.at++
	}
	if p.isWord("AS") {
		p.at++
		named, err := p.name("a name for the projected line")
		if err != nil {
			return err
		}
		t.Project.As = named.name
	}
	return nil
}

// counted names the measure COUNT(*) counts on the table read: a finding on
// open_findings, an issue at a component on backlog, a move on moves, a code
// finding on code_findings, a move of code findings on code_moves. A row of a table read over time is already one of
// what it counts, so COUNT(DISTINCT …) counts nothing those tables hold.
func counted(t *Tree, distinct *placed) error {
	var row string
	switch t.From {
	case Backlog:
		row = measureIssuesAtComponents
	case Moves:
		row = measureMoves
	case CodeFindings, CodeReleases:
		row = measureCodeFindings
	case CodeMoves:
		row = measureCodeMoves
	default:
		return nil
	}
	if distinct != nil {
		what := "one issue at a component"
		switch t.From {
		case Moves:
			what = "one move"
		case CodeFindings, CodeReleases:
			what = "one code finding"
		case CodeMoves:
			what = "one move of code findings"
		}
		return &SyntaxError{distinct.pos, "COUNT(DISTINCT …) is not offered on " + t.From +
			": a row is " + what + ", so count rows with COUNT(*)"}
	}
	for i, m := range t.Measures {
		if m.Name == measureFindings {
			t.Measures[i].Name = row
		}
	}
	if t.Sort != nil && t.Sort.By == measureFindings {
		t.Sort.By = row
	}
	return nil
}

// every reads EVERY: a time column, a unit, and SINCE a date or LAST a
// number of the unit's periods. It answers the column where it was written.
func (p *parser) every(t *Tree) (placed, error) {
	p.at++
	column, err := p.name("a time column")
	if err != nil {
		return placed{}, err
	}
	unit := p.peek()
	if unit.kind != tokenWord || units[unit.word] == "" {
		return placed{}, p.fail("DAY, WEEK or MONTH")
	}
	p.at++
	t.Every = &Every{Column: column.name, Unit: strings.ToLower(unit.word)}
	switch {
	case p.isWord("SINCE"):
		p.at++
		if !p.isWord("DATE") {
			return placed{}, p.fail("DATE and a date in single quotes, such as DATE '2026-03-31'")
		}
		p.at++
		day := p.peek()
		if day.kind != tokenString {
			return placed{}, p.fail("a date in single quotes, such as '2026-03-31'")
		}
		if _, err := time.Parse(time.DateOnly, day.text); err != nil {
			return placed{}, &SyntaxError{day.pos, "a date is written as '2026-03-31'"}
		}
		t.Every.Since = day.text
		p.at++
	case p.isWord("LAST"):
		p.at++
		n := p.peek()
		if n.kind != tokenInteger {
			return placed{}, p.fail("a whole number of periods")
		}
		last, err := strconv.Atoi(n.text)
		if err != nil {
			return placed{}, &SyntaxError{n.pos, "the number " + n.text + " is past any bound: " +
				"send a number of periods from 1 to the bound the catalog states"}
		}
		p.at++
		of := p.peek()
		if of.kind != tokenWord || (of.word != unit.word && of.word != units[unit.word]) {
			return placed{}, p.fail(units[unit.word] + ", the unit EVERY divides by")
		}
		p.at++
		t.Every.Last = &last
	}
	return column, nil
}

// grouping holds SELECT and GROUP BY to one set of columns, and ORDER BY to
// one of them. SQL refuses a column selected and not grouped by; one grouped
// by and not selected labels no group a chart draws.
func grouping(selected []placed, grouped []placed, ordered *placed, named []string) error {
	isGrouped := make(map[string]bool, len(grouped))
	for _, n := range grouped {
		isGrouped[n.name] = true
	}
	isSelected := make(map[string]bool, len(selected))
	for _, n := range selected {
		isSelected[n.name] = true
		if !isGrouped[n.name] {
			return &SyntaxError{n.pos, n.name + " is selected and not grouped by: " +
				"group by every column selected beside an aggregate"}
		}
	}
	for _, n := range grouped {
		if !isSelected[n.name] {
			return &SyntaxError{n.pos, n.name + " is grouped by and not selected: " +
				"select every column grouped by, before the aggregates"}
		}
	}
	if ordered != nil && !isSelected[ordered.name] && !slices.Contains(named, ordered.name) {
		return &SyntaxError{ordered.pos, ordered.name + " is not a grouped column of this query: " +
			"order by a column it selects, or by an aggregate"}
	}
	return nil
}

// columns reads what SELECT names: the grouped columns, then one or more
// aggregates. It writes the tree's breakdowns and measures, and answers the
// grouped columns where they were written.
func (p *parser) columns(t *Tree) ([]placed, error) {
	var selected []placed
	for {
		switch {
		case p.isWord("COUNT"):
			m, err := p.count()
			if err != nil {
				return nil, err
			}
			t.Measures = append(t.Measures, m)
			if err := p.noAlias("count"); err != nil {
				return nil, err
			}
		case p.isMark("*"):
			return nil, &SyntaxError{p.peek().pos, "SELECT * is not offered: " +
				"name the grouped columns, then COUNT(*) or COUNT(DISTINCT …)"}
		default:
			n, err := p.name("a column name or COUNT")
			if err != nil {
				return nil, err
			}
			if len(t.Measures) > 0 {
				return nil, &SyntaxError{n.pos, "a grouped column comes before the aggregates: move " +
					n.name + " before the first COUNT"}
			}
			t.By = append(t.By, n.name)
			selected = append(selected, n)
			if err := p.noAlias("column"); err != nil {
				return nil, err
			}
		}
		if !p.isMark(",") {
			break
		}
		p.at++
	}
	if len(t.Measures) == 0 && p.isWord("FROM") {
		return nil, &SyntaxError{p.peek().pos, `expected "," and an aggregate, found FROM: ` +
			"a query counts, with COUNT(*) or COUNT(DISTINCT …)"}
	}
	return selected, nil
}

// count reads one count SELECT names: its aggregate, the conditions it
// alone counts under in FILTER (WHERE …), joined by AND, and the name AS
// gives its column.
func (p *parser) count() (MeasureAsked, error) {
	name, err := p.aggregate()
	if err != nil {
		return MeasureAsked{}, err
	}
	m := MeasureAsked{Name: name}
	if p.isWord("WHERE") {
		return m, &SyntaxError{p.peek().pos, "expected FROM, found WHERE: the query's WHERE follows FROM, " +
			"and a count's own conditions are written FILTER (WHERE …)"}
	}
	if p.isWord("FILTER") {
		p.at++
		if !p.isMark("(") {
			return m, p.fail(`"("`)
		}
		p.at++
		if !p.isWord("WHERE") {
			return m, p.fail("WHERE")
		}
		p.at++
		for {
			c, err := p.condition()
			if err != nil {
				return m, err
			}
			m.Where = append(m.Where, c)
			if !p.isWord("AND") {
				break
			}
			p.at++
		}
		if !p.isMark(")") {
			return m, p.fail(`AND or ")"`)
		}
		p.at++
	}
	if p.isWord("AS") {
		p.at++
		n, err := p.name("a name for the count")
		if err != nil {
			return m, err
		}
		m.As = n.name
	}
	return m, nil
}

// aggregate reads COUNT(*) or COUNT(DISTINCT …), answering the measure it
// counts.
func (p *parser) aggregate() (string, error) {
	p.at++
	if !p.isMark("(") {
		return "", p.fail(`"("`)
	}
	p.at++
	var measure string
	switch {
	case p.isMark("*"):
		p.at++
		measure = measureFindings
	case p.isWord("DISTINCT"):
		if p.distinct == nil {
			p.distinct = &placed{name: "DISTINCT", pos: p.peek().pos}
		}
		p.at++
		first := p.peek().pos
		named := map[string]bool{}
		for {
			n, err := p.name("issue, component or product")
			if err != nil {
				return "", err
			}
			if named[n.name] {
				return "", &SyntaxError{n.pos, n.name + " is counted twice: name each column once"}
			}
			named[n.name] = true
			if !p.isMark(",") {
				break
			}
			p.at++
		}
		measure = distinct(named)
		if measure == "" {
			return "", &SyntaxError{first, "COUNT(DISTINCT …) counts issue, component, " +
				"or product, issue and component together"}
		}
	default:
		if t := p.peek(); t.kind == tokenWord && notOffered[t.word] == "" {
			return "", &SyntaxError{t.pos, "expected * or DISTINCT, found " + found(t) +
				": COUNT counts rows with * and distinct values with DISTINCT"}
		}
		return "", p.fail("* or DISTINCT")
	}
	if !p.isMark(")") {
		return "", p.fail(`")"`)
	}
	p.at++
	return measure, nil
}

// distinct is the measure counting distinct combinations of the named
// columns, or nothing where no measure counts them.
func distinct(named map[string]bool) string {
	switch {
	case len(named) == 1 && named["issue"]:
		return measureIssues
	case len(named) == 1 && named["component"]:
		return measureComponents
	case len(named) == 3 && named["product"] && named["issue"] && named["component"]:
		return measureIssuesAtComponents
	}
	return ""
}

// condition reads one WHERE condition: a column equal to one value, in a
// list of them, or not in a list of them.
func (p *parser) condition() (Condition, error) {
	if p.isMark("(") {
		return Condition{}, &SyntaxError{p.peek().pos, "parentheses around a condition are not offered: " +
			"join conditions with AND"}
	}
	n, err := p.name("a column name")
	if err != nil {
		return Condition{}, err
	}
	switch {
	case p.isMark("="):
		p.at++
		v, err := p.literal()
		if err != nil {
			return Condition{}, err
		}
		return Condition{Field: n.name, Values: []any{v}}, nil
	case p.isWord("IN"), p.isWord("NOT"):
		c := Condition{Field: n.name}
		if p.isWord("NOT") {
			p.at++
			if !p.isWord("IN") {
				return Condition{}, &SyntaxError{p.tokens[p.at-1].pos,
					"NOT is offered only as NOT IN: write the values left out as NOT IN (…)"}
			}
			c.Exclude = true
		}
		p.at++
		if !p.isMark("(") {
			return Condition{}, p.fail(`"("`)
		}
		p.at++
		for {
			v, err := p.literal()
			if err != nil {
				return Condition{}, err
			}
			c.Values = append(c.Values, v)
			if !p.isMark(",") {
				break
			}
			p.at++
		}
		if !p.isMark(")") {
			return Condition{}, p.fail(`"," or ")"`)
		}
		p.at++
		return c, nil
	}
	return Condition{}, p.fail("=, IN or NOT IN")
}

// literal reads a value: text in single quotes, TRUE or FALSE.
func (p *parser) literal() (any, error) {
	t := p.peek()
	switch {
	case t.kind == tokenString:
		p.at++
		return t.text, nil
	case p.isWord("TRUE"):
		p.at++
		return true, nil
	case p.isWord("FALSE"):
		p.at++
		return false, nil
	case t.kind == tokenInteger:
		return nil, &SyntaxError{t.pos, "a number is not a value any column takes: " +
			"write text in single quotes, or TRUE or FALSE"}
	}
	return nil, p.fail("a string in single quotes, TRUE or FALSE")
}

// order reads ORDER BY: one key, a grouped column or an aggregate, and its
// direction, ascending where none is written. It answers the column ordered
// by, nil for an aggregate, and whether a direction was written.
func (p *parser) order(t *Tree) (*placed, bool, error) {
	p.at++
	if !p.isWord("BY") {
		return nil, false, p.fail("BY")
	}
	p.at++
	if err := p.noPosition(); err != nil {
		return nil, false, err
	}
	var column *placed
	if p.isWord("COUNT") {
		m, err := p.aggregate()
		if err != nil {
			return nil, false, err
		}
		t.Sort = &Sort{By: m}
	} else {
		n, err := p.name("a grouped column or COUNT")
		if err != nil {
			return nil, false, err
		}
		column = &n
		t.Sort = &Sort{By: n.name}
	}
	direction := p.isWord("DESC") || p.isWord("ASC")
	if direction {
		t.Sort.Descending = p.isWord("DESC")
		p.at++
	}
	if p.isMark(",") {
		return nil, false, &SyntaxError{p.peek().pos, "a second ORDER BY key is not offered"}
	}
	return column, direction, nil
}
