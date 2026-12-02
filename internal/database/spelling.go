// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"fmt"
	"strings"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect"
)

// Expr is a piece of SQL a caller composed and owns.
//
// A named type rather than a string, so that the places where text reaches a
// statement are the places this type appears. What a caller may build one from
// is its own to answer; what this package refuses to do is take a column name
// as an ordinary parameter and splice it in.
type Expr string

// Column quotes a possibly qualified column reference for every engine.
//
// The quoting the package that owns engine-specific SQL is supposed to own and
// did not, so every caller hand-wrote its identifiers.
//
// The character is the engine's own answer rather than the standard quote the
// schema is written in. Two of the four name the backtick and take both, so
// either would work today — asking makes it true of an engine that does not.
func Column(db bun.IDB, name string) Expr {
	quote := string([]byte{db.Dialect().IdentQuote()})
	parts := strings.Split(name, ".")
	for i, part := range parts {
		// A quote inside a name is doubled, which is how every one of the four
		// escapes one. Nothing in the schema carries one; a name arriving from
		// somewhere else might, and this is the one function that decides.
		parts[i] = quote + strings.ReplaceAll(part, quote, quote+quote) + quote
	}
	return Expr(strings.Join(parts, "."))
}

// Composed is an expression the caller built and stands behind — a CASE, a
// function call, anything that is not one name.
//
// Separate from Column so that a grep for it finds every place a fragment is
// composed rather than quoted, which is the list somebody reviewing REQ-66
// wants.
func Composed(sql string) Expr { return Expr(sql) }

// SecondsBetween is the gap between two moments, in seconds, in the spelling
// each engine understands.
//
// There is no portable way to subtract two timestamps and get a number: one
// returns an interval, one a number of days, and the others something else
// again. So this is one of the few places an engine has to be asked directly,
// and it lives here — in the package that already owns every other such
// answer — rather than in whichever caller needed it first.
//
// It was written twice, in two packages, each under a comment calling itself
// one of the few places an engine is asked, and neither knew the other
// existed. That is what the rule confining engine-specific SQL exists to stop,
// and the second copy is exactly how a rule stated as "three places" stops
// describing the code.
//
// MariaDB takes the MySQL spelling because it takes the MySQL dialect: the two
// share a driver and one dialect covers both, so the name reported here is
// "mysql" for either. Nothing below depends on telling them apart, and if that
// ever changes this is where it changes.
//
// Both ends are Expr rather than string. A placeholder cannot bind a column
// name, so what is passed here reaches the statement text — and a function
// taking a bare string leaves nothing between it and a name arriving from a
// query parameter except that today's callers all pass literals. Naming the
// type is what makes that structural rather than a habit (REQ-66).
func SecondsBetween(db bun.IDB, from, to Expr) string {
	switch db.Dialect().Name() {
	case dialect.PG:
		return fmt.Sprintf("EXTRACT(EPOCH FROM (%s - %s))", to, from)
	case dialect.MySQL:
		return fmt.Sprintf("TIMESTAMPDIFF(SECOND, %s, %s)", from, to)
	default:
		// SQLite keeps these as text and compares them as text, which is why
		// the stored format is fixed; julianday is its way of getting a number
		// out, and the result is in days.
		return fmt.Sprintf("((julianday(%s) - julianday(%s)) * 86400)", to, from)
	}
}

// AsTimestamp is an expression typed as a moment, in the spelling each engine
// understands.
//
// A value bound into a statement arrives untyped, and an expression built out
// of several of them — a CASE choosing between moments — is a string as far as
// the engine can tell. One of the four then refuses to write it into a
// timestamp column, and the other three take it; so this is one of the few
// places an engine has to be asked directly, and it lives here with the rest.
//
// The target is the type the schema declares for a moment on that engine, so a
// change there is a change here.
func AsTimestamp(db bun.IDB, expr string) string {
	switch db.Dialect().Name() {
	case dialect.PG:
		return fmt.Sprintf("CAST(%s AS TIMESTAMPTZ)", expr)
	case dialect.MySQL:
		// MariaDB takes the MySQL spelling because it takes the MySQL
		// dialect. Neither accepts TIMESTAMP as a cast target.
		return fmt.Sprintf("CAST(%s AS DATETIME(6))", expr)
	default:
		// SQLite stores a moment as text in a fixed format and compares it as
		// text, so there is nothing to cast it to.
		return expr
	}
}

// NoPackageType is what PackageType answers for a component with no package
// identifier, or one naming no type.
const NoPackageType = "none"

// PackageType is the type a package identifier names, in lower case: the text
// between `pkg:` and the first slash, as `deb` in `pkg:deb/debian/curl@8.5.0`.
// An identifier not of that shape, an empty type and a missing identifier all
// answer NoPackageType.
//
// No portable function cuts text at a character: PostgreSQL splits it,
// MySQL and MariaDB take the text before a delimiter, and SQLite finds the
// character's position and cuts there. The expression holds no placeholder,
// so a statement may group by it.
func PackageType(db bun.IDB, purl Expr) string {
	rest := fmt.Sprintf("SUBSTR(%s, 5)", purl)
	var cut string
	switch db.Dialect().Name() {
	case dialect.PG:
		cut = fmt.Sprintf("SPLIT_PART(%s, '/', 1)", rest)
	case dialect.MySQL:
		cut = fmt.Sprintf("SUBSTRING_INDEX(%s, '/', 1)", rest)
	default:
		cut = fmt.Sprintf("SUBSTR(%s, 1, INSTR(%s, '/') - 1)", rest, rest)
	}
	return fmt.Sprintf("(CASE WHEN LOWER(%s) LIKE 'pkg:%%/%%'"+LikeClause+" AND %s <> '' THEN LOWER(%s) ELSE '%s' END)",
		purl, cut, cut, NoPackageType)
}

// DayNumber is the day a moment falls on, midnight UTC to midnight UTC, as a
// whole number of days since 1970-01-01.
//
// No portable expression cuts a moment to its day and yields a number:
// PostgreSQL casts a moment to a date and subtracts another, MySQL and MariaDB
// count days from the year zero, and SQLite reads a moment it stores as text
// through its Julian day. The expression holds no placeholder, so a statement
// may group by it.
func DayNumber(db bun.IDB, moment Expr) string {
	switch db.Dialect().Name() {
	case dialect.PG:
		return fmt.Sprintf("(CAST((%s AT TIME ZONE 'UTC') AS DATE) - DATE '1970-01-01')", moment)
	case dialect.MySQL:
		// MariaDB takes the MySQL spelling because it takes the MySQL
		// dialect. 719528 is the day 1970-01-01 falls on, counted from the
		// year zero.
		return fmt.Sprintf("(TO_DAYS(%s) - 719528)", moment)
	default:
		// 2440587.5 is the Julian day 1970-01-01 starts at. A moment after it
		// is a positive number, which a cast to a whole number cuts down.
		return fmt.Sprintf("CAST(julianday(%s) - 2440587.5 AS INTEGER)", moment)
	}
}

// PeriodEnd is the last day of the period holding a day, as DayNumber counts
// days, where periods of length days end on day last and every length days
// before it. It is written here beside DayNumber, whose numbers it reads, and
// holds no placeholder, so a statement may group by it.
func PeriodEnd(day Expr, last int64, length int) string {
	if length <= 1 {
		return string(day)
	}
	return fmt.Sprintf("(%s + ((%d - %s) %% %d))", day, last, day, length)
}

// MonthEnd is the last day of the calendar month in UTC holding a day, both
// as DayNumber counts days.
//
// No portable expression turns a number of days into a calendar month:
// PostgreSQL adds the days to a date and cuts it to its month, MySQL and
// MariaDB find the month's last day from the year zero, and SQLite moves a
// Julian day to the start of its month. The expression holds no placeholder,
// so a statement may group by it.
func MonthEnd(db bun.IDB, day Expr) string {
	switch db.Dialect().Name() {
	case dialect.PG:
		// A date plus a whole number is a date. The cast to a timestamp
		// without a zone keeps the session's zone out of the cut.
		return fmt.Sprintf("(CAST(DATE_TRUNC('month', CAST(DATE '1970-01-01' + CAST(%s AS INTEGER) AS TIMESTAMP)) "+
			"+ INTERVAL '1 month' - INTERVAL '1 day' AS DATE) - DATE '1970-01-01')", day)
	case dialect.MySQL:
		return fmt.Sprintf("(TO_DAYS(LAST_DAY(FROM_DAYS(%s + 719528))) - 719528)", day)
	default:
		// A number is read as a Julian day, and 2440587.5 is the one
		// 1970-01-01 starts at.
		return fmt.Sprintf("CAST(julianday(%s + 2440587.5, 'start of month', '+1 month', '-1 day') - 2440587.5 AS INTEGER)",
			day)
	}
}
