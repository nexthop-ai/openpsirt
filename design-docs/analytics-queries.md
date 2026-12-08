# Chart queries

The query language charts are drawn from: the query tree, the catalog its names
come from, the tables read over time, the checker, the statement a query
becomes, the answer table, and its files.

Satisfies REQ-17, REQ-30, REQ-42, REQ-43, REQ-50, REQ-54, REQ-66, REQ-71, REQ-74, REQ-91.

REQ-91: a chart can be built from a query of this language, naming measures, breakdowns and
filters from the catalog; the server checks it, translates it and adds the
reader's visibility, and no caller writes SQL.

REQ-54: a trend counts each issue at a component as one identity and a
burndown projects from its best-fit pace. The backlog and its moves are tables a
query reads over time, worked out by the burndown's own computation
(§ Tables over time), with its rules where `design-docs/analytics-program.md`
states them. The trend charts read the backlog with dismissed issues in it, the
burndown without them; the build date axis is the backlog by `built_at`, each
finding counted from the later of its build time and the earlier of its issue's
publication date and its first sighting here (§ Build date); release
over release is open findings grouped by `release`. The burndown's floor is a
count with a condition of its own (§ Counts), and its projection is the
`PROJECT` clause (§ Projection): both are written in the query a chart sends.

Each count of an answer opens as the list of what it counted, read by the same
computation (`design-docs/analytics-counted.md`).

## Contents

- [The query tree](#the-query-tree)
- [The text syntax](#the-text-syntax)
- [The catalog](#the-catalog)
- [Counts](#counts)
- [Tables over time](#tables-over-time)
- [Projection](#projection)
- [Releases now](#releases-now)
- [Opened over time](#opened-over-time)
- [Checking](#checking)
- [The statement](#the-statement)
- [Visibility](#visibility)
- [Bounds](#bounds)
- [Queries asked together](#queries-asked-together)
- [The answer table](#the-answer-table)
- [Files](#files)
- [Limits](#limits)

## The query tree

A query is a JSON object, or text in the syntax § The text syntax describes,
which writes the same object.

```json
{
  "measures": ["issues"],
  "by": ["ecosystem", "fix_state"],
  "where": [
    {"field": "severity", "values": ["critical", "high"]},
    {"field": "product", "values": ["mine"]},
    {"field": "branch_or_tag", "values": ["master"]},
    {"field": "variant", "values": ["broadcom"]}
  ],
  "sort": {"by": "issues", "descending": true},
  "limit": 10
}
```

| Key | Holds | Absent |
|---|---|---|
| `from` | The table read: `open_findings`, `backlog`, `moves`, `code_findings`, `code_moves` (§ Tables over time) or `code_releases` (§ Releases now) | `open_findings` |
| `every` | The periods a time column is divided into: `column`, `unit`, and `since` or `last` (§ Tables over time); required on `backlog`, `moves`, `code_findings` and `code_moves`, and on `open_findings` dividing `opened_at` alone (§ Opened over time) | Nothing divided |
| `measures` | One or more counts, each a measure's name or an object holding `measure`, its own `where` and `as` (§ Counts); each becomes a column after the breakdowns | Refused |
| `by` | Breakdown names, in the order the answer's columns take | One row of totals |
| `where` | Conditions, one per field: `field`, a filter name, `values`, and `exclude`, true where the values are left out. A finding holding any value passes, or with `exclude` fails; every condition holds | Nothing filtered |
| `sort` | `by`, a breakdown or measure of the same query, and `descending`, true for most first | A breakdown with an order of its own, `release`, in that order; otherwise the first measure, most first |
| `limit` | The most groups answered, from 1 to the groups bound | The groups bound |
| `project` | One count of a query over time projected at its best-fit pace: `measure`, `toward`, `pace` and `as` (§ Projection) | Nothing projected |

A text value is a string, a boolean value is `true` or `false`, and a limit is
a whole number.

### Worked examples

Each runs against the estate `TestTheDocumentedQueriesAnswerAsDocumented`
builds, as somebody who reads every finding in `mine`. Every response also carries a
`$schema` link, left out here.

Open findings by severity, unfiltered:

```json
{"measures": ["findings"], "by": ["severity"]}
```

```json
{
  "columns": [{"name": "severity", "kind": "text"}, {"name": "findings", "kind": "count"}],
  "rows": [["high", 3], ["low", 3], ["critical", 1]],
  "truncated": false,
  "notes": {"limit": 500}
}
```

Distinct issues by ecosystem and fix state in one branch, critical and high
only, most first, ten groups at most:

```json
{
  "measures": ["issues"],
  "by": ["ecosystem", "fix_state"],
  "where": [
    {"field": "severity", "values": ["critical", "high"]},
    {"field": "product", "values": ["mine"]},
    {"field": "branch_or_tag", "values": ["master"]}
  ],
  "sort": {"by": "issues", "descending": true},
  "limit": 10
}
```

```json
{
  "columns": [
    {"name": "ecosystem", "kind": "text"},
    {"name": "fix_state", "kind": "text"},
    {"name": "issues", "kind": "count"}
  ],
  "rows": [["deb", "fixed", 1], ["golang", "none", 1]],
  "truncated": false,
  "notes": {"limit": 10}
}
```

Components with an exploited issue, by product:

```json
{"measures": ["components"], "by": ["product"], "where": [{"field": "exploited", "values": [true]}]}
```

```json
{
  "columns": [{"name": "product", "kind": "text"}, {"name": "components", "kind": "count"}],
  "rows": [["mine", 1]],
  "truncated": false,
  "notes": {"limit": 500}
}
```

### Exclusions

A query never holds a table, a column, a join, an expression, a subquery or a
fragment of SQL. A field's name implies whatever the statement joins to read
it.

| Never offered | Reason |
|---|---|
| SQL written by a caller | It skips the subject the data layer requires (REQ-43), runs on one engine (REQ-71), takes identifiers from no allowlist (REQ-66), and is bounded by nothing |
| Joins, expressions and subqueries | Each is SQL by another name; the catalog writes every one the language needs |
| A visibility, as a field or a filter | Visibility is the reader's, added by the translator; a query cannot widen or name it |
| An unbounded answer | Every answer is cut at its limit and says so |

## The text syntax

The text form a query takes is a strict subset of SQL with clauses of this
product's own, `EVERY` and `PROJECT`, and a count's own `FILTER (WHERE …)`: every SQL
keyword it uses does what it does in SQL, anything else SQL offers is a parse
error, and it writes nothing the tree cannot hold. The one difference is a value
ending in `*` on a field the catalog marks `wildcard`, which is a start of names
under `=`, `IN` and `NOT IN` alike (§ Names by their start).

```ebnf
query     = "SELECT" , columns , "FROM" , table ,
            [ "WHERE" , condition , { "AND" , condition } ] ,
            [ every , [ project ] ] ,
            [ "GROUP" , "BY" , name , { "," , name } ] ,
            [ "ORDER" , "BY" , key , [ "ASC" | "DESC" ] ] ,
            [ "LIMIT" , integer ] , [ ";" ] ;
columns   = { name , "," } , count , { "," , count } ;
count     = aggregate , [ "FILTER" , "(" , "WHERE" , condition , { "AND" , condition } , ")" ] ,
            [ "AS" , name ] ;
aggregate = "COUNT" , "(" , ( "*" | "DISTINCT" , name , { "," , name } ) , ")" ;
condition = name , ( "=" , literal | [ "NOT" ] , "IN" , "(" , literal , { "," , literal } , ")" ) ;
key       = name | aggregate ;
project   = "PROJECT" , name , "TOWARD" , target , { "," , target } ,
            [ "PACE" , "LAST" , integer , ( "DAY" | "DAYS" | "WEEK" | "WEEKS" ) ] ,
            [ "AS" , name ] ;
target    = name | integer ;
table     = "open_findings" | "backlog" | "moves" | "code_findings" | "code_moves" | "code_releases" ;
every     = "EVERY" , name , unit ,
            [ "SINCE" , "DATE" , string | "LAST" , integer , units ] ;
unit      = "DAY" | "WEEK" | "MONTH" ;
units     = unit | "DAYS" | "WEEKS" | "MONTHS" ;
literal   = string | "TRUE" | "FALSE" ;
string    = "'" , { character - "'" | "''" } , "'" ;
name      = letter , { letter | digit | "_" } ;
integer   = digit , { digit } ;
```

| Rule | Detail |
|---|---|
| `letter` and `digit` are ASCII; `character` is any character | |
| Keywords and names match regardless of capitals | As unquoted SQL identifiers and keywords do |
| A string is single-quoted, and `''` inside one is one quote | SQL's one escape |
| A string with a space at either end is refused | The tree trims values, which SQL never does |
| Whitespace separates tokens and is otherwise ignored | |

### The tables

`open_findings` is one row per open finding the reader may read: one
component at one occurrence in one build (REQ-17), as a view granted to the
reader would hold it.

| Column | Type | Use |
|---|---|---|
| `severity` | Enumeration: `critical`, `high`, `medium`, `low`, in that order | Select, group, filter, order |
| `fix_state` | Enumeration: `fixed`, `none`, `unscheduled`, `unknown`, `awaiting_package`, in that order | Select, group, filter, order |
| `product`, `ecosystem` | Text | Select, group, filter, order |
| `branch_or_tag`, `variant` | Text | Select, group, filter, order, beside `product` filtered to exactly one value |
| `exploited`, `held` | Boolean | Select, group, filter, order |
| `release` | Text: a tag of the product, in the order the tags went out | Select, group, filter, order, beside `product` filtered to exactly one value |
| `opened_at` | Date: the day the finding opened | `EVERY` alone (§ Opened over time) |
| `issue` | The issue a row is at | Counted only |
| `component` | The component a row is at, by name | Counted, filter |

An enumeration orders by its declared order, as a SQL enumerated type does.
Text compares regardless of capitals, as under a case-insensitive collation.

`backlog`, `moves`, `code_findings` and `code_moves` are read only through
`EVERY`; their columns are in § Tables over time.

### Keywords

| Keyword | Meaning here | Same as SQL |
|---|---|---|
| `SELECT` | The answer's columns: the grouped columns, then the aggregates, in the order written | Yes |
| `FROM` | The one table read: `open_findings`, `backlog`, `moves`, `code_findings`, `code_moves` or `code_releases` | Yes |
| `WHERE` | Keeps the rows every condition holds for, before grouping | Yes |
| `AND` | Both conditions hold | Yes |
| `=` | The column equals the literal | Yes |
| `IN (…)` | The column equals one of the literals | Yes |
| `NOT IN (…)` | The column equals none of the literals | Yes; every column a filter reads holds a value, so no NULL makes it keep nothing |
| `GROUP BY` | One group per distinct combination of the named columns | Yes |
| `COUNT(*)` | The rows in a group: findings, issues at components on `backlog`, moves on `moves`, code findings on `code_findings` and `code_releases`, their moves on `code_moves` | Yes |
| `COUNT(DISTINCT issue)` | The distinct issues in a group | Yes |
| `COUNT(DISTINCT component)` | The distinct components in a group | Yes |
| `COUNT(DISTINCT product, issue, component)` | The distinct issues at components, per product | Yes, in MySQL's and MariaDB's spelling; standard SQL has no several-column form |
| `ORDER BY`, `ASC`, `DESC` | Orders the groups by one column or aggregate; `ASC` when neither is written | Yes |
| `LIMIT n` | At most n groups, after ordering | Yes |
| `TRUE`, `FALSE` | Boolean literals | Yes |
| `EVERY column unit` | Divides a time column into periods of the unit, groups by it without `GROUP BY`, and answers every period, a period with nothing in it as zero | No: this product's own |
| `SINCE DATE '…'` | The day the first period starts | No: this product's own. `DATE '…'` is SQL's date literal |
| `LAST n units` | The last n periods, the last ending today; the units are EVERY's own | No: this product's own |
| `COUNT(…) FILTER (WHERE …)` | The rows of the group the count's own conditions keep, on top of the query's `WHERE` | Yes. It runs as a `CASE` inside the count, since MySQL and MariaDB lack `FILTER` |
| `AS name` | Names a count's column | Yes |
| `PROJECT count TOWARD target, …` | Projects a count at its best-fit pace toward each target, another count or a number | No: this product's own |
| `PACE LAST n DAYS` | The latest days the pace is read over, where narrower than every day drawn | No: this product's own |

| Rule | Detail |
|---|---|
| A column in `SELECT` that is not an aggregate is in `GROUP BY`, and a column in `GROUP BY` is in `SELECT` | SQL refuses the first; the second is refused because a group with no label answers nothing a chart draws |
| Grouped columns come before aggregates in `SELECT` | The answer's columns take that order |
| `branch_or_tag` or `variant` in `SELECT`, `GROUP BY` or `WHERE` needs `product = '…'`, or `product IN` one value, in `WHERE`; otherwise refused, saying to name one product | A branch name means nothing across products |
| `WHERE product …` naming a product the reader cannot read keeps no rows, as one that does not exist | The view holds no row of it |
| `COUNT(DISTINCT …)` takes `issue`, `component`, or `product`, `issue` and `component` in any order | Every other aggregate is refused |
| With no `ORDER BY`, the groups come in `release` order where it is grouped, and otherwise largest first by the first aggregate, ties by each grouped column | SQL leaves that order unspecified, so this is one SQL answer |
| Groups tied on the `ORDER BY` key come in the order of each grouped column | SQL leaves it unspecified too |
| With no `LIMIT`, every group is answered; more groups than the groups bound is refused, naming the bound and asking for a `LIMIT` | The tree cuts at the bound; the text never returns a cut answer it did not ask for |
| `LIMIT` takes 1 to the groups bound | `LIMIT 0` and a larger number are refused rather than answered differently |
| With no `GROUP BY`, one row of totals | As SQL answers aggregates alone, zero over no rows |
| `EVERY`'s column may be selected, needs no `GROUP BY`, and grouping by it as well changes nothing; it comes back first, selected or not | EVERY groups by it |
| `EVERY` with `ORDER BY` or `LIMIT` is refused | An answer over time comes in period order, and its period bounds it |
| `LAST` counts periods of EVERY's own unit, singular or plural | `LAST 12 WEEKS` under `EVERY … DAY` would say two things |
| `COUNT(DISTINCT …)` on a table over time is refused | A row is already one of what the table counts |
| A count's `FILTER (WHERE …)` holds its conditions inside its parentheses; a bare `WHERE` after a count is refused, saying the query's `WHERE` follows `FROM` and a count's conditions are written `FILTER (WHERE …)` | The parentheses show where a count's conditions end |
| `AS` names a count alone; after a grouped column or a table it is refused, saying so | A breakdown and a table are named by the catalog |
| `ORDER BY` takes a count's `AS` name | As SQL orders by an alias |
| `PROJECT` follows `EVERY` and its window, and is refused anywhere else | A projection runs over periods |

### Tree mapping

| Text | Tree |
|---|---|
| Grouped columns in `SELECT`, in order | `by` |
| `FROM backlog`, `FROM moves`, `FROM code_findings`, `FROM code_moves`, `FROM code_releases` | `from`; `FROM open_findings` writes none |
| `COUNT(*)` | `findings` in `measures`; `issues_at_components` on `backlog`, `moves` on `moves`, `code_findings` on `code_findings` and `code_releases`, `code_moves` on `code_moves` |
| `COUNT(*) FILTER (WHERE …) AS name` | An object in `measures`: `measure`, `where` as the query's conditions write it, `as` |
| `COUNT(*)` with neither | The measure's name alone |
| `COUNT(DISTINCT issue)` | `issues` |
| `COUNT(DISTINCT component)` | `components` |
| `COUNT(DISTINCT product, issue, component)` | `issues_at_components` |
| `WHERE` conditions | `where`: one entry per column, `=`, `IN` and `NOT IN` writing `values`, `NOT IN` with `exclude` true |
| `ORDER BY` key, `ASC` or `DESC` | `sort`: `by` the column or the aggregate's measure, `descending` for `DESC` |
| `LIMIT n` | `limit` |
| `EVERY column unit` | `every`: `column`, `unit` in lower case |
| `SINCE DATE '2026-01-05'` | `every.since`: `2026-01-05` |
| `LAST n units` | `every.last`: n |
| `PROJECT count TOWARD a, 0` | `project`: `measure`, and `toward` holding `{"measure": "a"}` and `{"count": 0}` |
| `PACE LAST 2 WEEKS` | `project.pace`: `last` 2, `unit` `week` |
| `AS name` after `PROJECT` | `project.as` |

The worked examples (§ Worked examples), written as text:

```sql
SELECT severity, COUNT(*) FROM open_findings GROUP BY severity
```

```sql
SELECT ecosystem, fix_state, COUNT(DISTINCT issue)
FROM open_findings
WHERE severity IN ('critical', 'high') AND product = 'mine' AND branch_or_tag = 'master'
GROUP BY ecosystem, fix_state
ORDER BY COUNT(DISTINCT issue) DESC
LIMIT 10
```

```sql
SELECT product, COUNT(DISTINCT component) FROM open_findings WHERE exploited = TRUE GROUP BY product
```

Everything but the kernel, now and over time (§ Values left out):

```sql
SELECT severity, COUNT(*) FROM open_findings WHERE product = 'mine' AND component NOT IN ('linux') GROUP BY severity
```

```sql
SELECT as_of, COUNT(*) FROM backlog WHERE product = 'mine' AND component NOT IN ('linux', 'linux-libc-dev') EVERY as_of WEEK LAST 12 WEEKS
```

The burndown's backlog, and a quarter of weekly moves (§ Tables over time,
§ Projection):

```sql
SELECT as_of, COUNT(*) AS open,
       COUNT(*) FILTER (WHERE fix_released = FALSE) AS no_fix_yet,
       COUNT(*) FILTER (WHERE severity = 'critical') AS critical,
       COUNT(*) FILTER (WHERE severity = 'high') AS high
FROM backlog
WHERE product = 'mine' AND severity IN ('critical', 'high') AND dismissed = FALSE
EVERY as_of DAY SINCE DATE '2026-01-05'
PROJECT open TOWARD no_fix_yet, 0 AS at_this_pace
```

```sql
SELECT moved_at, move, COUNT(*) FROM moves WHERE product = 'mine' EVERY moved_at WEEK LAST 12 WEEKS GROUP BY move
```

The backlog by build date, release over release, and what opened each week:

```sql
SELECT built_at, severity, COUNT(*) FROM backlog WHERE product = 'mine' EVERY built_at WEEK GROUP BY severity
```

```sql
SELECT release, COUNT(*) FROM open_findings WHERE product = 'mine' GROUP BY release ORDER BY release DESC LIMIT 12
```

```sql
SELECT opened_at, severity, COUNT(*) FROM open_findings EVERY opened_at WEEK LAST 12 WEEKS GROUP BY severity
```

A year of the backlog by calendar month:

```sql
SELECT as_of, severity, COUNT(*) FROM backlog WHERE dismissed = FALSE EVERY as_of MONTH LAST 12 MONTHS GROUP BY severity
```

### Constructs not offered

Each is a parse error naming the construct and saying it is not offered,
never accepted with another meaning or ignored. The query cannot name what
§ Exclusions lists in any form.

| Construct | Example |
|---|---|
| `OR`, and `NOT` anywhere but in `NOT IN` | `severity = 'high' OR exploited = TRUE`, `NOT exploited = TRUE` |
| Comparisons other than `=`, `IN` and `NOT IN` | `<>`, `!=`, `<`, `LIKE`, `BETWEEN`, `IS NULL` |
| `JOIN`, a second table, a subquery, `WITH`, `UNION`, `INTERSECT`, `EXCEPT` | `FROM open_findings JOIN …` |
| `COUNT(DISTINCT …)` on `backlog` or `moves` | `COUNT(DISTINCT issue) FROM backlog` |
| `HAVING`, `OFFSET`, `NULLS FIRST`, `DISTINCT` outside `COUNT` | `HAVING COUNT(*) > 5` |
| `SELECT *`, an alias for a column or a table, expressions, functions and aggregates other than `COUNT` | `SUM(…)`, `LOWER(severity)`, `severity AS s` |
| More than one `ORDER BY` key | `ORDER BY severity, product` |
| Double-quoted identifiers, comments, a second statement | `"severity"`, `--`, `;` followed by more |

| Error | Answer |
|---|---|
| A token the grammar does not expect, or input ending early | 422 naming the character position, counted from one, and the tokens expected there |
| A construct not offered | 422 naming the position and the construct |
| A string left open | 422 naming the position of its opening quote |
| A character outside the grammar, or bytes that are not UTF-8 | 422 naming the position, and the construct where SQL gives the character one |
| Text past 4,096 characters | 422 naming the length and the bound, before any of it is read |

A text query is parsed whole, and refused on any rule above, before the
checker reads the tree it writes; a parse error is refused before any name is
looked up.

| Rule | Reason |
|---|---|
| A construct the grammar refuses is answered first, the first in reading order; the columns SELECT, GROUP BY and ORDER BY name are matched once the text is read whole. A character outside the grammar is refused only where reading reaches it | A position names the first thing to fix |
| A name is folded to lower case and written into the tree unchecked; the checker refuses a name the catalog does not hold, in its own words | One checker; the text and the tree are refused alike |
| Every SQL word the grammar refuses is never a name | A word SQL gives a meaning is never read as a column |
| Reading is one pass over the tokens, and nothing nests | Time is linear in the text, and parentheses cannot be deepened |
| A NUL character is refused as in every input, before the text is read | |

### Text in a request

| Where | Carries | Refused |
|---|---|---|
| `POST /v1/query` | The text alone, as the body's `text` | `text` beside any tree key, naming both |
| `POST /v1/queries` | Each query as `POST /v1/query` takes it, in `queries` | Each query as `POST /v1/query` refuses it, in its own place in the answer |
| A file link | The text in the `text` parameter, URL-encoded | A link carrying both `query` and `text`, or neither |

The tree and the text answer byte for byte alike. A test runs each worked
example, and each text example of § Tree mapping, in both forms, as a query
and as a file, and fails on any difference.

## The catalog

Every name a query uses is the catalog's. A measure counts over open findings;
a field is a fact about a finding to break down by, filter on, or both. The
chart builder reads the catalog, its closed values and the deployment's bounds
from the API (`design-docs/interface-chart-builder.md` § The form), with the
label of `open_findings`, each unit `every` divides by with its labels, the
most periods `last` takes and the periods a chart starts on, and each time
column's fields it lacks.

| Catalog entry | Holds |
|---|---|
| A table's `label` | The words a screen names it by, saying what it counts: "Open findings over time", "New and fixed findings" |
| A table's `summary`, and `open_findings`' | One line saying what the table answers, shown under the control choosing it |
| `over_time` | The table counting what `open_findings` counts now, as each day or build date left it: `backlog` |
| A unit's `label` | The words a period is offered by: "Every day", "Every week" |
| A time column's `label` | The date it counts by: "Scan date", "Build date", "Date opened", "Date moved" |

| Measure | Counts |
|---|---|
| `findings` | Open findings: a component at an occurrence in a build (REQ-17), never folded to the package |
| `issues_at_components` | Open issues at components, once however many occurrences, once in each product |
| `issues` | Distinct issues with an open finding |
| `components` | Distinct components with an open finding |

| Query | A component is |
|---|---|
| A trend: broken down by `release`, or divided by `opened_at` (§ Opened over time) | Its identifying name, at any version (REQ-54 and REQ-89): a package at two versions in one release is one issue at a component, and by `opened_at` it is in one period |
| Any other query over `open_findings` | Its row: a component at its version (REQ-17) |

A trend's `ecosystem` is read with the identifying name, so a name at two
ecosystems is one group in each.

| Field | Values | Breakdown | Filter |
|---|---|---|---|
| `severity` | The four bands of the rating in force, worst first; an unrated issue counts as medium | Yes | Yes |
| `product` | Product names; one the asker cannot read holds nothing | Yes | Yes, one or several |
| `branch_or_tag` | Branch and tag names | Beside a filter naming one product | Beside a filter naming one product |
| `variant` | Variant names | Beside a filter naming one product | Beside a filter naming one product |
| `ecosystem` | The type a package identifier names, in lower case; `none` for a component without one | Yes | Yes |
| `fix_state` | `fixed`, `none`, `unscheduled`, `unknown`, `awaiting_package`; a finding nobody stated a fix state for, a scanner or a flaw recorded here, is `unknown` | Yes | Yes |
| `exploited` | True or false | Yes | Yes |
| `held` | True or false: whether a person or a team holds the finding | Yes | Yes |
| `release` | The product's tags, oldest first by the day each went out, or was declared where nobody said | Beside a filter naming one product | Beside a filter naming one product |
| `component` | Component names: the name a component holds, or one a build stated it under, at any version; one ending in `*` is a start (§ Names by their start) | No | Yes, one or several |

| Rule | Reason |
|---|---|
| Every measure of `open_findings` counts what is open now | What was open on a past day is a table with its own identity rules, never a filter on this one (§ Tables over time) |
| A measure lists the breakdowns it supports, and the checker holds a query to that list | A measure over time cannot group by every field a count can |
| Severity folds as every per-band count folds it (`design-docs/findings-severity.md` § The rating in force) | A chart and the list beside it put an issue in one band |
| The minimum severity narrows no measure | Below it a finding is still counted (REQ-30); a query asking for less filters on severity |
| A distinct count over a breakdown does not add up to the total | One issue at two ecosystems is in both groups |
| A breakdown or filter on branch or tag, or on variant, needs a `product` filter naming exactly one | A branch name means nothing across products: two may each hold a `main` |
| A closed field's values are the domain's own lists: the severity bands, and the fix states but mixed and `at_package` | Mixed is a group's disagreement, never one finding's state; a finding at its package is counted at the package (`design-docs/findings-installed.md` § Counting) |
| `release` holds tags alone; a finding on a branch is in no group of it, and a filter naming a branch keeps nothing | Release over release is a question about what went out (REQ-54) |
| `release` sorts in the order the tags went out, by the day a person stated and the day it was declared otherwise, in both directions; the group answered is the tag's name | Releases read alphabetically put `v10.0` before `v9.0` |
| A breakdown by `release` counts a component by its identifying name | Release over release is a trend, and a trend counts each issue at a component as one identity (REQ-54) |
| `component` is a filter alone | One image holds more component names than an answer holds groups; `COUNT(DISTINCT component)` counts them |
| A `component` filter matches the name on the component row, or one a build in a product the reader reads stated it under, as the findings list and the burndown match it | One meaning of a name across the list, the burndown and a chart |

### Values left out

A condition keeps its values, or, with `exclude` (`NOT IN` in the text), leaves
them out and keeps the rest. The catalog marks each field `excludes` where a
filter on it may leave values out.

| Rule | Reason |
|---|---|
| A filter may leave its values out where the catalog marks the field `excludes` | One component can hold most of an image's findings |
| A condition leaving values out is bounded, typed and checked against a closed field's values as one keeping them | One condition, read one way |
| Leaving out every value of a closed field is refused | It keeps nothing |
| A value left out that the reader cannot see leaves out nothing the reader reads | Visibility narrows first; a value left out names nothing the reader sees (REQ-42) |
| A count's own condition may leave values out of any field it takes but a boolean, and keeps the field's other values | A counted field is closed, so the rest is a set of values |
| `product` left out names no one product, so `branch_or_tag`, `variant` and `release` beside it are refused | A branch name means nothing across products |

| Field | Left out |
|---|---|
| `severity` on `open_findings`, and in a count's own condition on any table | The other bands |
| `severity` filtering `backlog` or `moves` | Refused, naming the bands to send: the filter keeps a band and every worse one |
| `exploited`, `held`, `fix_released`, `dismissed` | Refused, naming the other value: a boolean with one value left out is the other kept |
| `fix_state`, `product`, and `move` on `moves` | The field's other values |
| `branch_or_tag`, `variant` | The product's other branches and tags, or variants, beside `product` kept to one |
| `release` | The product's other tags; a finding on a branch is in no release, so neither form keeps it |
| `ecosystem` on `open_findings` | The other ecosystems, `none` included; leaving out `none` keeps the components with an identifier |
| `component` | Components holding none of the names, by the row's name and every name a build stated |
| `purl` and `ecosystem` on `backlog` and `moves` | Components no prefix chooses; a component with no identifier is chosen by none, so it is kept. `none` is refused in either form |
| `product`, `branch_or_tag`, `variant`, `beneath` and its refinements on a table over time, and every filter of a code finding table | Refused, saying to send the one value kept, or for `move` on `code_moves` the moves kept: each names the selection a computation reads |

### Names by their start

A `component` or `purl` value ending in `*` chooses every name or package
identifier starting with the text before it, kept or left out as a whole name
is. The catalog marks each field taking one `wildcard`.

| Field | A start chooses |
|---|---|
| `component` on `open_findings`, `backlog` and `moves` | Components whose row's folded name, or a folded name a build of a product the reader reads stated it under, starts with the folded text |
| `purl` on `backlog` and `moves` | Components whose package identifier, reduced as a prefix reduces it, starts with the reduced and folded text |

| Rule | Reason |
|---|---|
| The `*` stands last; one anywhere else is refused | A start is the one pattern; each kernel version is a package name of its own, and a start covers them |
| A `component` start holds three or more characters | A letter or two starts packages of every kind, so it chooses no one family |
| A `purl` start holds `pkg:`, the type and a slash, and no version, qualifiers or second `*` | A start of a package names none of those |
| `component` on `code_findings`, `code_moves` and `code_releases` refuses a `*` | It names one source package, and a `*` there would keep nothing |
| A name starting with the text is chosen however it continues, a separator included | One rule, read one way: `pkg:golang/github.com/sonic-*` takes `pkg:golang/github.com/sonic-net/gnmi` |
| Capitals are ignored | Whole names match without regard to capitals |
| A `%`, `_`, `#` or `\` in the text matches itself | The `*` is the one wildcard; package names hold `_` |
| A start matches only what the reader reads, as a whole name does | It is one more condition on the reader's findings, and the stated names it reads are the readable products' (REQ-42 and REQ-43) |
| `chosen` over time names the packages a start kept | It is worked out from the rows read, as for a whole name |
| A component start is a `LIKE` on the stored fold, beside the whole names' `IN`, in each half of the component subquery and in the stated names read over time | The fold is stored and indexed, so the engine matches it; listing every name first would read the catalog of names into the server for each query |
| A `purl` start is tested on each identifier read, as a prefix is | No stored column holds an identifier reduced and folded |

## Counts

A count is a measure, the conditions it alone counts under, and the name of its
column. Two counts of one measure under different conditions answer in one
row: the burndown's backlog and the part of it with no fix released.

```json
{"measure": "issues_at_components", "where": [{"field": "fix_released", "values": [false]}], "as": "no_fix_yet"}
```

| Table | A count's own `where` takes |
|---|---|
| `open_findings` | `severity` |
| `backlog` | `severity`, `fix_released`, `dismissed` |
| `moves` | `move`, `severity` |
| `code_findings` | Nothing |
| `code_moves` | `move` |
| `code_releases` | `tier`; `state`, one value |

| Rule | Reason |
|---|---|
| A count's conditions hold on top of the query's `where` | One selection, cut further for one column |
| A count's own `where` takes the fields the catalog marks counted, which the catalog lists as `counted` | On `open_findings`, any other field would split the first level, which groups the findings each count reads; on a table over time, only what the computation splits by |
| A severity condition on a count keeps the bands named, never a band and every worse one | It picks rows the query already counts, so a set of bands is a column, as `COUNT(*) FILTER (WHERE severity = 'high')` reads |
| A condition names each field once, and its values pass the checks a filter's do | One condition per field, as in the query's `where` |
| A field a time column does not offer is refused in a count's `where` as in the query's | `fix_released` by `built_at` is no more known in a count |
| `as` is a lower-case letter, then lower-case letters, digits and underscores, at most 60 | A name the text writes back; its column in a statement takes a prefix of two characters, and the engines bound an identifier at 63 |
| `as` repeating a column of the table, or another count's name, is refused | An answer's columns are named once |
| A measure named twice needs an `as` on each but one | Two columns of one name answer nothing |
| A count's column is headed by its `as` made readable: underscores as spaces, the first letter in capitals; with no `as`, by the measure's label | Every heading a chart draws comes from the query |
| On `open_findings`, a count's conditions are a `CASE` inside its aggregate at the second level, reading each field as a filter reads it | One statement, so two counts agree on what they share |
| On a table over time, each count is read from the computation's split of each period by the values its conditions keep | The computation splits every period once, whatever the counts ask |

## Tables over time

`backlog`, `moves`, `code_findings` and `code_moves` are virtual tables: never
stored, and answered by a computation of their own. `backlog` and `moves` are
the burndown's, with its identity and dismissal rules
(`design-docs/analytics-program.md` § Burndown); `code_findings` and
`code_moves` are the code finding computation's
(`design-docs/analysis-statistics.md` § Code findings over time). A query reads one of
them through `EVERY`, which no SQL clause matches; the server recognizes the
query, runs that computation, and refuses by name a combination it cannot
compute.

```json
{
  "from": "backlog",
  "measures": ["issues_at_components"],
  "by": ["severity", "fix_released"],
  "where": [
    {"field": "product", "values": ["mine"]},
    {"field": "severity", "values": ["critical", "high"]},
    {"field": "dismissed", "values": [false]}
  ],
  "every": {"column": "as_of", "unit": "day", "since": "2026-03-01"}
}
```

### Rows and columns

| Table | One row for | Measure, `COUNT(*)` |
|---|---|---|
| `backlog` | Each issue at a component open at a snapshot, a dismissed one included | `issues_at_components` |
| `moves` | Each move of an issue at a component into or out of the backlog no dismissal answers | `moves` |
| `code_findings` | Each code finding not fixed at a snapshot, once however many builds hold it | `code_findings` |
| `code_moves` | Each code finding opened or fixed | `code_moves` |

| Column | Tables | Holds | Use |
|---|---|---|---|
| `as_of` | `backlog`, `code_findings` | The snapshot: each day's end, midnight UTC, through today's coming one | Time column, snapshot |
| `built_at` | `backlog` | The snapshot at the newest build by build date in a period: each build as its newest upload by that date left it | Time column, snapshot |
| `moved_at` | `moves`, `code_moves` | The day the move happened | Time column, event |
| `built_at` | `moves` | The build date of the upload the move came with | Time column, event |
| `severity` | `backlog`, `moves` | The band the issue at the component held, unrated as medium | Group; filter on both, a band and every worse one |
| `fix_released` | `backlog` | Whether an open finding of it held a fixed version at the snapshot | Group; filter on one value |
| `dismissed` | `backlog` | Whether a dismissal in force, or a statement that it is not affected, answered it at the snapshot | Group; filter on one value |
| `move` | `moves` | `new`, `returned`, `fixed`, `dismissed`, `baseline`, `returned_after_gap`, `left_not_done` | Group; filter on any of them |
| `move` | `code_moves` | `opened`, `fixed` | Group; filter on either |
| `tier` | `code_findings` | The tier of the rule's weaknesses as rated now | Group |
| `series`, `method` | `code_findings`, `code_moves` | The analyzer series, by name; the testing method | Group on `code_findings`; filter on one value |
| `product` | All four | The product, by name | Filter on one value; left out on a code finding table, every product whose security testing material the asker reads |
| `branch_or_tag`, `variant` | All four | By name | Filter on one value, beside one product |
| `component`, `component_version` | `code_findings`, `code_moves` | A source package, by name or by a binary built from it; its version | Filter on one value; the version beside the name |
| `ecosystem` | `backlog`, `moves` | The type a package identifier names | Filter on one value or several, kept or left out |
| `component`, `purl` | `backlog`, `moves` | A component's name; a package identifier prefix | Filter on one value or several, kept or left out; one ending in `*` is a start (§ Names by their start) |
| `beneath` | All four | What sits at a component or under it | Filter on one value, beside one product, branch or tag and variant |
| `beneath_purl` | `backlog`, `moves` | What sits at a package or under it | Filter on one value, beside one product, branch or tag and variant |
| `beneath_version`, `beneath_ecosystem`, `beneath_namespace` | All four | Refines `beneath` | Filter on one value, beside `beneath` |

| Move | Direction | Counted as |
|---|---|---|
| `new` | In | In for the first time, other than through a build's first scan |
| `returned` | In | Back after having been in, a dismissal that lapsed or was withdrawn included |
| `baseline` | In | Brought by a build's first scan |
| `returned_after_gap` | In | Back after an upload that removed a sharp share of its build's inventory |
| `fixed` | Out | Out by a fix, and out ever since |
| `dismissed` | Out | Out by a dismissal in force or a statement that it is not affected, and out ever since |
| `left_not_done` | Out | Out by a closure that is no progress, or out and since back; refused by build date |

| Rule | Reason |
|---|---|
| `backlog` holds every open issue at a component; `dismissed` false is the burndown's backlog, and no filter is every open one, as the trend charts count | One table answers both, so the burndown and the trend agree on what is open |
| `moves` are the moves of the backlog `dismissed` false keeps | A dismissal is a move out of the burndown's backlog and no move of what is open |
| A first scan's baseline, a return after a gap and a departure not done are moves of their own, counted in no other | `new`, `returned`, `fixed` and `dismissed` keep the burndown's meaning, and the moves count each arrival and departure once |
| Each day's change in the backlog `dismissed` false keeps is its moves in less its moves out | Every departure is a move, so the bars and marks reconcile with the line (`design-docs/analytics-program.md` § Counts by identity) |
| A count of builds first scanned is no row of either table | A move is an issue at a component; a chart marks a first scan where it brought something |
| A severity filter keeps a band and every worse one; any other set is refused, naming the bands to send | The burndown narrows by its least band, which narrows its moves and floor alike |
| A move's band is the one its issue held: on the snapshot after a move in, and before a move out | Each move is counted in the band it moved in |
| `fix_released` and `dismissed` are booleans | The burndown holds whether a fixed version was out and whether a dismissal answered it, never the state of the rest |
| Every filter but `severity`, `move`, `component`, `purl` and `ecosystem` names one value | The computation reads one scope; a narrowing by package tests each component against every name or prefix |
| A component or a prefix left out narrows which occurrences count as one kept does, and keeps the burndown's identity and dismissal rules | It chooses the issues at components the computation reads, before anything is counted |
| The narrowings mean what the findings list's do (`design-docs/analytics-program.md` § Subtree trends) | One meaning of a subtree |
| `ecosystem` is the identifier prefix `pkg:<type>/`; beside `purl`, or as `none`, it is refused | A prefix narrows a burndown, and a component with no identifier is chosen by name |
| A name in `beneath` and its refinements is kept as typed, trimmed; every other value in lower case | A component's version and namespace are matched exactly |

### Build date

| Rule | Reason |
|---|---|
| By `built_at`, each build in the selection counts as its newest upload stating a build date at or before the period's end, and a period holds the sum over builds | The build date axis plots each build's exposure at the date its inventory states |
| A build with no upload by a period's end is in no count of it | It did not exist yet |
| Each upload's findings are its own, recorded when it was scanned; a replaced upload is counted as of its last scan | An upload replaced is never scanned again |
| A finding counts from the later of its upload's build date and the earlier of its issue's publication date and its first sighting here, or from the build date where the issue has none; an issue published and first seen after its upload was built moves as `new` in the period the earlier falls in, never as `baseline` | An issue disclosed after a build was made arrives when it was disclosed (REQ-54; `design-docs/analytics-program.md` § Build date axis) |
| `fix_released` and `dismissed` over `built_at` are refused, naming them | An upload's own findings hold neither at its build date |
| `severity` over `moves.built_at` is refused | By build date, new, returned and fixed carry a band and baseline and a return after a gap carry none |
| `left_not_done` over `moves.built_at` is refused where a condition names it; a count keeping it through an exclusion, or none, reads the other moves | A departure not done is no flow between two snapshots by build date |
| Moves by `built_at` count arrivals and fixes across the whole open set: `fixed` is an issue at a component the next upload no longer holds, and `dismissed` is always zero | An upload's findings are its scan's, dismissed or not |
| With neither `since` nor `last`, the first period starts on the day of the earliest build date in the selection | Day 0 of the axis is the first build |

### Code findings

| Rule | Reason |
|---|---|
| `code_findings` and `code_moves` are read only with a `since` or `last` | With neither, day 0 would be the oldest code finding's opening |
| A product named is read in alone; none named reads every product in use whose security testing material the asker reads | Home's figures read every product in one query (`design-docs/analysis-figures.md` § Figures across products) |
| A reader of a product named holding no security testing material in it is refused with 403, saying so; a product the asker cannot read at all, or nobody declared, holds no rows | A refusal tells the reader why nothing is drawn; an unread product answers as every query answers it (REQ-42) |
| `code_findings` breaks down one way at a time: `tier`, `series` or `method`; `code_moves` by `move` alone | The computation splits what is not fixed each way, never by two at once, and never what moved |
| A code finding is not fixed from when it opened until a person closes it as fixed | Absence closes nothing, and a decision answers it without closing it (`design-docs/analysis-statistics.md`) |
| The notes of both carry the analyzer changes in the periods and how many are no longer detected now | Neither is a row (`design-docs/analysis-statistics.md` § Analyzer markers) |

### Every

| Key of `every` | Text | Holds |
|---|---|---|
| `column` | `EVERY column` | A time column of the table read |
| `unit` | The unit after the column | `day`, `week` or `month` |
| `since` | `SINCE DATE '2026-03-01'` | The day the first period starts, today or earlier |
| `last` | `LAST n DAYS`, `LAST n WEEKS`, `LAST n MONTHS` | How many periods, the last ending today |

| Unit | A period | The first period | The last period | `last` takes | A chart starts on |
|---|---|---|---|---|---|
| `day` | One day, midnight to midnight UTC | Day 0 | Today | 1 to 730 | 30 |
| `week` | Seven days, ending on today and on every seventh day before it | Day 0 through the end of its week, what is left over | The seven days ending today | 1 to 104 | 12 |
| `month` | A calendar month in UTC, from the first through its last day | Day 0 through the end of its month | This month to date | 1 to 24 | 12 |

| Time column kind | A period holds |
|---|---|
| Snapshot: `as_of`, `backlog.built_at` | Its last snapshot, so a week is its last day's backlog, never seven days' |
| Event: `moved_at`, `moves.built_at`, `opened_at` | Every row whose moment falls in it |

| Rule | Reason |
|---|---|
| The column is required and is a time column of the table read; any other name is refused, naming the table's | Each time column is one clock |
| A week ends on the day it is dated by, the last one today; the first period holds what is left over | Periods end where the burndown's days end |
| A month starts on its first day whatever today is, so `LAST n MONTHS` starts on the first of the month n − 1 before this one | A month is a calendar month, read as a reader reads a calendar |
| A period is dated by its last day; this month, by today | As every chart dates a step |
| With neither `since` nor `last`, the first period starts on the day the earliest finding in the selection opened | The burndown's own day 0 |
| `since` and `last` together are refused | Each alone bounds the periods |
| `last` takes up to 730 days, 104 weeks or 24 months; a `since` more than 729 days back is moved to 729 days back, and the notes name the day used | The burndown is worked out over two years at most (`design-docs/analytics-program.md` § Day 0 and steps) |
| `LAST 24 MONTHS` reaches 731 days where today is the last day of its month and the two years hold a leap day; its first month then starts a day late, and `day_0` says so | Two years of months is the bound a reader asks; the window is the burndown's |
| The units are days, weeks and calendar months | Release over release is a current-state query grouped by `release` |
| A month of the burndown and the code finding trend is read from their days; by `built_at`, each build is read at the month's end; by `opened_at`, the database cuts a day to the last day of its month | One answer per day keeps a monthly chart of a daily trend in agreement with a daily one |
| Every period comes back, and every value of a breakdown in it, nothing as zero | A chart's axis has every day |
| A time column in `where` or `by` is refused | `every` bounds and groups it |
| `sort` and `limit` are refused | An answer comes in period order, values in the catalog's order, and its period bounds it |

### Notes

| Note | When | Holds |
|---|---|---|
| `day_0` | Every answer over time | The day the first period starts, as used |
| `chosen`, `more_chosen` | Every answer over `backlog` or `moves` keeping a component, a prefix or an ecosystem | The packages the names or prefixes kept, at most 20, and whether they kept more; leaving packages out names none |
| `analyzer_changes` | Every answer over `code_findings` or `code_moves` | The runs in the periods that changed what is compared, each naming its day, product, series, change and builds |
| `no_longer_detected` | As `analyzer_changes` | How many code findings in the selection a comparable run did not see, now |

| Rule | Reason |
|---|---|
| A note never says what a query did not ask for | Where a line aims, and from what, is the `PROJECT` clause's (§ Projection) |
| Added and done since day 0 are no column | They are running sums of `moves`, which a chart adds |

### Computation

| Rule | Reason |
|---|---|
| `backlog` and `moves` by `as_of` and `moved_at` call the burndown computation; by `built_at`, the build date trend's; `code_findings` and `code_moves`, the code finding computation's. The translator writes none of their SQL | Their shapes were chosen by measurement (`design-docs/analytics-measurements.md`), and one function keeps one answer |
| Queries of one request over the same selection and window work their computation out once (§ Queries asked together) | The burndown sheet and the trend charts ask a backlog and its moves; asked apart, each works the computation out |
| A `backlog` by `as_of` with no projection reads the burndown for its levels: only the moments still open at the end of its first period, and none of the first scans, the history before day 0 or the removals that tell a return from an inventory put right | A level at a period's end counts what is open then; the 12-week backlog of the chart estate took 363 ms against 594 on PostgreSQL (`design-docs/analytics-measurements.md` § Levels at period ends) |
| Every other read of the burndown reads it whole: `moves`, a projection, a backlog with no `since` or `last`, and one choosing packages by name or prefix | A move, a pace and a mark read what closed before the first period's end; day 0 with no `since` or `last` is the earliest moment read, and the packages a name chose are named from every moment read |
| By `built_at`, every period's end is a snapshot of every build in the selection | Unmeasured across two years of weeks |
| The selection is resolved after the asker is authorized and the query checked, through the scope every read resolves | `design-docs/access-enforcement.md` § Enforcement sites |
| A product, branch or tag or variant nothing matches, and one in a product the asker cannot read, contribute no rows, with no refusal | REQ-42: a held and an unheld name answer alike |
| A subtree's refusals are its own: across builds, a name the build does not hold, a name it holds as several components | They come after the build is authorized (`design-docs/analytics-program.md` § Subtree trends) |
| A band folds a severity word as every band count does: an unrated issue is medium | One band for one issue (`design-docs/findings-severity.md` § The rating in force) |

## Projection

`PROJECT` takes one count of a query over time to its targets at its best-fit
pace, and the answer carries the line drawn. The burndown's dotted line is this
clause.

```sql
PROJECT open TOWARD no_fix_yet, 0 AS at_this_pace
```

| Part | Holds | Absent |
|---|---|---|
| The count | A count of the query, by its column's name | Refused |
| `TOWARD` | One or more targets, each another count of the query or a whole number 0 or more | Refused |
| `PACE LAST n DAYS` or `WEEKS` | The latest days the pace is read over, 1 to 91 days or 1 to 13 weeks | Every day the query draws |
| `AS` | The line's name, under the rules a count's `as` keeps | `projected` |

| Projected | Pace read from |
|---|---|
| `backlog` by `as_of`, `dismissed` false | The projected count's fitted fall over the window, with `baseline`, `returned_after_gap`, `left_not_done`, and `returned` whose departure was inside the window taken out, in its bands |
| `code_findings` by `as_of` | The projected count's fitted fall over the window; the table has no marks, and its first day's count is the earliest start |

| Refused | Says |
|---|---|
| `moves` or `code_moves` | That a table of moves counts what moved in a period, and to project `backlog` or `code_findings` |
| `built_at` | That a pace is read day by day, and to read `as_of` |
| `open_findings` | To read `FROM backlog EVERY as_of DAY` |
| `GROUP BY` | That a projection draws one line, and to count each part with a `FILTER (WHERE …)` of its own |
| A projected count with a `FILTER (WHERE …)` of its own | To move its conditions into the query's `WHERE` |
| `backlog` not filtered to `dismissed` false | To add `dismissed = FALSE` |
| A `fix_released` filter on `backlog` | To leave it out, and to name that side as a target |
| No target, more targets than the values bound, a target named twice, a negative number, the count itself as a target, or a name that is no count | What to aim at instead |
| A pace past 91 days, below one, or in months | The range |
| An `as` that is a column already | To name the line something else |

| Rule | Reason |
|---|---|
| The pace is the least-squares slope of the count each day over the window, each day's count less what the moves taken out brought in through it, negated; a window of fewer than two counts has none | One day's batch does not swing it (`design-docs/analytics-program.md` § The projection) |
| The pace is read over the whole selection, never one count's part of it | The marks are counted by band alone; a part's marks are no column of `moves` |
| The answer's pace names the days read, the count at their start and at their end, and what the moves taken out brought in, net | A reader checks the rate against the line |
| A target is what its count holds on the last day | The burndown aims at today's floor |
| Each target is answered with the day the pace reaches it, where that is within ten years | A file and a screen say when, whichever target the line runs to |
| The line runs from today to the day the pace reaches the first target, or, where that is later, as far past today as the first period starts before it, a day at least | The chart widens by as much again as it draws, at most |
| The line has a point at the end of each period after today, and at its end | A weekly or monthly line is drawn on its own periods |
| No line where the pace does not converge or the count is at its first target | A line that never arrives draws nothing true |
| On `backlog`, the count and each target count say what they held at the start of the first period | The burndown's sentence names it; `code_findings` holds no count before its first day |
| Daily, weekly and monthly periods all project, the pace read per day | The pace is a day's, whatever the chart's period |

| Answer member | Holds |
|---|---|
| `measure`, `name`, `label` | The count projected; the line's name, and the name made readable |
| `start` | On `backlog`, the count at the start of the first period |
| `pace` | The days read, the count at their start and at their end, what the moves taken out brought in, net, the fitted pace a day, and whether it converges |
| `targets` | Each target in order: its count's name, its value today, its start on `backlog`, and the day it is reached |
| `points` | The line, a day and a count each, from today |

## Releases now

`code_releases` is the code findings each tagged release of one product holds
now, answered by the release line's own computation: the one the code
findings by release figure reads. It is read now, never over time, and only by a
reader of security testing material in the product.

```sql
SELECT release, released_on, COUNT(*) AS not_fixed,
       COUNT(*) FILTER (WHERE state = 'open') AS open
FROM code_releases WHERE product = 'sonic'
GROUP BY release, released_on ORDER BY release
```

| Column | Holds | Use |
|---|---|---|
| `release` | The tag, by name; its column's `labels` give the name a person reads where it differs | Group, first |
| `released_on` | The day it went out, where somebody said, and the day it was declared otherwise | Group |
| `tier` | The tier of the rule's weaknesses as rated now | Group; a count's own `where` |
| `state` | `open`, `dismissed`, `not-security`, `no-longer-detected`, as the code finding list spells them | A count's own `where`, one value |
| `product`, `variant`, `series`, `method`, `component`, `component_version` | The selection the code finding tables take, without a branch or a subtree | Filter on one value; `product` required |

| Rule | Reason |
|---|---|
| `GROUP BY release` comes first | A row is a release, or a release and a tier |
| `product` names exactly one | A release line is one product's tags |
| No `EVERY` and no `PROJECT` | A tag is one frozen point, answered today |
| A count names one `state`, and no `tier` beside it | A code finding on two builds in two states counts in both, and the computation splits states by release alone |
| Releases come in the order each went out; `ORDER BY release` or `released_on` states it, `DESC` reverses it, and `ORDER BY` a count orders by it | The axis is the sequence |
| Without `LIMIT`, the newest releases a chart plots by default; `LIMIT n` keeps the newest n in release order, and the first n in any other order, out of the most a chart plots, and is refused above that | The releases somebody compares are the recent ones, and a cut after ordering answers the release with the highest count |
| `LIMIT` counts releases: a release broken down by tier is a row for each tier | A release's tiers are one release |
| `truncated` says releases were left out, older ones or those past the limit | A cut answer says so |
| A release is listed once a run of a series in the selection was applied to one of its builds | A release never analyzed is absent, and one analyzed with nothing open is a row at zero |

## Opened over time

`EVERY opened_at DAY`, `WEEK` or `MONTH` divides `open_findings` by the day
each open finding opened. It is a count of what is open now, grouped also by period, so
every measure and breakdown of `open_findings` is offered.

```sql
SELECT opened_at, severity, COUNT(*) FROM open_findings EVERY opened_at WEEK LAST 12 WEEKS GROUP BY severity
```

| Rule | Reason |
|---|---|
| A finding closed since is in no period | `open_findings` holds what is open now |
| A component is its identifying name, at any version, and an issue at a component is in the period its earliest open finding opened in, with every later finding of it | A count by the day each opened is a trend (REQ-54): a version bump opens no new issue at a component, as the burndown sees no new arrival |
| An issue at a component whose earliest open finding opened before the first period is in no period | It opened before the window |
| The day a finding opened is its moment in UTC, cut to its day by the database (`design-docs/database.md` § Engine-specific code) | Each engine spells a day differently, and the statement groups by it |
| The day is a whole number of days since 1970-01-01, and a period is the number of the day it ends on | A number groups, compares and sorts alike on every engine |
| A month's last day is cut from the day by the database (`design-docs/database.md` § Engine-specific code); this month's period ends today | No portable expression turns a number of days into a calendar month |
| Every period from the first through today comes back, and every value of a breakdown met in any period, nothing as zero | A chart's axis has every period |
| With neither `since` nor `last`, the first period starts on the day the earliest finding counted opened, at most 729 days back | Findings opened earlier are in no period |
| More breakdown values than the groups bound is refused, naming the bound | Each value is a row in every period |
| `sort` and `limit` are refused, and `opened_at` names nothing in `by` or `where` | The answer comes in period order, and `every` bounds and groups the column |
| `as_of` and every other name in `EVERY` over `open_findings` is refused, naming `opened_at` | `open_findings` has one time column |

## Checking

A query is checked against the catalog before anything is read. A refusal is
422 and says what was wrong and what to send instead.

| Refused | Says |
|---|---|
| No measure, or a measure named twice | The measures there are |
| A breakdown named twice | To name each once |
| A name the catalog does not hold, as a measure, breakdown, filter or sort key | The names that would be accepted |
| A breakdown a measure does not support | The breakdowns that measure supports |
| A breakdown or filter on branch or tag, or on variant, without a `product` filter naming exactly one | To name one product |
| A field filtered twice, or a condition with no values | To send the values in one condition |
| A value of the wrong type: text for a boolean field, anything else for a text field | The type the field takes |
| A value outside a closed field's values, or an ecosystem not spelled as a package type | The values there are, or the spelling |
| A value named twice in one condition, after trimming and folding to lower case | To name each once |
| More breakdowns, or more values in one condition, than the bounds allow | The bound |
| A limit below one or above the groups bound | The range |
| A table the catalog does not list, or a measure it does not count | The tables, or the table's measure |
| `every` on `open_findings` naming any column but `opened_at`, or a table over time without it | To send `opened_at`, or to add it |
| A column `every` names that is no time column of the table, or a unit the column is not divided by | The table's time columns, or its units |
| A field a time column does not offer, such as `dismissed` over `built_at` | To leave the field out, or to read the other time column |
| `code_findings` or `code_moves` without `since` or `last`, `code_findings` broken down two ways, `code_moves` broken down by anything but `move` | What to add, or the breakdown it takes |
| A subtree on a code finding table with no product named | Conditions on product, branch or tag and variant |
| `since` and `last` together, a `since` that is no date or is after today, a `last` past its bound | One of them, a date, or the bound |
| A breakdown the table does not group by, or a time column in `by` or `where`, `opened_at` included | The table's breakdowns, or that `every` groups and bounds it |
| A filter the table does not take, more or fewer than one value in a selection field, a refinement of `beneath` without it, `ecosystem` beside `purl` or as `none` | The filters the table takes, or one value |
| A `*` before a value's end, a `component` start under three characters, a `purl` start without `pkg:`, a type and a slash or with a version or qualifiers, or a `*` in `component` on a code finding table | A start such as `linux-image-*`, or the whole name (§ Names by their start) |
| Values left out of a field the catalog does not mark `excludes` | The other value of a boolean, the bands to send, the closed values to keep, or the one value to keep (§ Values left out) |
| Every value of a closed field left out | To leave out fewer |
| A severity filter over time that is not a band and every worse one | The bands to send |
| `sort` or `limit` over time, `opened_at` included | To leave them out |
| A count's own `where` on a field it does not take, or naming a field twice; an `as` that is no name, repeats a column, or is shared | The fields it takes, or to name each once (§ Counts) |
| `project` where it cannot run | § Projection lists each refusal |

| Rule | Reason |
|---|---|
| The asker is authorized first and the query checked next; no name in it is resolved on its own | A product, branch or tag and variant are compared inside the statement that carries visibility |
| A name is looked up, never parsed | A name holding SQL is a name the catalog does not hold |
| Text values are compared trimmed and in lower case; true and false as one and zero | The forms the statement compares |
| Only the checker makes a checked query, and only a checked query becomes a statement | |

## The statement

One statement, three levels deep, built through the query builder from the
catalog's own expressions.

1. The open findings the asker reads, grouped on their own columns: the product, the issue, the component, and every breakdown a finding row holds (branch or tag, variant, fix state, exploited, held), filtered on every filter it holds, a product, branch or tag and variant by name, counting the findings in each group.
2. Those groups joined to what the other fields read, the issue and the product's rating, the component, the catalog's names, filtered on those fields, grouped by the breakdowns and counted for each measure.
3. The groups ordered and cut at the limit and one more, which says whether the answer was cut.

| Rule | Reason |
|---|---|
| The findings are grouped on their own columns before anything else is joined | One issue sits at many occurrences (`design-docs/analytics.md` § Computed on demand) |
| Every identifier is the catalog's and quoted; every value is a bound parameter | REQ-66 |
| A condition leaving values out is `NOT IN` where its kept form is `IN`, at the same level | Every column a filter reads holds a value, so `NOT IN` drops nothing it should keep; it costs what no filter costs (`design-docs/analytics-measurements.md` § Values left out) |
| `release` left out also keeps findings on tags alone | A release is a tag |
| `component` is read at the first level against one subquery: the components holding the name, `UNION` the components a build of a product the reader reads stated under it, read as a derived table | Each half is one indexed lookup, the stated names one build at a time; MySQL runs a `UNION` directly under `IN` again for each finding (`design-docs/analytics-measurements.md` § Names by their start) |
| A `component` start is `LIKE` with the text escaped, `%` appended and `ESCAPE '#'` stated, the pattern a bound value | Every engine takes that clause; a backslash escape does not parse on MySQL and MariaDB, and SQLite has no default escape (`design-docs/database-queries.md` § Pattern matching) |
| An expression a statement groups by carries no placeholder | PostgreSQL matches a grouped expression to its select by its text |
| The first level always keys on the product | A product's own rating decides a band, and the counting unit is per product |
| A closed field sorts in its catalog order; `release` by the day each tag went out, carried to the third level as a column of its own; the rest by value; ties by every breakdown in turn | A chart reads severity worst first and releases in sequence, and two engines answer one order |
| `release` joins the tag a build is on, at the second level, keeping tags alone | A finding knows its build, and its build its branch or tag |
| With no sort, `release` orders the groups where it is a breakdown, and otherwise the first measure, most first | A cut answer keeps the largest groups, or the releases asked |
| Over `opened_at`, the first level also groups by the day number each finding opened and the period it ends, and the second by the period | A period is a group like any other, filled with zeros after |
| A package identifier's type is cut by the one expression the database package spells per engine | No portable function cuts text at a character (`design-docs/database.md` § Engine-specific code) |
| The finding kinds are the ones Statistics reads (`design-docs/kinds.md` § Consumers) | A code finding is never added to a dependency count |

## Visibility

The translator adds visibility; a query cannot write it.

| Rule | Reason |
|---|---|
| The open findings come from the finding store, already narrowed to the products the asker holds anything on and the visibilities read in each, as one call | REQ-42 and REQ-43: a count is a disclosure with the details removed |
| Every condition a query adds narrows further | No clause the translator writes can widen what the store returned |
| A product the asker cannot read holds nothing: naming it answers exactly as naming one never declared, zero or no groups, and no refusal | REQ-42: a held and an unheld name answer alike, so a query is no directory |
| A non-person is refused; a person reading nothing in any product is answered zero, or no groups | The rule every read follows (`design-docs/access-enforcement.md` § Enforcement sites) |
| An administrator counts only what they were granted | Administering grants no reading |
| A table over time reads with the asker's subject, its marks, floor, projection and chosen packages included | REQ-43: the burndown narrows every read it makes |

A test asks for totals, a filter on severity, a breakdown by product and its
file as readers of each visibility, of one product, of every product and of
nothing, and fails on any count, group or file row reaching an undisclosed
finding or an unseen product. Another asks for a product the reader cannot
see and one never declared, alone and beside a branch or a variant, unbroken
and by product and severity, and fails unless the two answers are the same in
everything but the query each states, which is the asker's own words, and
their files hold the same rows. The first test also leaves a component out,
and fails unless each role counts its own total less what that component holds
in what it reads. Another leaves out a product the reader cannot see, and fails
unless the answer is the reader's total. Another leaves out a name stated only
in a product the reader cannot read, and fails unless the reader's answer is
its total while a reader of that product loses the component. Another keeps
and leaves out a start in a product the reader cannot read, now and over time,
and fails unless the reader counts nothing of it and is named no package of it
as chosen, while a reader of that product is.

Over time, a test asks `backlog` by day and by week and `moves` by day as
readers of each visibility, of one product, of every product and of nothing,
and their files, and fails on any count reaching an undisclosed finding; an
unseen product and one never declared answer alike but for the query each
states. Another
counts open findings by `opened_at` as a reader of every visibility, of one
issue and of nothing. Another asks `code_findings` and `code_moves` and their
files as each role, with a product named and with none, and fails unless a
reader of the product holding no security testing material is refused with
403 before a subtree's name is resolved, a reader outside the product is
answered no rows, and a reader of security testing material nowhere is
answered zeros across products.

## Bounds

Three settings bound one query, and a fourth the queries one request asks
together; each refuses zero or negative. The first three are read on every
query and by the catalog, the fourth on every request asking queries
together.

| Setting | Bounds | Shipped |
|---|---|---|
| `query.max-groups` | The groups one answer holds, and the largest limit a query may ask | 500 |
| `query.max-filter-values` | The values one condition names | 50 |
| `query.max-breakdowns` | The breakdowns one query asks for | 3 |
| `query.max-per-request` | The queries one request asks together | 20 |

| Rule | Reason |
|---|---|
| A query asking past a bound is refused | A silently smaller answer reads as complete |
| An answer matching more groups than its limit is cut at the limit and says so | |
| Measures and filters on different fields are bounded by the catalog's size | Each name appears once |
| An answer over a table over time is bounded by its periods, never by `query.max-groups` | 730 days by four bands by two values at most, or one series each |
| An answer over `opened_at` holds at most `query.max-groups` values of its breakdowns, each in every period | Its breakdowns are open sets, such as products |

## Queries asked together

`POST /v1/queries` answers several queries in one request, each as
`POST /v1/query` answers it, in the order sent. A screen sends the queries of
the charts it draws at once in one request.

| Rule | Reason |
|---|---|
| Each query the schema takes is read, checked and answered on its own, with the asker authorized once for the request; a query the schema refuses, such as one with an unknown member, refuses the request | One query's refusal is no answer about another's; the schema is checked over the whole body before any query is read |
| A refused query is answered in its place with the status and the words `POST /v1/query` refuses it with | A screen shows one chart's failure beside the others |
| A burndown, a trend by build date or a code finding trend over the same selection and window, or the code findings of one product's releases, with the same subject, is worked out once and read by every query of the request asking it | A backlog and its moves are one computation, and a release line and its tiers are one read |
| Every burndown of a request carries the floor where any query of the request splits by `fix_released`, whatever its selection | A query not splitting by fix answers the same with the floor or without it; a request holds one screen's charts |
| Every burndown of a request is read whole where any query of the request reads `moves` or a projection by `as_of` or `moved_at`, whatever its selection; otherwise each backlog reads its levels alone, and two over one selection and window by different units each read their own | A backlog answers the same from a whole burndown, so a backlog and its moves stay one computation |
| Shared work lives as long as the request, and nothing is kept after it | Nothing stored can go stale |
| The queries of a request are answered side by side, each computation started once | On a server engine a screen waits for its slowest chart, as it did sending each apart |
| A request past `query.max-per-request` queries answers the first that many; each query past them is refused with 422, and the answer states the cap | The client sends those again at the cap stated |
| A request with no query, or more than 100, is refused, and the cap takes no value above 100 | A refusal is answered for each query past the cap, so what a request may hold bounds its answer |
| The client holds the queries asked in one task and sends them together, at most the cap the server last stated, the shipped one until it has | A screen mounts its charts in one render |

## The answer table

One shape for every chart: columns, rows, whether the answer was cut, and
notes.

| Part | Holds |
|---|---|
| Columns | Over time, the time column first; the breakdowns, then the counts, each with its name, kind (text, boolean, count, or date), the label a screen heads it with, and, on a breakdown with words of their own, a label for each value |
| Rows | One row per group, or per period and value of each breakdown, each value in its column's kind; a count of moves is null where the period holds nothing to compare against |
| Projection | Where the query projects, what § Projection lists |
| Truncated | Whether more groups matched than the limit let through; never over time |
| Notes | The limit in force, the one asked for or the groups bound, cut or not; over time, no limit, and what § Notes lists |
| Query | The query as a tree, as sent or as its text wrote it: the values in the order written, before a band filter is put in the ladder's order |

A date is written as 2026-03-31. A day, a week or a month is dated by its last
day, and this month by today.

| Null count | Where |
|---|---|
| Every count of `code_moves` | A period holding the first day of the trend, which has no day before it |
| A count of `moves` by `built_at` reading any move but `baseline` | The first period, which no earlier snapshot precedes |

| Rule | Reason |
|---|---|
| A count summing a move the period cannot compare is null, never a sum missing a day | Zero would say nothing came in or got fixed, which is a wrong answer |
| A chart draws null as a gap, and a table as a dash | Nothing to compare against is said, never drawn as zero |

| Value labels | From |
|---|---|
| A closed field's values, such as a band, a move or a tier | The catalog's words for each |
| A `release` breakdown of open findings or of `code_releases` | The spelling each tag is shown by, where it differs from its name; a breakdown by release names one product, and only tags the answer holds are read |

A breakdown value is never empty: every finding has a band, a product, a
branch or tag, a variant, an ecosystem or `none`, and a fix state, and a
finding on a branch is in no `release` group.

## Files

The same query answers as CSV or JSON (REQ-50), through the same check,
visibility and bounds, as `design-docs/analytics-exports.md` describes files.

| Rule | Reason |
|---|---|
| A file is a read, fetched by a link | A plain download link fetches it |
| The link carries the query's JSON, URL-encoded, in one parameter, or its text in another; never both | One query, one answer, whatever the format |
| The parameter is read as strictly as a body: an unknown member, a second value or a malformed one is refused | A link and a body accept the same trees |
| A query past 4,096 characters in a link is refused, naming fewer filter values or the query form; text past 4,096 characters is refused wherever it is sent | Percent-encoding can triple JSON, and a load balancer commonly refuses a request line past 16 KiB |
| An empty or absent parameter is refused | A file answers a stated query |
| The operation's declaration refuses a caller before the parameter is read | Authorization comes before any name is resolved (REQ-42) |
| A file states its query, as JSON, the text where it was sent as text, and whether the limit cut it | What narrowed a file is stated in it |
| A file over time also states day 0, said as the day the earliest finding opened or as moved from the day asked where either is true; where the query projects, what the count and each target count held at day 0's start, the pace, and each target with the day it is reached; the packages a name chose; and on a code finding table, how many are no longer detected and each analyzer change | A file read later says what its line aimed at |
| A null count is an empty cell | A file says it was not counted, never zero |
| The answer is read whole before the first byte | It is bounded by the groups setting |

## Limits

| Limit | Detail |
|---|---|
| Tables over time | `backlog` and `moves` are the burndown's and the build date trend's, `code_findings` and `code_moves` the code finding computation's. Time to fix and triage latency are their screens' own reads |
| Trend flows beside dismissed issues | The trend charts draw the backlog with dismissed issues in it beside the moves of the backlog without them: a dismissal is no bar, the fix of a dismissed issue is in no bar, and a dismissal that lapses is drawn as a return |
| A first scan bringing nothing | A first scan is marked where its baseline holds something; one bringing nothing new to the selection is no mark, since no move counts builds first scanned |
| Charts reading endpoints | The other security testing figures and the remaining analytics screens read their own endpoints |
| No decision state | Whether a group is undecided, waiting, agreed or lapsed is defined over every occurrence of an issue at a component (`design-docs/findings-queries.md` § Decision state filters), and no field reads it |
| No conversion | No operation turns a text into a tree without running it, or a tree into a text; an answer and a file state the tree its text wrote. The chart builder writes a tree's text itself, held to the parser by a shared fixture (`design-docs/interface-chart-builder.md` § Tests) |
| Unmeasured at full size | The statement has not been timed against the full-size fixture; the analytics measurements cover the trend and burndown shapes, not this one, nor a period by `opened_at` or a snapshot by `built_at` |
| One projection a query | A query projects one count; a second line is a second query |
| No projection by build date | A pace by `built_at` would be read across uploads at their build dates, which are no days of moves; unmeasured whether one would be honest |
| No conditions on a code finding count | `code_findings` splits by one of tier, series and method at a time, so a count's own conditions on it would read two splits at once |
| Retired catalog entries count | As in every count over findings, a retired product's open findings are in the answer |
| A start only | A value ending in `*` is the one pattern: no `*` elsewhere, no ending or contained text, and no other wildcard character |
| No start in the findings list | The findings list's component and package filters take whole names and prefixes, a `*` matched as itself |
| One condition a field, joined by AND | A query keeps some values of a field or leaves some out, never both; `OR` and a negation of a whole condition are not offered |
| A component's stated names from readable products only | A `component` filter matches a name a build stated only in the products the reader reads, so a name stated only in an unread product leaves nothing out |
| The ecosystem is read per group from the component | A component's type is cut from its identifier on every query; nothing stores it |
