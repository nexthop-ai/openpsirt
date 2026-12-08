# Chart queries

A chart query counts what is open now among the findings you may read, grouped
the way you ask, by when it opened, or the backlog, its moves and code findings over time. It is a JSON object naming measures, breakdowns, filters, a
sort and a limit, every name from the catalog the server publishes, or the same
query written as text in a small part of SQL.
The server checks it, adds your visibility and answers a table. No SQL reaches
the database from a caller: the text is read into the JSON object, and checked
as that object is.

## A first trend

The chart builder, under Analytics as "Build a chart", writes a query from a
form and draws its answer. It opens on a trend: open findings by severity,
every week of the last 12, in the scope picked.

1. From picks what is counted: Open findings, New and fixed findings, Code findings, or New and fixed code findings. The line under it says what that is.
2. Over picks when: Now, on Open findings alone, or Every day, Every week or Every month; the other tables are read over periods only. A period draws a line over time; on Open findings it counts what was open as each day, week or month ended. Beside a period, by picks the date counted by, such as Scan date or Build date, and Last how many periods.
3. By splits the count: a series, bar or slice per value, such as one per severity.
4. Where keeps only what matches, such as one product, or critical and high.
5. Show draws the answer. A dimmed type says what to change to get it; one that needs only Over changed is changed by pressing it.

The row of examples above the form starts from a common chart in one press:
open findings by severity every week, new against fixed, what is open now by
ecosystem, the burndown, open findings by build date, and code findings. Each
replaces the chart on the screen. Copy link keeps a chart; there is no saving.

Every change in the form rewrites the query's text, and text written by hand
runs on Run or Ctrl+Enter and fills the form. The opening chart, as text:

```sql
SELECT as_of, severity, COUNT(*) FROM backlog
EVERY as_of WEEK LAST 12 WEEKS GROUP BY severity
```

| Part | Says |
|---|---|
| `SELECT as_of, severity, COUNT(*)` | The answer's columns: the period, the breakdown, then the count |
| `FROM backlog` | The table: open findings over time |
| `EVERY as_of WEEK` | One row per week, by calendar date, a week dated by its last day |
| `LAST 12 WEEKS` | The last 12 of them, the last ending today |
| `GROUP BY severity` | One series per band; the columns `SELECT` names before `COUNT`, but the `EVERY` column |

Narrowed to one product, critical and high only, by day:

```sql
SELECT as_of, severity, COUNT(*) FROM backlog
WHERE product = 'mine' AND severity IN ('critical', 'high')
EVERY as_of DAY LAST 30 DAYS GROUP BY severity
```

Findings fixed each calendar month of the last year, this month to date:

```sql
SELECT moved_at, COUNT(*) FROM moves WHERE move = 'fixed'
EVERY moved_at MONTH LAST 12 MONTHS
```

What is open now, with no `EVERY`, the ten largest ecosystems:

```sql
SELECT ecosystem, COUNT(*) FROM open_findings
GROUP BY ecosystem ORDER BY COUNT(*) DESC LIMIT 10
```

## The tables

A query reads one table. `open_findings` answers what is open now; the others
answer over time and need `EVERY`.

### Open findings

| | |
|---|---|
| Name | `open_findings` |
| One row | An open finding you may read: one component at one occurrence in one build |
| Time column | `opened_at`, the day the finding opened |
| Answers | What is open now, by any breakdown; what is open now by the week it opened; release over release |
| Breaks down by | `severity`, `product`, `ecosystem`, `fix_state`, `exploited`, `held`, and `branch_or_tag`, `variant` and `release` beside one product |
| Filters on | Each of those, and `component` |

```sql
SELECT fix_state, COUNT(DISTINCT issue) FROM open_findings
WHERE severity = 'critical' GROUP BY fix_state
```

Everything but the kernel, every version of its package:

```sql
SELECT severity, COUNT(*) FROM open_findings
WHERE product = 'sonic' AND component NOT IN ('linux-image-*') GROUP BY severity
```

### Open findings over time

| | |
|---|---|
| Name | `backlog` |
| One row | An issue at a component open at a snapshot, once however many builds hold it |
| Time columns | `as_of`, each day's end; `built_at`, each build as its newest upload by build date left it, an issue counted from the later of that date and the earlier of its publication date and its first sighting here |
| Answers | How many are open, and how that moves; the burndown with `dismissed = FALSE` |
| Breaks down by | `severity`, `fix_released`, `dismissed`; by `built_at`, `severity` alone |

```sql
SELECT as_of, fix_released, COUNT(*) FROM backlog
WHERE dismissed = FALSE EVERY as_of WEEK LAST 26 WEEKS GROUP BY fix_released
```

### New and fixed findings

| | |
|---|---|
| Name | `moves` |
| One row | A move of an issue at a component into or out of the backlog no dismissal answers |
| Time columns | `moved_at`, the day it moved; `built_at`, the build date it came with, or the earlier of its publication date and its first sighting here where that is later |
| Answers | What arrives and what leaves each period: `new`, `returned`, `fixed`, `dismissed`, `baseline`, `returned_after_gap`, `left_not_done` |
| Breaks down by | `move`, `severity`; by `built_at`, `move` alone |

```sql
SELECT moved_at, move, COUNT(*) FROM moves
WHERE move IN ('new', 'fixed') EVERY moved_at WEEK LAST 12 WEEKS GROUP BY move
```

### Code findings

| | |
|---|---|
| Name | `code_findings` |
| One row | A code finding not fixed at a snapshot, once however many builds hold it |
| Time column | `as_of`, each day's end |
| Answers | How much security testing found and nobody fixed, by tier, series or method |
| Breaks down by | One of `tier`, `series`, `method` |
| Needs | `SINCE` or `LAST`, and reading security testing material |

```sql
SELECT as_of, tier, COUNT(*) FROM code_findings
EVERY as_of WEEK LAST 12 WEEKS GROUP BY tier
```

### New and fixed code findings

| | |
|---|---|
| Name | `code_moves` |
| One row | A code finding opened or fixed, on the day it moved |
| Time column | `moved_at` |
| Answers | Whether code findings are fixed as fast as they open |
| Breaks down by | `move`: `opened`, `fixed` |
| Needs | `SINCE` or `LAST`, and reading security testing material |

```sql
SELECT moved_at, move, COUNT(*) FROM code_moves
EVERY moved_at WEEK LAST 12 WEEKS GROUP BY move
```

### Code findings by release

| | |
|---|---|
| Name | `code_releases` |
| One row | A code finding not fixed on a build of a tagged release, once however many of its builds hold it, counted now |
| Time column | None: read now, never with `EVERY` |
| Answers | What each release still holds from security testing, by tier or by state |
| Breaks down by | `release` first, then `released_on` or `tier` |
| Needs | A condition on `product` naming one, and reading security testing material |

A count's own `FILTER` names one `state` (`open`, `dismissed`, `not-security`,
`no-longer-detected`) or `tier` values, never both. Without `LIMIT` the answer
is the newest 12 releases. `LIMIT n` counts releases, each a row or a row for
each tier: it keeps the first n in the order asked, out of the newest 50.
`truncated` says releases were left out.

```sql
SELECT release, COUNT(*) AS not_fixed, COUNT(*) FILTER (WHERE state = 'open') AS open
FROM code_releases WHERE product = 'mine' GROUP BY release ORDER BY release
```

## Credentials

A query is a person's read. Send it from a signed-in session, or with a
personal token as a bearer token: create one while signed in with
`POST /v1/tokens`. A pipeline's API key is refused.

```bash
export OPENPSIRT=https://openpsirt.example.com
export OPENPSIRT_TOKEN=...   # a personal token
```

## The catalog

The catalog lists every measure, every field a query breaks down by or filters
on, the values a closed field takes, and this deployment's bounds on one query.

```bash
curl -H "Authorization: Bearer $OPENPSIRT_TOKEN" "$OPENPSIRT/v1/query/catalog"
```

| Measure | Counts |
|---|---|
| `findings` | Open findings: one component at one occurrence in one build |
| `issues_at_components` | Open issues at components, each once however many occurrences, once in each product; by `release` or `opened_at`, a component at two versions is one |
| `issues` | Distinct issues with an open finding |
| `components` | Distinct components with an open finding |

| Field | Values | Break down | Filter |
|---|---|---|---|
| `severity` | `critical`, `high`, `medium`, `low`; an unrated issue counts as `medium` | Yes | Yes |
| `product` | Product names; one you cannot read holds nothing | Yes | Yes, one or several |
| `branch_or_tag` | Branch and tag names | Beside a `product` filter naming one | Beside a `product` filter naming one |
| `variant` | Variant names | Beside a `product` filter naming one | Beside a `product` filter naming one |
| `ecosystem` | The type a package identifier names, such as `deb`, `golang` or `pypi`; `none` without one | Yes | Yes |
| `fix_state` | `fixed`, `none`, `unscheduled`, `unknown`, `awaiting_package` | Yes | Yes |
| `exploited` | `true`, `false` | Yes | Yes |
| `held` | `true`, `false`: whether a person or a team holds the finding | Yes | Yes |
| `release` | The product's tags; groups come in the order the tags went out | Beside a `product` filter naming one | Beside a `product` filter naming one |
| `component` | Component names: the name a component holds, or one a build stated it under, at any version; one ending in `*` is a start of names | No | Yes, one or several |

### Values left out

`NOT IN`, or `"exclude": true` on a condition, leaves the values out and keeps
the rest. One component can hold most of an image's findings.

| Field | Left out |
|---|---|
| `severity` on `open_findings`, and in a count's own `FILTER` on any table | The other bands |
| `severity` filtering `backlog` or `moves` | Refused, naming the bands to send |
| `exploited`, `held`, `fix_released`, `dismissed` | Refused, naming the other value |
| `fix_state`, `product`, and `move` on `moves` | The other values |
| `branch_or_tag`, `variant` | The product's other branches and tags, or variants, beside one product kept |
| `release` | The product's other tags; a finding on a branch is in no release |
| `ecosystem` on `open_findings` | The other ecosystems, `none` included |
| `component` | Components holding none of the names |
| `component`, `purl` and `ecosystem` on `backlog` and `moves` | Components none of the names or prefixes choose; one with no identifier is chosen by no prefix, so it is kept; `none` is refused |
| `product`, `branch_or_tag`, `variant` and `beneath` over time, and the code finding tables' filters | Refused, naming the value or values to keep |

A product left out names no one product, so `branch_or_tag`, `variant` and
`release` beside it are refused. Leaving out every value of a closed field is
refused.

### Names by their start

A `component` or `purl` value ending in `*` chooses every name or package
identifier starting with the text before it, kept with `IN` or left out with
`NOT IN`. Each kernel version is a package name of its own, so one start
covers all of them.

| Value | Chooses |
|---|---|
| `component` `'linux-image-*'` | Every component whose name, or a name a build you read stated it under, starts with `linux-image-` |
| `purl` `'pkg:deb/debian/linux-image-*'` on `backlog` and `moves` | Every package whose identifier, with the version and qualifiers cut, starts with `pkg:deb/debian/linux-image-` |

| Rule | Detail |
|---|---|
| Where | `component` on `open_findings`, `backlog` and `moves`; `purl` on `backlog` and `moves`. The catalog marks each such field `wildcard` |
| Position | The `*` stands last; one anywhere else is refused |
| Length | A `component` start holds three or more characters; a `purl` start holds `pkg:`, the type and a slash, with no version or qualifiers |
| Capitals | Ignored, as for a whole name |
| Other characters | Each matches itself: `%`, `_`, `#` and `\` are no wildcards |
| `chosen` | Over time, names the packages a start kept |

Everything but the kernel over twelve weeks:

```sql
SELECT as_of, COUNT(*) FROM backlog
WHERE product = 'sonic' AND component NOT IN ('linux-image-*') EVERY as_of WEEK LAST 12 WEEKS
```

Release over release, the twelve latest:

```sql
SELECT release, COUNT(*) FROM open_findings WHERE product = 'sonic'
GROUP BY release ORDER BY release DESC LIMIT 12
```

What is open now by the week it opened, `opened_at` divided by `EVERY`. A
period counts what opened in it and is still open; an issue at a component is
in the period its earliest open finding opened in, whatever version came
later:

```sql
SELECT opened_at, severity, COUNT(*) FROM open_findings
EVERY opened_at WEEK LAST 12 WEEKS GROUP BY severity
```

## Over time

Four more tables answer over time. None is stored: the server works each out
from the history when asked, `backlog` and `moves` with the burndown's rules.

| Table | One row for | `COUNT(*)` counts |
|---|---|---|
| `backlog` | Each issue at a component open at a snapshot; `dismissed` says whether a dismissal answered it | `issues_at_components` |
| `moves` | Each move of an issue at a component into or out of the backlog no dismissal answers | `moves` |
| `code_findings` | Each code finding not fixed at a snapshot | `code_findings` |
| `code_moves` | Each code finding opened or fixed | `code_moves` |

A query over one names `every`, which divides a time column into days, weeks
or calendar months. Each period comes back as a row, and each value of a breakdown in it,
with nothing in it as zero; the time column comes first.

| Key of `every` | Holds | Left out |
|---|---|---|
| `column` | `as_of` or `built_at` on `backlog`, `moved_at` or `built_at` on `moves`, `opened_at` on `open_findings`, `as_of` on `code_findings`, `moved_at` on `code_moves` | Refused |
| `unit` | `day`, `week` or `month`; a week is the seven days ending on its last day, the last one today; a month is a calendar month in UTC, this one to date; each is dated by its last day, the current one today | Refused |
| `since` | The day the first period starts, today or earlier; one more than 730 days back reads the last 730 | The day the earliest finding opened, or by `built_at` the earliest build date; on `code_findings` and `code_moves`, one of `since` and `last` is required |
| `last` | How many periods, the last ending today: up to 730 days, 104 weeks or 24 months; `LAST 12 MONTHS` starts on the first of the month 11 before this one | |

| Column | Holds | Use |
|---|---|---|
| `as_of` | The day a `backlog` or `code_findings` row was read at; a week or a month holds its last day | `every` |
| `built_at` | On `backlog`, each build as its newest upload by build date left it at the period's end, an issue counted from the later of that date and the earlier of its publication date and its first sighting here; on `moves`, the build date a move came with, or that earlier date where it is later | `every` |
| `moved_at` | The day a move happened; a week or a month holds every move in it | `every` |
| `severity` | `critical`, `high`, `medium`, `low` | Break down `backlog` and `moves`; filter either as a band and every worse one: `["critical", "high"]` |
| `fix_released` | `true` where a fixed version was out | Break down or filter `backlog` |
| `dismissed` | `true` where a dismissal answered the issue at the component | Break down or filter `backlog` |
| `move` | `new`, `returned`, `fixed`, `dismissed`, `baseline` (a first scan's; by `built_at`, an issue published and first seen after its upload was built is `new` at the earlier of the two instead), `returned_after_gap`, `left_not_done` (out by a closure that is no progress, or out and since back; refused by `built_at`) on `moves`; `opened`, `fixed` on `code_moves` | Break down or filter `moves` and `code_moves` |
| `tier`, `series`, `method` | The rule's tier, the analyzer series, the testing method | Break down `code_findings`, one at a time; filter either code finding table on `series` or `method` |
| `ecosystem`, `component`, `purl` on `backlog` and `moves` | One value or several, kept or left out; a `component` or `purl` ending in `*` is a start (§ Names by their start) | Filter |
| `product`, `branch_or_tag`, `variant`, `beneath` and its refinements, and `component` and `component_version` on the code finding tables | One value each | Filter; the code finding tables take `component`, `component_version`, `beneath` and its refinements but `beneath_purl` |

The burndown reads `backlog` with `dismissed = false`; the trend charts read it
with no filter, every open issue at a component.

What is left in one product, critical and high, by band and fix, from 1 March:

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

```json
{
  "query": {
    "from": "backlog",
    "every": {"column": "as_of", "unit": "day", "since": "2026-03-01"},
    "measures": ["issues_at_components"],
    "by": ["severity", "fix_released"],
    "where": [
      {"field": "product", "values": ["mine"]},
      {"field": "severity", "values": ["critical", "high"]},
      {"field": "dismissed", "values": [false]}
    ]
  },
  "columns": [
    {"name": "as_of", "kind": "date"},
    {"name": "severity", "kind": "text"},
    {"name": "fix_released", "kind": "boolean"},
    {"name": "issues_at_components", "kind": "count"}
  ],
  "rows": [
    ["2026-03-01", "critical", true, 0],
    ["2026-03-01", "critical", false, 0],
    ["2026-03-01", "high", true, 1],
    ["2026-03-01", "high", false, 1],
    ["2026-03-01", "medium", true, 0]
  ],
  "truncated": false,
  "notes": {"day_0": "2026-03-01"}
}
```

The rows are cut here. `notes` carries the day 0 the periods start from, and
`chosen` names the packages a `component` or `purl` filter matched. The pace
and where it takes the backlog come from `PROJECT`, in `projection` (§ The
answer).

| Rule | Detail |
|---|---|
| Breakdowns | `severity`, `fix_released` and `dismissed` on `backlog`; `move` and `severity` on `moves`; one of `tier`, `series` and `method` on `code_findings`; `move` on `code_moves` |
| By `built_at` | `fix_released` and `dismissed` are refused, and on `moves`, `severity` and the move `left_not_done` |
| The catalog's `label` and `summary` | The name a screen shows `open_findings` by and one line saying what it answers, as each table states its own |
| The catalog's `over_time` | The table counting what `open_findings` counts now, over time: `backlog` |
| The catalog's time columns | Each states `lacks`, the fields of its table a query over it may neither break down by nor filter on |
| The catalog's units | Each unit `every` divides by, with `label` for a series by it, `periods` for a count of it, `most`, the largest `last` it takes, and `window`, the `last` a chart starts on |
| The catalog's tables | Each states `one_breakdown`, whether a query of it breaks down one way at most, and `windowed`, whether `every` names `since` or `last` |
| `code_findings`, `code_moves` | Need a `since` or `last`. With a `product` filter, a reader of the product who does not read its security testing material is refused with 403; with none, every product whose security testing material you read is counted. `notes` carries `analyzer_changes`, each run that changed what is compared, and `no_longer_detected`, how many a comparable run did not see now |
| `sort`, `limit` | Refused; rows come in the order of the periods |
| A product you cannot read | No rows, as one never declared |
| Running totals | Added and done since day 0 are running sums of `moves`: add `new` and `returned`, and `fixed` and `dismissed` |

## The query object

```json
{
  "measures": ["issues"],
  "by": ["ecosystem", "fix_state"],
  "where": [
    {"field": "severity", "values": ["critical", "high"]},
    {"field": "product", "values": ["sonic"]},
    {"field": "branch_or_tag", "values": ["main"]},
    {"field": "variant", "values": ["broadcom"]}
  ],
  "sort": {"by": "issues", "descending": true},
  "limit": 10
}
```

| Key | Holds | Left out |
|---|---|---|
| `measures` | One or more measure names; each becomes a column after the breakdowns | Refused |
| `by` | Breakdown names, in the order the columns take | One row of totals |
| `where` | One condition per field: `field`, `values`, and `exclude`, true where the values are left out. A finding holding any value passes, or with `exclude` fails; every condition holds | Nothing filtered |
| `sort` | `by`, a breakdown or measure of the query, and `descending` | The first measure, most first |
| `limit` | The most groups answered, from 1 to the deployment's bound | The bound |

A text value is a string and a boolean value is `true` or `false`. Text values
are compared trimmed and in lower case.

## The query as text

The same query, written as SQL over one table: `open_findings`, one row per
open finding you may read, or `backlog`, `moves`, `code_findings` or
`code_moves` with an `EVERY` clause.

```sql
SELECT ecosystem, fix_state, COUNT(DISTINCT issue)
FROM open_findings
WHERE severity IN ('critical', 'high') AND product = 'sonic'
  AND branch_or_tag = 'main' AND variant = 'broadcom'
GROUP BY ecosystem, fix_state
ORDER BY COUNT(DISTINCT issue) DESC
LIMIT 10
```

```sql
SELECT moved_at, move, COUNT(*) FROM moves WHERE product = 'sonic'
EVERY moved_at WEEK LAST 12 WEEKS GROUP BY move
```

Every keyword does what it does in SQL, but a `component` or `purl` value
ending in `*`, which is a start of names (§ Names by their start). Anything else
SQL offers is refused, naming the character it starts at.

| Text | Does | JSON |
|---|---|---|
| `SELECT` columns, then aggregates | The answer's columns, in that order | `by`, then `measures` |
| `COUNT(*)` | Counts findings; on `backlog` issues at components, on `moves` moves, on `code_findings` code findings, on `code_moves` their moves | `findings`, `issues_at_components`, `moves`, `code_findings`, `code_moves` |
| `COUNT(DISTINCT issue)` | Counts distinct issues | `issues` |
| `COUNT(DISTINCT component)` | Counts distinct components | `components` |
| `COUNT(DISTINCT product, issue, component)` | Counts issues at components, once in each product | `issues_at_components` |
| `COUNT(*) FILTER (WHERE severity = 'high') AS high` | A filtered count: only what its own conditions keep, on top of the query's `WHERE`, in a column of its own name | A count's `where` and `as` |
| `AS name` after a count | The count's column name: a lower-case letter, then lower-case letters, digits and underscores, 60 at most | A count's `as` |
| `PROJECT open TOWARD no_fix_yet, 0 PACE LAST 28 DAYS AS at_this_pace` | Where the pace takes one count, and the day it reaches each target; after `EVERY`. `PACE` narrows the days the pace is fitted over | `project` |
| `FROM open_findings`, `FROM backlog`, `FROM moves`, `FROM code_findings`, `FROM code_moves` | The one table | `from` |
| `EVERY as_of DAY`, `EVERY moved_at WEEK`, `EVERY opened_at MONTH` | Divides the time column into periods; this product's own, not SQL | `every` |
| `SINCE DATE '2026-03-01'` | The first period starts that day | `every.since` |
| `LAST 12 WEEKS` | The last 12 periods, in EVERY's unit: `DAYS`, `WEEKS` or `MONTHS` | `every.last` |
| `WHERE` conditions joined by `AND` | Keeps rows every condition holds for | `where` |
| `column = 'value'`, `column IN ('a', 'b')` | Keeps rows holding the value, or one of them | One condition's `values` |
| `column NOT IN ('a', 'b')` | Keeps rows holding none of the values | One condition's `values`, with `exclude` |
| `TRUE`, `FALSE` | A boolean value | `true`, `false` |
| `GROUP BY` | One group per combination of the columns; the same columns as `SELECT` | `by` |
| `ORDER BY` one column or aggregate, `ASC` or `DESC` | Orders the groups; `ASC` where neither is written | `sort` |
| `LIMIT n` | At most n groups | `limit` |

| Rule | Detail |
|---|---|
| Capitals | Keywords and column names match regardless of capitals |
| Text values | In single quotes; a quote inside one is written twice: `'it''s'`. No space at either end |
| `GROUP BY` | Names exactly the columns `SELECT` names before its aggregates |
| `branch_or_tag`, `variant` | Need `product = '…'` naming one product in `WHERE` |
| No `ORDER BY` | In release order where `release` is grouped; otherwise largest first by the first aggregate |
| No `LIMIT` | Every group; a query matching more groups than the deployment's bound is refused, asking for a `LIMIT` |
| One statement | One closing `;` at most |
| Length | 4,096 characters at most |
| `EVERY` | After `WHERE`, before `GROUP BY`; its column needs no `GROUP BY`; no `ORDER BY` or `LIMIT` beside it |
| A count's own `FILTER` | Names only the fields the catalog marks `counted`; a severity there keeps the bands named, or leaves them out, never a band and every worse one; a true or false field is never left out |
| A measure counted twice | Each count but one needs its own `AS` |
| `PROJECT` | On `backlog` by `as_of` with `dismissed = FALSE` and no `fix_released` filter, or on `code_findings` by `as_of`, with no `GROUP BY`; the projected count holds no `FILTER` of its own; each target is another count or a whole number; the pace is 1 to 91 days or 1 to 13 weeks, every day the query draws where `PACE` is left out |

Not offered, each refused by name: `OR`, `NOT` anywhere but in `NOT IN`,
comparisons other than `=`, `IN` and `NOT IN` (`<>`, `!=`, `<`, `LIKE`,
`BETWEEN`, `IS NULL`), `JOIN` and other tables,
subqueries, `WITH`, `UNION`, `HAVING`, `OFFSET`, `SELECT *`, `AS` anywhere
but after a count or a projection, functions
other than `COUNT`, a second `ORDER BY` key, double-quoted identifiers,
comments, and a second statement.

## The answer

```json
{
  "query": {"measures": ["findings"], "by": ["severity"]},
  "columns": [{"name": "severity", "kind": "text"}, {"name": "findings", "kind": "count"}],
  "rows": [["high", 3], ["low", 3], ["critical", 1]],
  "truncated": false,
  "notes": {"limit": 500}
}
```

| Part | Holds |
|---|---|
| `columns` | Over time, the step first; the breakdowns, then the measures, each with its name, kind (`text`, `boolean`, `count` or `date`) and `label`; a breakdown with words of its own carries `labels`, one per value, such as a tag's shown name for a release |
| `rows` | One row per group, each value in its column's kind; a count of moves is `null` where the period holds nothing to compare against |
| `projection` | Where the query projects: the count projected, the line's name, the pace read (`days`, the count at their start as `from` and at their end as `to`, what moves that are no work brought in, net, as `marks`, and `per_day`, the best-fit fall a day of each day's count less the marks so far), each target with its value today and the day it is reached, and the line's points from today |
| `truncated` | Whether more groups matched than the limit let through |
| `notes.limit` | The limit in force: the one asked for, or the deployment's bound. Not over time |
| `query` | The query answered, as JSON members: the one its text wrote where it was sent as text |

Every response also carries a `$schema` link, left out of the examples here.

## Query requests

```bash
curl -X POST "$OPENPSIRT/v1/query" \
  -H "Authorization: Bearer $OPENPSIRT_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"measures": ["findings"], "by": ["severity"]}'
```

As text, alone in `text`:

```bash
curl -X POST "$OPENPSIRT/v1/query" \
  -H "Authorization: Bearer $OPENPSIRT_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"text": "SELECT severity, COUNT(*) FROM open_findings GROUP BY severity"}'
```

## A file of the answer

`GET /v1/query.csv` and `GET /v1/query.json` answer the same query as a file.
The `query` parameter holds the query's JSON, URL-encoded, so a plain link
fetches it; the `text` parameter holds its text instead. A link carries one of
the two. A query past 4,096 characters is refused: send fewer filter values,
or run its JSON with `POST /v1/query`; text is held to 4,096 characters
wherever it is sent. The file states the query it answers, as JSON
and as the text sent, and whether the limit cut it.

```bash
curl -G "$OPENPSIRT/v1/query.csv" \
  -H "Authorization: Bearer $OPENPSIRT_TOKEN" \
  --data-urlencode 'query={"measures": ["findings"], "by": ["severity"]}' \
  -o findings-by-severity.csv
```

The link that request follows:

```text
/v1/query.csv?query=%7B%22measures%22%3A%20%5B%22findings%22%5D%2C%20%22by%22%3A%20%5B%22severity%22%5D%7D
```

As text:

```bash
curl -G "$OPENPSIRT/v1/query.csv" \
  -H "Authorization: Bearer $OPENPSIRT_TOKEN" \
  --data-urlencode 'text=SELECT severity, COUNT(*) FROM open_findings GROUP BY severity' \
  -o findings-by-severity.csv
```

## The list behind a count

Click a bar, point, slice or cell of a chart drawn from chart queries, or a
count in its table, and the list behind that count opens: each move with the
issue, component, build and run that moved it, the upload that run read, why
it closed and which dismissal answered it; each issue at a component on the
backlog at that snapshot; each one open now; or each code finding, with its
rule, file and line. By build date, a move is an issue in one period's snapshot
and not the one before, or the reverse, and an issue published and first seen
after its build is new in the period of the earlier. A focused chart steps through its
points with the arrow keys, and Enter opens one.

Drag across days of a chart of moves, on either panel of the burndown, and the
list explains the change: "Open fell from 140 on 2026-03-01 to 128 on
2026-03-04 (−12)", with what left the line beside what joined it. Fixed,
dismissed and left not done leave it; new, returned, first scans and returns
after a gap join it. What joined less what left is the line's change, first
scans and the rest the chart marks included, under the chart's own filters. On
a backlog line with no moves beside it, a drag compares the two snapshots at its
ends: what joined the later one and what left it.

The list opens headed by what it counts, the filters it was counted under, and
a link back to the chart. Above the rows, it spreads them by component, build,
upload or rescan, severity and day, the largest first; click one to narrow the
rows to it. The rows are grouped by component, the largest first, and a column
every row shares is said once above them instead.

A run is named with the upload it was the first to read, linked to what that
upload changed, or as a rescan where an earlier run read the same upload. A
run from before OpenPSIRT recorded what runs read, or whose upload failed
after it read it, shows alone, and says so on hover.

`GET /v1/query/counted` answers the same list a page at a time, and
`GET /v1/query/counted.csv` and `.json` as a file. It takes the query as
`text` or `query`, the count's column as `count`, the period the answer writes
as `from`, a last period of a range of moves as `through`, and each breakdown
value of the series as `value`, `field:value`. The list's `count` is the
chart's number for the same cell, worked out by the same computation.

```bash
curl -G "$OPENPSIRT/v1/query/counted" \
  -H "Authorization: Bearer $OPENPSIRT_TOKEN" \
  --data-urlencode 'text=SELECT moved_at, move, COUNT(*) FROM moves EVERY moved_at DAY LAST 30 DAYS GROUP BY move' \
  --data-urlencode 'from=2026-03-02' \
  --data-urlencode 'value=move:fixed'
```

`change=true` with `from` and `through` answers the change instead: every move
of those days, `moved` counting each kind, or on `backlog` the issues that
joined or left the count between the two snapshots. On `moves` and `backlog`
the answer holds `summaries`, and `narrow=component:<key>` keeps the rows at a
summary's key; `grouped=true` adds the rows grouped by component.

```bash
curl -G "$OPENPSIRT/v1/query/counted" \
  -H "Authorization: Bearer $OPENPSIRT_TOKEN" \
  --data-urlencode 'text=SELECT moved_at, COUNT(*) FROM moves EVERY moved_at DAY LAST 30 DAYS' \
  --data-urlencode 'change=true' \
  --data-urlencode 'from=2026-03-02' \
  --data-urlencode 'through=2026-03-04' \
  --data-urlencode 'narrow=severity:critical'
```

A count of a code finding table needs the security testing material it counts:
a product named whose material you do not read is refused with 403. A range of
`backlog` without `change`, or of `code_findings`, is refused, because each
count there is one snapshot.

## Worked examples

Each answer is from a small estate of two products, `mine` and `theirs`, read
by somebody who reads every finding in `mine`. Each query is shown as JSON and
as text; both answer the same.

Open findings by severity, unfiltered:

```json
{"measures": ["findings"], "by": ["severity"]}
```

```sql
SELECT severity, COUNT(*) FROM open_findings GROUP BY severity
```

```json
{
  "query": {"measures": ["findings"], "by": ["severity"]},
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

```sql
SELECT ecosystem, fix_state, COUNT(DISTINCT issue)
FROM open_findings
WHERE severity IN ('critical', 'high') AND product = 'mine' AND branch_or_tag = 'master'
GROUP BY ecosystem, fix_state
ORDER BY COUNT(DISTINCT issue) DESC
LIMIT 10
```

```json
{
  "query": {
    "measures": ["issues"],
    "by": ["ecosystem", "fix_state"],
    "where": [
      {"field": "severity", "values": ["critical", "high"]},
      {"field": "product", "values": ["mine"]},
      {"field": "branch_or_tag", "values": ["master"]}
    ],
    "sort": {"by": "issues", "descending": true},
    "limit": 10
  },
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

```sql
SELECT product, COUNT(DISTINCT component) FROM open_findings WHERE exploited = TRUE GROUP BY product
```

```json
{
  "query": {"measures": ["components"], "by": ["product"], "where": [{"field": "exploited", "values": [true]}]},
  "columns": [{"name": "product", "kind": "text"}, {"name": "components", "kind": "count"}],
  "rows": [["mine", 1]],
  "truncated": false,
  "notes": {"limit": 500}
}
```

### The burndown

The Findings burndown sheet is two queries and a display, and opens whole in
the chart builder. The first is what is open each day since day 0, by band and
with no fix yet, projected at its best-fit pace over every day drawn:

```sql
SELECT as_of, COUNT(*) AS open,
       COUNT(*) FILTER (WHERE severity = 'critical') AS critical,
       COUNT(*) FILTER (WHERE severity = 'high') AS high,
       COUNT(*) FILTER (WHERE severity = 'medium') AS medium,
       COUNT(*) FILTER (WHERE severity = 'low') AS low,
       COUNT(*) FILTER (WHERE fix_released = FALSE) AS no_fix_yet
FROM backlog WHERE product = 'mine' AND dismissed = FALSE
EVERY as_of DAY SINCE DATE '2026-11-01'
PROJECT open TOWARD no_fix_yet, 0 AS at_this_pace
```

The second is each day's moves, one filtered count a move, with what was added
and what was done:

```sql
SELECT moved_at,
       COUNT(*) FILTER (WHERE move = 'new') AS new,
       COUNT(*) FILTER (WHERE move = 'returned') AS returned,
       COUNT(*) FILTER (WHERE move = 'fixed') AS fixed,
       COUNT(*) FILTER (WHERE move = 'dismissed') AS dismissed,
       COUNT(*) FILTER (WHERE move = 'baseline') AS first_scan,
       COUNT(*) FILTER (WHERE move = 'returned_after_gap') AS returned_after_a_gap,
       COUNT(*) FILTER (WHERE move = 'left_not_done') AS left_not_done,
       COUNT(*) FILTER (WHERE move IN ('new', 'returned')) AS added,
       COUNT(*) FILTER (WHERE move IN ('fixed', 'dismissed')) AS done
FROM moves WHERE product = 'mine'
EVERY moved_at DAY SINCE DATE '2026-11-01'
```

| Drawn | From |
|---|---|
| Open, each band, No fix yet | The first query's columns, each named by its `AS` made readable |
| At this pace, dotted | The first answer's `projection.points`; the line runs to `no_fix_yet` and stops there |
| The pace | The best-fit rate the line falls over every day drawn, a least-squares slope, with first scans, returns after a gap, departures left not done and the returns they pair with taken out, so one day's batch does not swing it |
| The day the floor is reached | `projection.targets[0].reached_on` |
| New and returned above a zero line, fixed and dismissed below it | The second query's columns, the display setting fixed and dismissed below zero |
| First scan, Returned after a gap and Left not done as dashed rules | The display marking `first_scan`, `returned_after_a_gap` and `left_not_done` |
| Added and done since day 0 | The display drawing `added` and `done` as running totals in a third panel |

Turning "Stop at no fix" off sends the first query with `TOWARD 0` alone.

## Refusals

A query the server cannot answer is refused with 422, naming the first thing
wrong and what to send instead. Every refusal comes before anything is read,
except text without `LIMIT` matching too many groups. A query sent as text is
refused for the same mistakes as the JSON it writes, and for the rules of the
syntax.

| Refused | Send instead |
|---|---|
| No measure | At least one measure the catalog lists |
| A measure, breakdown, filter or sort key the catalog does not hold | One the catalog lists; the refusal names them |
| A measure or breakdown named twice | Each once |
| A breakdown a measure does not support | One of the breakdowns the catalog lists for that measure |
| More breakdowns than the deployment allows | Fewer; the catalog states the bound |
| A breakdown or filter on `branch_or_tag` or `variant` without a `product` filter naming exactly one | A condition on `product` naming one product |
| A `product`, `branch_or_tag` or `variant` key beside `measures` | A condition on that field in `where` |
| A field filtered twice | Its values in one condition |
| A condition with no values, or more than the deployment allows | At least one, and no more than the catalog's `filter_values` |
| A value named twice in one condition | Each once |
| Text for a boolean field, or anything but text for a text field | `true` or `false`, or a string |
| A value outside a closed field's values | One of the values the catalog lists |
| An ecosystem not spelled as a package type | A letter, then letters, digits, dots, pluses or dashes, or `none` |
| A sort key that is none of the query's breakdowns or measures | One of them |
| A limit below 1 or above the deployment's bound | A limit in that range, or none |
| A file link with no `query` or `text`, malformed JSON, an unknown key, or two JSON values | One JSON object, URL-encoded, in `query`, or the text in `text` |
| A file link carrying both `query` and `text` | One of them |
| A file link whose query is longer than 4,096 characters | Fewer filter values, or `POST /v1/query` |
| Text the syntax does not offer, a string left open, or a token out of place | What the refusal names at its character, counted from one |
| Text with a column selected and not grouped by, or grouped by and not selected | The same columns in `SELECT` and `GROUP BY` |
| Text without `LIMIT` matching more groups than the deployment's bound | A `LIMIT`, or narrower conditions |
| Text longer than 4,096 characters | Fewer filter values |
| `text` beside `measures` or another key of the object | The text alone, or the object without it |
| `backlog`, `moves`, `code_findings` or `code_moves` without `every`, or `every` on `open_findings` naming anything but `opened_at` | `every` on those tables, or `opened_at` |
| A column `every` does not divide, a unit other than `day`, `week` or `month`, or `since` beside `last` | The table's time column, `day`, `week` or `month`, one bound |
| A field its time column does not offer, such as `dismissed` by `built_at` | The field left out, or the other time column |
| `code_findings` or `code_moves` without `since` or `last`, `code_findings` broken down two ways, `code_moves` broken down by anything but `move`, or `beneath` on either with no product | What the refusal names |
| A severity filter over time that skips a band | Every band from `critical` down to the least kept |
| Values left out of a field that only keeps | What the refusal names: the other value, the bands or values to keep, or the one value |
| Every value of a closed field left out | Fewer values left out |
| A `*` before the end of a `component` or `purl` value, a `component` start under three characters, a `purl` start without `pkg:`, a type and a slash or with a version or qualifiers, or a `*` in `component` on a code finding table | A start such as `'linux-image-*'` or `'pkg:deb/debian/linux-image-*'`, or the whole source package name |
| A breakdown over time the table does not offer, `sort` or `limit` over time, `opened_at` included | The table's breakdowns; rows come in period order |
| `COUNT(DISTINCT …)` on `backlog`, `moves`, `code_findings` or `code_moves` | `COUNT(*)` |
| A count's own `FILTER` on a field the catalog does not mark `counted`, or on a field its time column does not offer | A field the catalog marks `counted`, or the condition moved to the query's `WHERE` |
| An `AS` that is not a lower-case name, repeats a column of the table or another count's name, or a measure counted twice without names | A name of lower-case letters, digits and underscores, once in the answer |
| `PROJECT` on `moves` or `code_moves` | `backlog` or `code_findings`, which hold a level |
| `PROJECT` by `built_at`, or on `open_findings` | `FROM backlog EVERY as_of DAY` |
| `PROJECT` beside `GROUP BY` | One line: each part counted with a `FILTER (WHERE …)` of its own |
| `PROJECT` of a count with its own `FILTER` | Its conditions moved to the query's `WHERE` |
| `PROJECT` on `backlog` without `dismissed = FALSE`, or with a `fix_released` filter | `dismissed = FALSE`, and the `fix_released` side named as a target |
| No target, a target named twice, a negative number, the projected count as its own target, or a name that is no count | A count of the query or a whole number |
| A pace past 91 days or 13 weeks, below one, or in months | A pace in that range |
| `code_releases` without a `product` condition naming one, without `GROUP BY release` first, or with `EVERY` or `PROJECT` | One product, `release` as the first breakdown, and neither |
| A `code_releases` count naming several states, or a state beside a tier breakdown | One state a count, or the tiers without states |
| `LIMIT` on `code_releases` below 1 or above 50 | A limit in that range, or none for the newest 12 |

A product you cannot read holds nothing for you: naming it answers exactly as
naming one never declared: zero, or no groups. A pipeline's key is refused with 403.
