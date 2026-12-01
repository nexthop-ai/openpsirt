# Chart queries

A chart query counts what is open now among the findings you may read, grouped
the way you ask, or the backlog and its moves over time. It is a JSON object naming measures, breakdowns, filters, a
sort and a limit, every name from the catalog the server publishes, or the same
query written as text in a small part of SQL.
The server checks it, adds your visibility and answers a table. No SQL reaches
the database from a caller: the text is read into the JSON object, and checked
as that object is.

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
| `issues_at_components` | Open issues at components, each once however many occurrences, once in each product |
| `issues` | Distinct issues with an open finding |
| `components` | Distinct components with an open finding |

| Field | Values | Break down | Filter |
|---|---|---|---|
| `severity` | `critical`, `high`, `medium`, `low`; an unrated issue counts as `medium` | Yes | Yes |
| `product` | Product names; one you cannot read holds nothing | Yes | Yes, one or several |
| `branch_or_tag` | Branch and tag names | Beside a `product` filter naming one | Beside a `product` filter naming one |
| `variant` | Variant names | Beside a `product` filter naming one | Beside a `product` filter naming one |
| `ecosystem` | The type a package identifier names, such as `deb`, `golang` or `pypi`; `none` without one | Yes | Yes |
| `fix_state` | `fixed`, `none`, `unscheduled`, `unknown` | Yes | Yes |
| `exploited` | `true`, `false` | Yes | Yes |
| `held` | `true`, `false`: whether a person or a team holds the finding | Yes | Yes |

## Over time

Two more tables answer over time. Neither is stored: the server works each out
from the findings' history when asked, with the burndown's rules.

| Table | One row for | `COUNT(*)` counts |
|---|---|---|
| `backlog` | Each issue at a component open, and answered by no dismissal, at each day's end | `issues_at_components` |
| `moves` | Each move of an issue at a component into or out of the backlog | `moves` |

A query over either names `every`, which divides its time column into days or
weeks. Each period comes back as a row, and each value of a breakdown in it,
with nothing in it as zero; the time column comes first.

| Key of `every` | Holds | Left out |
|---|---|---|
| `column` | `as_of` on `backlog`, `moved_at` on `moves` | Refused |
| `unit` | `day` or `week`; a week is dated by its last day, the last one today | Refused |
| `since` | The day the first period starts, today or earlier | The day the earliest finding opened |
| `last` | How many periods, the last ending today: up to 730 days or 104 weeks | |

| Column | Holds | Use |
|---|---|---|
| `as_of` | The day a `backlog` row was read at; a week holds its last day | `every` |
| `moved_at` | The day a move happened; a week holds every move in it | `every` |
| `severity` | `critical`, `high`, `medium`, `low` | Break down `backlog`; filter either as a band and every worse one: `["critical", "high"]` |
| `fix_released` | `true` where a fixed version was out | Break down or filter `backlog` |
| `move` | `new`, `returned`, `fixed`, `dismissed`, `baseline` (a first scan's), `returned_after_gap` | Break down or filter `moves` |
| `product`, `branch_or_tag`, `variant`, `ecosystem`, `component`, `purl`, `beneath` and its refinements | One value each | Filter |

What is left in one product, critical and high, by band and fix, from 1 March:

```json
{
  "from": "backlog",
  "measures": ["issues_at_components"],
  "by": ["severity", "fix_released"],
  "where": [
    {"field": "product", "values": ["mine"]},
    {"field": "severity", "values": ["critical", "high"]}
  ],
  "every": {"column": "as_of", "unit": "day", "since": "2026-03-01"}
}
```

```json
{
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
  "notes": {
    "day_0": "2026-03-01",
    "start": 2,
    "start_no_fix": 1,
    "rate": {"days": 14, "done": 3, "added": 1, "per_day": 0.14, "converging": true},
    "toward": [
      {"target": "no_fix_floor", "count": 1, "reached_on": "2026-03-23"},
      {"target": "zero", "count": 0, "reached_on": "2026-04-06"}
    ]
  }
}
```

The rows are cut here. On a daily backlog, `notes` carries what was in it at
day 0's start, the latest 14 days' pace, and where that pace takes it: the
no-fix floor, what has no fixed version today, then zero, each with
`reached_on` where it is reached. `chosen` names the packages a `component` or
`purl` filter matched.

| Rule | Detail |
|---|---|
| Breakdowns | `severity` and `fix_released` on `backlog`; `move` on `moves` |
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
| `where` | One condition per field: `field` and the `values` kept. A finding holding any value passes; every condition holds | Nothing filtered |
| `sort` | `by`, a breakdown or measure of the query, and `descending` | The first measure, most first |
| `limit` | The most groups answered, from 1 to the deployment's bound | The bound |

A text value is a string and a boolean value is `true` or `false`. Text values
are compared trimmed and in lower case.

## The query as text

The same query, written as SQL over one table: `open_findings`, one row per
open finding you may read, or `backlog` or `moves` with an `EVERY` clause.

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

Every keyword does what it does in SQL. Anything else SQL offers is refused,
naming the character it starts at.

| Text | Does | JSON |
|---|---|---|
| `SELECT` columns, then aggregates | The answer's columns, in that order | `by`, then `measures` |
| `COUNT(*)` | Counts findings; on `backlog` issues at components, on `moves` moves | `findings`, `issues_at_components`, `moves` |
| `COUNT(DISTINCT issue)` | Counts distinct issues | `issues` |
| `COUNT(DISTINCT component)` | Counts distinct components | `components` |
| `COUNT(DISTINCT product, issue, component)` | Counts issues at components, once in each product | `issues_at_components` |
| `FROM open_findings`, `FROM backlog`, `FROM moves` | The one table | `from` |
| `EVERY as_of DAY`, `EVERY moved_at WEEK` | Divides the time column into periods; this product's own, not SQL | `every` |
| `SINCE DATE '2026-03-01'` | The first period starts that day | `every.since` |
| `LAST 12 WEEKS` | The last 12 periods, in EVERY's unit | `every.last` |
| `WHERE` conditions joined by `AND` | Keeps rows every condition holds for | `where` |
| `column = 'value'`, `column IN ('a', 'b')` | Keeps rows holding the value, or one of them | One condition's `values` |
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
| No `ORDER BY` | Largest first by the first aggregate |
| No `LIMIT` | Every group; a query matching more groups than the deployment's bound is refused, asking for a `LIMIT` |
| One statement | One closing `;` at most |
| Length | 4,096 characters at most |
| `EVERY` | After `WHERE`, before `GROUP BY`; its column needs no `GROUP BY`; no `ORDER BY` or `LIMIT` beside it |

Not offered, each refused by name: `OR`, `NOT`, comparisons other than `=` and
`IN` (`<>`, `<`, `LIKE`, `BETWEEN`, `IS NULL`), `JOIN` and other tables,
subqueries, `WITH`, `UNION`, `HAVING`, `OFFSET`, `SELECT *`, `AS`, functions
other than `COUNT`, a second `ORDER BY` key, double-quoted identifiers,
comments, and a second statement.

## The answer

```json
{
  "columns": [{"name": "severity", "kind": "text"}, {"name": "findings", "kind": "count"}],
  "rows": [["high", 3], ["low", 3], ["critical", 1]],
  "truncated": false,
  "notes": {"limit": 500}
}
```

| Part | Holds |
|---|---|
| `columns` | Over time, the step first; the breakdowns, then the measures, each with its name and kind: `text`, `boolean`, `count` or `date` |
| `rows` | One row per group, each value in its column's kind |
| `truncated` | Whether more groups matched than the limit let through |
| `notes.limit` | The limit in force: the one asked for, or the deployment's bound. Not over time |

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
  "columns": [{"name": "product", "kind": "text"}, {"name": "components", "kind": "count"}],
  "rows": [["mine", 1]],
  "truncated": false,
  "notes": {"limit": 500}
}
```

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
| `backlog` or `moves` without `every`, or `every` on `open_findings` | `every` on `backlog` and `moves` alone |
| A column `every` does not divide, a unit other than `day` or `week`, or `since` beside `last` | The table's time column, `day` or `week`, one bound |
| A severity filter over time that skips a band | Every band from `critical` down to the least kept |
| A breakdown over time the table does not offer, `sort` or `limit` over time | The table's breakdowns; rows come in period order |
| `COUNT(DISTINCT …)` on `backlog` or `moves` | `COUNT(*)` |

A product you cannot read holds nothing for you: naming it answers exactly as
naming one never declared: zero, or no groups. A pipeline's key is refused with 403.
