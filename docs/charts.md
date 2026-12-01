# Chart queries

A chart query counts what is open now among the findings you may read, grouped
the way you ask. It is a JSON object naming measures, breakdowns, filters, a
sort and a limit, every name from the catalog the server publishes.
The server checks it, adds your visibility and answers a table. Nobody writes
SQL.

The JSON object is the only form a query takes; there is no text syntax.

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
| `columns` | The breakdowns, then the measures, each with its name and kind: `text`, `boolean` or `count` |
| `rows` | One row per group, each value in its column's kind |
| `truncated` | Whether more groups matched than the limit let through |
| `notes.limit` | The limit in force: the one asked for, or the deployment's bound |

Every response also carries a `$schema` link, left out of the examples here.

## Query requests

```bash
curl -X POST "$OPENPSIRT/v1/query" \
  -H "Authorization: Bearer $OPENPSIRT_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"measures": ["findings"], "by": ["severity"]}'
```

## A file of the answer

`GET /v1/query.csv` and `GET /v1/query.json` answer the same query as a file.
The `query` parameter holds the query's JSON, URL-encoded, so a plain link
fetches it. A query past 4,096 characters is refused; send fewer filter values,
or run it with `POST /v1/query`. The file states the query it answers and
whether the limit cut it.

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

## Worked examples

Each answer is from a small estate of two products, `mine` and `theirs`, read
by somebody who reads every finding in `mine`.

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

## Refusals

A query the server cannot answer is refused with 422 before anything is read,
naming the first thing wrong and what to send instead.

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
| A file link with no `query`, malformed JSON, an unknown key, or two JSON values | One JSON object, URL-encoded, in `query` |
| A file link whose query is longer than 4,096 characters | Fewer filter values, or `POST /v1/query` |

A product you cannot read holds nothing for you: naming it answers exactly as
naming one never declared: zero, or no groups. A pipeline's key is refused with 403.
