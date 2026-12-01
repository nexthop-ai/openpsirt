# Chart queries

The query language charts are drawn from: the query tree, the catalog its names
come from, the checker, the statement a query becomes, the answer table, and
its files.

Satisfies REQ-17, REQ-30, REQ-42, REQ-43, REQ-50, REQ-66, REQ-71, REQ-74, REQ-91.

REQ-91: a chart can be built from a query of this language, naming measures, breakdowns and
filters from the catalog; the server checks it, translates it and adds the
reader's visibility, and no caller writes SQL.

## Contents

- [The query tree](#the-query-tree)
- [The text syntax](#the-text-syntax)
- [The catalog](#the-catalog)
- [Checking](#checking)
- [The statement](#the-statement)
- [Visibility](#visibility)
- [Bounds](#bounds)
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
| `measures` | One or more measure names; each becomes a column after the breakdowns | Refused |
| `by` | Breakdown names, in the order the answer's columns take | One row of totals |
| `where` | Conditions, one per field: `field`, a filter name, and `values`, the values kept. A finding holding any value passes; every condition holds | Nothing filtered |
| `sort` | `by`, a breakdown or measure of the same query, and `descending`, true for most first | The first measure, most first |
| `limit` | The most groups answered, from 1 to the groups bound | The groups bound |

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

The text form a query takes is a strict subset of SQL: every keyword it uses
does what it does in SQL, anything else SQL offers is a parse error, and it
writes nothing the tree cannot hold.

```ebnf
query     = "SELECT" , columns , "FROM" , "open_findings" ,
            [ "WHERE" , condition , { "AND" , condition } ] ,
            [ "GROUP" , "BY" , name , { "," , name } ] ,
            [ "ORDER" , "BY" , key , [ "ASC" | "DESC" ] ] ,
            [ "LIMIT" , integer ] , [ ";" ] ;
columns   = { name , "," } , aggregate , { "," , aggregate } ;
aggregate = "COUNT" , "(" , ( "*" | "DISTINCT" , name , { "," , name } ) , ")" ;
condition = name , ( "=" , literal | "IN" , "(" , literal , { "," , literal } , ")" ) ;
key       = name | aggregate ;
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

### The source table

`open_findings` is one row per open finding the reader may read: one
component at one occurrence in one build (REQ-17), as a view granted to the
reader would hold it.

| Column | Type | Use |
|---|---|---|
| `severity` | Enumeration: `critical`, `high`, `medium`, `low`, in that order | Select, group, filter, order |
| `fix_state` | Enumeration: `fixed`, `none`, `unscheduled`, `unknown`, in that order | Select, group, filter, order |
| `product`, `ecosystem` | Text | Select, group, filter, order |
| `branch_or_tag`, `variant` | Text | Select, group, filter, order, beside `product` filtered to exactly one value |
| `exploited`, `held` | Boolean | Select, group, filter, order |
| `issue`, `component` | The issue and the component a row is at | Counted only |

An enumeration orders by its declared order, as a SQL enumerated type does.
Text compares regardless of capitals, as under a case-insensitive collation.

### Keywords

| Keyword | Meaning here | Same as SQL |
|---|---|---|
| `SELECT` | The answer's columns: the grouped columns, then the aggregates, in the order written | Yes |
| `FROM open_findings` | The one source | Yes |
| `WHERE` | Keeps the rows every condition holds for, before grouping | Yes |
| `AND` | Both conditions hold | Yes |
| `=` | The column equals the literal | Yes |
| `IN (…)` | The column equals one of the literals | Yes |
| `GROUP BY` | One group per distinct combination of the named columns | Yes |
| `COUNT(*)` | The rows in a group: findings | Yes |
| `COUNT(DISTINCT issue)` | The distinct issues in a group | Yes |
| `COUNT(DISTINCT component)` | The distinct components in a group | Yes |
| `COUNT(DISTINCT product, issue, component)` | The distinct issues at components, per product | Yes, in MySQL's and MariaDB's spelling; standard SQL has no several-column form |
| `ORDER BY`, `ASC`, `DESC` | Orders the groups by one column or aggregate; `ASC` when neither is written | Yes |
| `LIMIT n` | At most n groups, after ordering | Yes |
| `TRUE`, `FALSE` | Boolean literals | Yes |

| Rule | Detail |
|---|---|
| A column in `SELECT` that is not an aggregate is in `GROUP BY`, and a column in `GROUP BY` is in `SELECT` | SQL refuses the first; the second is refused because a group with no label answers nothing a chart draws |
| Grouped columns come before aggregates in `SELECT` | The answer's columns take that order |
| `branch_or_tag` or `variant` in `SELECT`, `GROUP BY` or `WHERE` needs `product = '…'`, or `product IN` one value, in `WHERE`; otherwise refused, saying to name one product | A branch name means nothing across products |
| `WHERE product …` naming a product the reader cannot read keeps no rows, as one that does not exist | The view holds no row of it |
| `COUNT(DISTINCT …)` takes `issue`, `component`, or `product`, `issue` and `component` in any order | Every other aggregate is refused |
| With no `ORDER BY`, the groups come largest first by the first aggregate, ties by each grouped column | SQL leaves that order unspecified, so this is one SQL answer |
| Groups tied on the `ORDER BY` key come in the order of each grouped column | SQL leaves it unspecified too |
| With no `LIMIT`, every group is answered; more groups than the groups bound is refused, naming the bound and asking for a `LIMIT` | The tree cuts at the bound; the text never returns a cut answer it did not ask for |
| `LIMIT` takes 1 to the groups bound | `LIMIT 0` and a larger number are refused rather than answered differently |
| With no `GROUP BY`, one row of totals | As SQL answers aggregates alone, zero over no rows |

### Tree mapping

| Text | Tree |
|---|---|
| Grouped columns in `SELECT`, in order | `by` |
| `COUNT(*)` | `findings` in `measures` |
| `COUNT(DISTINCT issue)` | `issues` |
| `COUNT(DISTINCT component)` | `components` |
| `COUNT(DISTINCT product, issue, component)` | `issues_at_components` |
| `WHERE` conditions | `where`: one entry per column, `=` and `IN` both writing `values` |
| `ORDER BY` key, `ASC` or `DESC` | `sort`: `by` the column or the aggregate's measure, `descending` for `DESC` |
| `LIMIT n` | `limit` |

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

### Constructs not offered

Each is a parse error naming the construct and saying it is not offered,
never accepted with another meaning or ignored. The query cannot name what
§ Exclusions lists in any form.

| Construct | Example |
|---|---|
| `OR`, `NOT` | `severity = 'high' OR exploited = TRUE` |
| Comparisons other than `=` and `IN` | `<>`, `<`, `LIKE`, `BETWEEN`, `IS NULL` |
| `JOIN`, a second table, a subquery, `WITH`, `UNION`, `INTERSECT`, `EXCEPT` | `FROM open_findings JOIN …` |
| `HAVING`, `OFFSET`, `NULLS FIRST`, `DISTINCT` outside `COUNT` | `HAVING COUNT(*) > 5` |
| `SELECT *`, `AS`, expressions, functions and aggregates other than `COUNT` | `SUM(…)`, `LOWER(severity)` |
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
| A file link | The text in the `text` parameter, URL-encoded | A link carrying both `query` and `text`, or neither |

The tree and the text answer byte for byte alike. A test runs each worked
example in both forms, as a query and as a file, and fails on any difference.

## The catalog

Every name a query uses is the catalog's. A measure counts over open findings;
a field is a fact about a finding to break down by, filter on, or both. A
builder reads the catalog, its closed values and the deployment's bounds from
the API.

| Measure | Counts |
|---|---|
| `findings` | Open findings: a component at an occurrence in a build (REQ-17), never folded to the package |
| `issues_at_components` | Open issues at components, once however many occurrences, once in each product |
| `issues` | Distinct issues with an open finding |
| `components` | Distinct components with an open finding |

| Field | Values | Breakdown | Filter |
|---|---|---|---|
| `severity` | The four bands of the rating in force, worst first; an unrated issue counts as medium | Yes | Yes |
| `product` | Product names; one the asker cannot read holds nothing | Yes | Yes, one or several |
| `branch_or_tag` | Branch and tag names | Beside a filter naming one product | Beside a filter naming one product |
| `variant` | Variant names | Beside a filter naming one product | Beside a filter naming one product |
| `ecosystem` | The type a package identifier names, in lower case; `none` for a component without one | Yes | Yes |
| `fix_state` | `fixed`, `none`, `unscheduled`, `unknown`; a finding nobody stated a fix state for, a scanner or a flaw recorded here, is `unknown` | Yes | Yes |
| `exploited` | True or false | Yes | Yes |
| `held` | True or false: whether a person or a team holds the finding | Yes | Yes |

| Rule | Reason |
|---|---|
| Every measure counts what is open now | What was open on a past day is a function with its own identity rules, never a filter on this one |
| A measure lists the breakdowns it supports, and the checker holds a query to that list | A measure over time cannot group by every field a count can |
| Severity folds as every per-band count folds it (`design-docs/findings-severity.md` § The rating in force) | A chart and the list beside it put an issue in one band |
| The minimum severity narrows no measure | Below it a finding is still counted (REQ-30); a query asking for less filters on severity |
| A distinct count over a breakdown does not add up to the total | One issue at two ecosystems is in both groups |
| A breakdown or filter on branch or tag, or on variant, needs a `product` filter naming exactly one | A branch name means nothing across products: two may each hold a `main` |
| A closed field's values are the domain's own lists: the severity bands, and the fix states but mixed | Mixed is a group's disagreement, never one finding's state |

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
| An expression a statement groups by carries no placeholder | PostgreSQL matches a grouped expression to its select by its text |
| The first level always keys on the product | A product's own rating decides a band, and the counting unit is per product |
| A closed field sorts in its catalog order; the rest by value; ties by every breakdown in turn | A chart reads severity worst first, and two engines answer one order |
| With no sort, the first measure orders the groups, most first | A cut answer keeps the largest groups |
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

A test asks for totals, a filter on severity, a breakdown by product and its
file as readers of each visibility, of one product, of every product and of
nothing, and fails on any count, group or file row reaching an undisclosed
finding or an unseen product. Another asks for a product the reader cannot
see and one never declared, alone and beside a branch or a variant, unbroken
and by product and severity, and fails unless the two answers are byte for
byte the same and their files hold the same rows.

## Bounds

Three settings bound one query; each refuses zero or negative, and each is read
on every query and by the catalog.

| Setting | Bounds | Shipped |
|---|---|---|
| `query.max-groups` | The groups one answer holds, and the largest limit a query may ask | 500 |
| `query.max-filter-values` | The values one condition names | 50 |
| `query.max-breakdowns` | The breakdowns one query asks for | 3 |

| Rule | Reason |
|---|---|
| A query asking past a bound is refused | A silently smaller answer reads as complete |
| An answer matching more groups than its limit is cut at the limit and says so | |
| Measures and filters on different fields are bounded by the catalog's size | Each name appears once |

## The answer table

One shape for every chart: columns, rows, whether the answer was cut, and
notes.

| Part | Holds |
|---|---|
| Columns | The breakdowns, then the measures, each with its name and kind: text, boolean or count |
| Rows | One row per group, each value in its column's kind |
| Truncated | Whether more groups matched than the limit let through |
| Notes | The limit in force, the one asked for or the groups bound, cut or not |

A breakdown value is never empty: every finding has a band, a product, a
branch or tag, a variant, an ecosystem or `none`, and a fix state.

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
| The answer is read whole before the first byte | It is bounded by the groups setting |

## Limits

| Limit | Detail |
|---|---|
| Current state only | The catalog holds no measure over time: what was open on a past day, added, done, returned, time to fix |
| No decision state | Whether a group is undecided, waiting, agreed or lapsed is defined over every occurrence of an issue at a component (`design-docs/findings-queries.md` § Decision state filters), and no field reads it |
| No builder screen | The catalog endpoint offers what one reads |
| No conversion | No operation turns a text into a tree without running it, or a tree into a text; a file states the tree its text wrote, beside the answer |
| Unmeasured at full size | The statement has not been timed against the full-size fixture; the analytics measurements cover the trend and burndown shapes, not this one |
| Retired catalog entries count | As in every count over findings, a retired product's open findings are in the answer |
| The ecosystem is read per group from the component | A component's type is cut from its identifier on every query; nothing stores it |
