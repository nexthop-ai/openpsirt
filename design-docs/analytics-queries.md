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
- [The catalog](#the-catalog)
- [Checking](#checking)
- [The statement](#the-statement)
- [Visibility](#visibility)
- [Bounds](#bounds)
- [The answer table](#the-answer-table)
- [Files](#files)
- [Limits](#limits)

## The query tree

A query is a tree of names and values, sent as JSON. A builder screen and a
text syntax both produce it, so one checker and one translator stand behind
every chart.

| Part | Holds |
|---|---|
| Measures | One or more measure names; each becomes a column |
| Breakdowns | Field names, in the order the answer's columns take; none answers one row of totals |
| Filters | One condition per field: the field's name and the values kept. Every condition holds |
| Scope | A product, a branch or tag and a variant, by name, each optional, as the scope picker sends them |
| Sort | A breakdown or measure of the same query, and a direction |
| Limit | The most groups answered |

A query never holds a table, a column, a join, an expression, a subquery or a
fragment of SQL. A field's name implies whatever the statement joins to read
it.

| Never offered | Reason |
|---|---|
| SQL written by a caller | It skips the subject the data layer requires (REQ-43), runs on one engine (REQ-71), takes identifiers from no allowlist (REQ-66), and is bounded by nothing |
| Joins, expressions and subqueries | Each is SQL by another name; the catalog writes every one the language needs |
| A visibility, as a field or a filter | Visibility is the reader's, added by the translator; a query cannot widen or name it |
| A product, branch or tag or variant as a filter | The scope names them, resolved as every scoped read resolves them |
| An unbounded answer | Every answer is cut at its limit and says so |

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
| `product` | Product names | Yes | Scope only |
| `branch_or_tag` | Branch and tag names | Beside the product, or within one | Scope only |
| `variant` | Variant names | Beside the product, or within one | Scope only |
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
| A breakdown by branch or tag, or by variant, needs the product beside it or a product in the scope | Two products may each hold a `main`; two rows of one name answer nothing |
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
| A branch or tag, or variant, breakdown with no product | To add the product as a breakdown or the scope |
| A field filtered twice, or a condition with no values | To send the values in one condition |
| A value of the wrong type: text for a boolean field, anything else for a text field | The type the field takes |
| A value outside a closed field's values, or an ecosystem not spelled as a package type | The values there are, or the spelling |
| A value named twice in one condition, after trimming and folding to lower case | To name each once |
| More breakdowns, or more values in one condition, than the bounds allow | The bound |
| A limit below one or above the groups bound | The range |

| Rule | Reason |
|---|---|
| The asker is authorized first, the query checked next, and the scope's names resolved last | A name is looked up only for somebody who may read, in a query that is well formed |
| A name is looked up, never parsed | A name holding SQL is a name the catalog does not hold |
| Text values are compared trimmed and in lower case; true and false as one and zero | The forms the statement compares |
| Only the checker makes a checked query, and only a checked query becomes a statement | |

## The statement

One statement, three levels deep, built through the query builder from the
catalog's own expressions.

1. The open findings the asker reads in the scope, grouped on their own columns: the product, the issue, the component, and every breakdown a finding row holds (branch or tag, variant, fix state, exploited, held), filtered on every filter it holds, counting the findings in each group.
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
| A product named in the scope the asker cannot see is answered as one never declared | REQ-42 |
| A non-person is refused; a person reading nothing in any product is answered zero, or no groups | The rule every read follows (`design-docs/access-enforcement.md` § Enforcement sites) |
| An administrator counts only what they were granted | Administering grants no reading |

A test asks for totals, a filter on severity, a breakdown by product and its
file as readers of each visibility, of one product, of every product and of
nothing, and fails on any count, group or file row reaching an undisclosed
finding or an unseen product.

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
| The link carries the query's JSON, URL-encoded, in one parameter | One query, one answer, whatever the format |
| The parameter is read as strictly as a body: an unknown member, a second value or a malformed one is refused | A link and a body accept the same trees |
| A query past 4,096 characters in a link is refused, naming fewer filter values or the query form | Percent-encoding can triple JSON, and a load balancer commonly refuses a request line past 16 KiB |
| An empty or absent parameter is refused | A file answers a stated query |
| The operation's declaration refuses a caller before the parameter is read | Authorization comes before any name is resolved (REQ-42) |
| A file states its query, as JSON, and whether the limit cut it | What narrowed a file is stated in it |
| The answer is read whole before the first byte | It is bounded by the groups setting |

## Limits

| Limit | Detail |
|---|---|
| Current state only | The catalog holds no measure over time: what was open on a past day, added, done, returned, time to fix |
| No decision state | Whether a group is undecided, waiting, agreed or lapsed is defined over every occurrence of an issue at a component (`design-docs/findings-queries.md` § Decision state filters), and no field reads it |
| No builder screen or text syntax | The tree is accepted as JSON alone |
| Unmeasured at full size | The statement has not been timed against the full-size fixture; the analytics measurements cover the trend and burndown shapes, not this one |
| Retired catalog entries count | As in every count over findings, a retired product's open findings are in the answer |
| The ecosystem is read per group from the component | A component's type is cut from its identifier on every query; nothing stores it |
