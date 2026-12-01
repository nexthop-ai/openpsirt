# Finding list queries

How the findings lists, their totals and the views beside them are read. Each
rule is a statement shape a measurement chose; the numbers are in
`design-docs/findings-measurements.md`.

## Contents

- [The page](#the-page)
- [Decision state filters](#decision-state-filters)
- [Two-level grouping](#two-level-grouping)
- [Product totals](#product-totals)
- [Across products](#across-products)
- [Deadline rewrites](#deadline-rewrites)
- [Receipts pairing](#receipts-pairing)
- [Component groups](#component-groups)
- [Package filter](#package-filter)
- [Limits](#limits)

## The page

The grouping is done by the database; a page of fifty groups out of a third of
a million findings cannot be counted in the application. Names are fetched in a
second pass, because aggregating text is spelled differently per engine.

1. Group every open finding in the build by issue and fold, reading only the
   columns the finding table's covering index holds, keep the fifty most urgent, and count the total on the same statement (§ Two-level grouping).
2. Read what the page shows about those fifty groups only: likelihood, score,
   the four decision counts, the ways down, the fix.

| Rule | Reason |
|---|---|
| Every condition on an occurrence narrows both statements through the same clauses | |
| No condition needs the issue or component joined under the grouping; a rating or a name is a membership test | |
| The decision-state filter is built from the decision occurrences outward, in the first statement only | Built per page issue and joined to its occurrences, PostgreSQL rebuilt it per occurrence: 87 s against 35 ms |
| The second statement reads the page's groups by the occurrence conditions only, dropping any group not on the page | The first already chose them |
| Another view keeping the list's groups under a decision condition reads them from the list's own statement | |

## Decision state filters

| Rule | Reason |
|---|---|
| A filter needing a decision reads those decisions' issues first, narrowing occurrences and decisions both | Every state but undecided needs a decision in that state, and an outcome or a promised upgrade one in force. The set is a superset; the group conditions decide |
| Under such a filter, issues are stated on the decisions and the list's occurrences, never on the decided side's occurrences | Otherwise PostgreSQL probes the occurrence index per decision: 2,726 ms against 419 ms |
| A filter that can pass with no decision narrows the decided side to the issues of every decision that can mark one | Undecided: 479 ms against 543 ms over every occurrence |
| On the decided side an issue list is a condition on rows the match already reached, stated on the column behind a unary plus, which SQLite never takes as an index key | SQLite otherwise probes the issue index once per listed issue for each decision occurrence: the demo's undecided list 2.5 s against 0.26 s, and agreed 2.6 s against 0.46 s (`design-docs/findings-measurements.md` § A planned kernel) |
| A read joining decision occurrences to the findings they cover reads them as one distinct table carrying the issue each is read as, joined to findings on occurrence identity and issue together: the state filter in a product and across products, the grouping across products, the product page's decided occurrences, the aging buckets' answered ones, a decision's page, the queue, the description of its rows, the record, the count an approval stores, scrutiny's covering count, upgrade regating, the triage measures and effort, the code findings judged and the time to judge them. A test asked of a decision occurrence knows its issue: from the issue joined beside it, or through the table of the issue it was filed under, joined to the findings on the issue | With the issue on a second table, a planner can reach the findings at an occurrence identity before that table is joined, and a kernel's identity holds every issue in every build, open and closed. Distinct, because a table a planner can flatten is the two tables again, and every engine keeps a distinct one apart: the undecided list across products 3.47 s against 1.25 s on PostgreSQL, a decision's page 3.00 s against 1.46 s (`design-docs/findings-measurements.md` § A kernel's history) |
| Where the decision side reads open findings, the finding being open is stated ahead of the versions a decision occurrence covers | MySQL tests a merged statement's conditions in the order written; with the versions first, each closed finding at a kernel's identity is looked up twice in the component table: 8.0 s against 3.7 s for the undecided list across products, measured with one closing time shared by every copy (`design-docs/findings-measurements.md` § A kernel's history) |
| PostgreSQL plans these reads without its per-key lookup cache | `design-docs/database.md` § PostgreSQL session settings |
| A live decision's versions are compared in an EXISTS on the component's key, never a joined component | Joined, PostgreSQL scanned every component per decided occurrence: 290 ms of 433 ms |
| An occurrence with no consumer holds the empty version | Nothing to look up |
| Conditions over decision counts are ranges: "none" is below one, "every" is at least the occurrences | A planner estimates a range at a third of groups and an equality at a two-hundredth |

## Two-level grouping

The fold is a 64-character key; grouping on it directly sorts every open row on
that string, which spills to disk at 367,000 rows. The rows are grouped by issue
and component first, on two integers, and the partial groups are joined to the
component and grouped again by fold.

| Rule | Reason |
|---|---|
| An occurrence condition is asked of the first level | |
| A group condition is asked of the second level | A fold with one package decided is neither undecided nor agreed |
| The first level carries what the second reads: sums, minimums, maximums, earliest opening and soonest deadline under their own names | Both levels read them alike |
| A distinct build count adds the build to the first level's key | It does not decompose |
| The issue is joined after the first level | Likelihood or score is read once per partial group |
| Decision flags are counted beside the first level on its keys, from decision occurrences matched under every occurrence condition | Joined to every open occurrence, each of 368,847 rows is looked up in 148,102 decided occurrences: 1,067 ms against 575 ms |
| The decided groups are stacked with the partial groups and folded on the keys, never joined | Joined, MariaDB recomputed them for each of 12,260 partial groups: 71 s against 0.23 s |
| The holder is read from the covering index, which carries the assignee last, never counted in an arm of its own | 0.67 s against 1.08 s for the unassigned badge over 368,849 open occurrences. An arm grows with what is held |
| Each occurrence is counted once only where a condition compares decided occurrences with occurrences | Agreed and an outcome need every occurrence; the rest ask any or none |
| Across products, the minimum severity applies after the first level, which also keys on product and exploitation signal | Each partial group is wholly above or below |
| Another view's groups under a condition reading no decision are grouped in one level and joined back | Over two levels PostgreSQL misestimates tenfold and did not finish in two minutes |
| Another view's groups under a decision condition are the list's two-level statement | One level: MariaDB gave no answer in 985 s |
| Under a filter needing a decision, the view's own first level is restricted by membership in the kept groups | Joined, PostgreSQL took 185 s for lapsed planned upgrades |
| Under a filter that can pass with no decision, the kept groups are joined to the view's rows | Most of the list is kept: 2.6 s on MariaDB |
| The kept groups are joined through CROSS JOIN ... WHERE, the view's rows outermost | Left to choose, SQLite walks every kept group and probes the findings for each: the demo's planned-upgrade page under undecided 1.37 s against 1.04 s |
| A read about a page's rows restricts its groups by membership under any filter reading a decision | PostgreSQL estimates the two-level kept groups at 473 where 11,891 are kept and walks a kernel component's rows once per group: 15.8 s against under 0.4 s (`design-docs/findings-measurements.md` § Component and upgrade views) |
| The components page reads its rows' upgrades and ratings in one statement | Each statement keeping the list's groups builds them again over the build; a rating is per issue, so an issue counts once in its component's band |
| A planned upgrade's names are grouped over the page's components, named as a list | 166 ms against 287 ms joined |
| By component, the first level is one row per issue; by upgrade, it keys on component, issue, build and fixed version | |

## Product totals

| Shape | Asked by | Reason |
|---|---|---|
| A lookup per occurrence | A page's groups | A few hundred occurrences |
| One row per decided occurrence, built once and joined on the finding | The product page's totals and build rows | 367,000 lookups otherwise: 4.6 s against 1.2 s |

The product page reads its build rows and totals in two statements, each one
row per build, issue and component, and adds them together:

1. The open occurrences, counted chunk by chunk of builds (`design-docs/analytics.md` § Computed on demand), with the earliest deadline and whether any is exploited.
2. The decided occurrences, read from the decision side and joined on the finding.

The rows are folded again for the totals. Every column folds exactly: sums, a
minimum deadline, a maximum exploitation flag. Joined to every open occurrence
and grouped over the product at once, 15 builds of a real image spilled 147 MB
to disk, 2.56 s against 1.07 s (`design-docs/analytics-measurements.md` § Many
builds).

## Across products

Planner statistics are refreshed by a server once about a tenth of a table has
changed, and by a SQLite deployment at start and after every scan.

Each decision occurrence is matched to its finding's product, with the decision
occurrences outermost, written `CROSS JOIN ... WHERE`. That is an inner join on
every engine and fixes the order on SQLite, which otherwise reads every decision
occurrence once per open finding: 331 s against 0.78 s.

The release narrowing (branches or tags, in support or past end of life) is one
condition shared with the per-product lists, over the catalog's own list of
releases past their date, read once per page.

## Deadline rewrites

Rewriting every deadline walks the identifier range once, with a batch of
opening moments inside each statement as a case. A statement per moment, band
and slice is 189,000 statements for a product scanned nightly for a year, which
holds about 1,800 distinct moments, and overruns the half-hour its caller allows.

## Receipts pairing

Receipts pair uploads with runs over all history, walking both newest first
once, so the last page costs what the first does.

| Order | Reason |
|---|---|
| Uploads by arrival, never identifier | Two at one moment take identifiers in either order |
| Runs by when they finished | The order the page reads |

## Component groups

A build's components listed instead of as a tree: by source repository, by
ecosystem, or the packages of one ecosystem. Grouping is presentation (REQ-17):
each count is worked out from the findings beneath, nothing is stored or decided
per group.

| Grouping | One row per | Counts what is |
|---|---|---|
| By repository | Package identifier of type `github`, version cut: `pkg:github/<owner>/<repo>` | At its components and everything beneath them, the tree's walk |
| By ecosystem | Package identifier type, or none for a component with no identifier | At its own components |
| One ecosystem | Package identifier with the version cut, or the name where there is none | At its own components |

| Rule | Reason |
|---|---|
| Counted in the trend's unit, an issue at a component by its identifying name | A row's burndown counts what the row does; a row whose selection no burndown or list can name links to neither (`design-docs/interface-component.md` § Component lists) |
| Open is an issue at a component with a finding open in the build; fixed is one left by a resolution and open nowhere in the group | Fixed at one component and open at another is not gone |
| A finding on a version a rescan replaced counts where the build's present version of its name is | `design-docs/data-model-graph.md` § Path traversal |
| A repository's versions are what its identifiers state | A SONiC source node states its commit in the identifier and a version its producer made up in the version field |
| A repository counts beneath itself whether the inventory hangs it off the package built from it or leaves it pulled in by nothing | A walk beneath a component starts at it, whatever is above; one pulled in by nothing also sits under the root (`design-docs/data-model-graph.md` § Path traversal) |
| A row names its one component in the four parts a reference takes, where it holds exactly one | A link beneath it is otherwise refused as ambiguous |
| Most open first, then by key | |
| Reading the product is required; a subject reading nothing there is answered as though nothing was scanned | The grouping is the build's inventory, the breadth a narrower reach was not granted |
| Visibility applies to every count | REQ-43 |

## Package filter

A package identifier narrows the list to the components it chooses, at every
version, by the rule in `design-docs/data-model-components.md` § Package identifier prefixes.

| Rule | Reason |
|---|---|
| The chosen components are read before the list, with the other sets a filter is resolved to, among the components holding a finding in the list's products | The package is tested in the application, so it cannot be a clause inside the grouping |
| The list, its total and its file hold occurrences to the chosen components through the same clause | |
| A choice holding no component keeps nothing | |
| Visibility is the list's own: the chosen set only narrows what the subject already reads | A component read to choose among is never shown |
| A typed value naming no package is refused, after the selection is authorized | A refused product answers the same whatever is asked of it |
| Across products it is kept: the identifier names no build | |
| A choice of thousands of components is one list of them | `pkg:generic/` chooses 3,872 and reads a page in 70 ms on SQLite and 82 ms on PostgreSQL (`design-docs/analytics-measurements.md` § Burndown and component groups) |

## Limits

| Limit | Detail |
|---|---|
| The component and planned upgrade views depend on statement shape to stay fast on MariaDB | MariaDB recomputes a grouped table per joined row, so kept groups under a decision filter are a membership test, never a join. Only the across-products measurement checks it, at a three-minute bound; readings after a timeout on that engine are not measured, because MySQL and MariaDB keep running an abandoned statement |
| SQLite pays the distinct step on a decision's page | The distinct table keeps PostgreSQL, MySQL and MariaDB from flattening the decision occurrences back into two tables; SQLite already reads them first and pays for the distinct step: 489 ms against 425 ms warm, while the same table takes the undecided list over every build from 5.22 s to 0.68 s (`design-docs/findings-measurements.md` § A kernel's history) |
| Undecided matches every decision occurrence to the occurrences of their issues | Most of the undecided page's 0.5 s, against 0.11 s unfiltered. A first-match probe answers in 148 ms, and PostgreSQL then compiles the plan for 0.6 s more. No shape below the match was found that stores no decision state |
| PostgreSQL compiles a plan it costs above 100,000 before running it | 0.36 s of a 1.07 s statement. Moving an estimate across the line moves the time, and only a measurement shows it |
| On MariaDB a single-product list whose partial groups read only the covering index's columns reads open occurrences through the closed-at index | Nobody's work among them. A table scan takes 0.19 s against 0.45 s. Lists across products do not |
| The page by component is slower over two levels on SQLite | 0.12 s against 0.10 s; every other statement is faster |
| A component a rescan removed, with no component of its name left in the build, is in no group | Its fixes leave every row; there is no present version to count them at |
