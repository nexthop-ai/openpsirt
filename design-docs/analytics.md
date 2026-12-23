# Analytics

The unit every figure counts, how a figure is computed, the period a report
covers, and the settings an administrator changes in the application.

Satisfies REQ-30, REQ-33, REQ-74.

## Contents

- [The counting unit](#the-counting-unit)
- [Computed on demand](#computed-on-demand)
- [The period a report covers](#the-period-a-report-covers)
- [Settings](#settings)
- [Limits](#limits)

| Document | Holds |
|---|---|
| `design-docs/analytics-catalog.md` | The catalog of named reports, its pages, unmatched components |
| `design-docs/analytics-program.md` | Trends, deadlines, compliance, remediation, workload, effort, latency |
| `design-docs/analytics-releases.md` | Build comparison, the release note, readiness, inheritance, one issue across the estate |
| `design-docs/analytics-controls.md` | The disposition register, the exception report, approval quality, dismissals, last uploads |
| `design-docs/analytics-exports.md` | Files |
| `design-docs/analytics-licenses.md` | What a build ships, with vendors and licenses |
| `design-docs/analytics-counted.md` | The list behind a chart's count |
| `design-docs/analytics-measurements.md` | Benchmark runs |

## The counting unit

Every rate and count is one issue at one component, never one occurrence: one
flaw in a library forty-five packages pull in is one decision, and on a real
kernel the two counts are about thirty-seven apart. The deadline is stored per
occurrence all the same.

| A group is | When |
|---|---|
| Closed | No occurrence is still open |
| Met | No closed occurrence was late |
| Deferred | Every open occurrence is covered by a standing deferral |
| Overdue | Anything open is past its date and uncovered |

Five closure reasons are not resolutions, since a velocity counting them
measures churn:

| Reason | Why it is not a resolution |
|---|---|
| `superseded` | The version moved and the issue came with it |
| `unexplained` | The scanner stopped reporting it with nothing about the component changed: a fault |
| `invalid` | A record taken back was never present. Left out of every open set |
| `unaffected` | The CVE record states the release was never affected. Left out of every open set |
| `disclaimed` | A supplier states the product the occurrence sits in is not affected, or an upstream states the component is not affected or fixed at the version shipped. Nothing changed, so the occurrence is in the open sets up to its closure and in the releases an issue was in (`design-docs/findings-closure.md` § Closure reasons) |

| Rule | Reason |
|---|---|
| Removed, upgraded, revised, patched, and a recorded flaw declared fixed are resolutions | |
| An occurrence closed `invalid`, `unaffected` or `disclaimed` is judged against no deadline, in the compliance rate or the register's met column | It was never work |
| Closed exactly at the deadline met it | Open at that instant is not yet overdue |
| A chart query's `findings` measure counts occurrences, and says so in its name and description; no other measure counts occurrences: they count issues at components, distinct issues or distinct components (`design-docs/analytics-queries.md` § The catalog) | A chart may ask how many places an issue sits (REQ-17) without changing what open means on a tile |

## Computed on demand

Every count is worked out when asked (REQ-74). Nothing is precomputed, cached or
refreshed: traffic is dozens of people a month, and visibility is per subject,
so a precomputed total is computed per person or filtered through a second path.
What would change this is a dashboard measured slow on a real deployment, and
then the grain is one row per product per day, the grain access is granted at.

| Rule | Reason |
|---|---|
| A count over findings groups the occurrences on their own columns first, then joins the issue, its rating and the catalog's names | One issue sits at many occurrences: the backlog trend answers in 0.25 s against 1.58 s (`design-docs/analytics-measurements.md` § Early grouping) |
| Every narrowing applies before the grouping | Visibility, the selection and the minimum severity are conditions on an occurrence |
| A DISTINCT over joined rows is not the reduction | The join still runs per occurrence, slower on PostgreSQL |
| The trend, the burndown, the lists of held and unheld work, the product overview and the aging buckets group their occurrences in chunks of builds, each chunk a branch of one statement, and group the chunks' reductions once | A chunk groups in memory; grouped at once, 15 builds of a real image took the trend's moments 3.0 s against 0.46 s (`design-docs/analytics-measurements.md` § Many builds) |
| A chunk holds builds in order until it reaches the larger of 100,000 findings and two 49ths of what the read counts; a build holding more is a chunk of its own | A third of one build of a real switch image; 1,000 builds of 24 findings are one chunk, and a branch per build cost in builds rather than rows (`design-docs/analytics-measurements.md` § Many small builds) |
| So a read makes fewer than 50 chunks | SQLite refuses a compound of more than 500 branches, and the work lists read two branches a chunk |
| Only builds holding a row the read can return are chunked: an open finding, or for the trend and the burndown one closed after the start, the end of the first period for a burndown read for its levels (`design-docs/analytics-queries.md` § Computation), and for a work list open work nobody holds or the holders hold | Counted per build, at most 200 builds a statement, from an index leading with the build; a retired or empty build costs a read nothing, and a small deployment pays the count (`design-docs/analytics-measurements.md` § Many small builds) |
| The trend, the aging buckets, deadline compliance and the dependency findings of the work lists read the group index alone | It holds the deadline, then the fix state and fix date; SQLite reads a period of deadline compliance through the issue index and takes each row from the table (`design-docs/analytics-measurements.md` § Deadline compliance); a code finding of a work list reads its occurrence and whether it is a flaw from the table |
| The group index holds each finding's fix state and fix date, so the burndown and the open count read their moments from the index alone | The no-fix floor needs both; read from the table, the product's burndown took 785 ms against 610 on SQLite (`design-docs/analytics-measurements.md` § No-fix floor), and the open count of 8,069,776 findings 6.76 s against 1.82 s on PostgreSQL (`design-docs/analytics-measurements.md` § A twenty-two build estate) |
| The moments group with the opening time first, the column no index follows the build with, and are put in the order of their issue at a component after | Grouped with the issue first, SQLite reads them through the index on the run that opened each finding and takes every finding from the table: the demo's moments took 4.5 s against 2.0 s. With the closing time first, PostgreSQL sorts on the group index's order rather than grouping in memory (`design-docs/analytics-measurements.md` § Moments from the group index) |
| The burndown reads the fix columns only for a query over the backlog that tells fixed from unfixed, a filter, a breakdown or a count's own condition on `fix_released`, and for every query asked in the same request as one (`design-docs/analytics-queries.md` § Queries asked together) | Summing them over every finding is work no other count reads: open now on MariaDB took 447 ms with them against 358 ms without, and v0.15.0's trend, which read none, 349 ms (`design-docs/analytics-measurements.md` § Charts against v0.15.0) |
| The burndown works out an issue's state at the days it can change: a moment opening or closing, a fixed version becoming available, a dismissal starting or stopping; the days between hold that state, counted at once | An issue open two years is a stretch or two, never 730 days read one at a time: 14.4 s against 8.7 s on PostgreSQL over 8,069,776 findings (`design-docs/analytics-measurements.md` § A twenty-two build estate) |
| A moment of the trend is one build's | A run is one build's; moments with no run are merged across builds after |
| The decided occurrences of the overview (`design-docs/findings-queries.md` § Product totals), the answered occurrences of the aging buckets (`design-docs/analytics-program.md` § Remediation metrics) and the deferred occurrences of deadline compliance (`design-docs/analytics-program.md` § Deadline compliance) are counted apart and added to each group after | A decision reaches few occurrences; joined to every open one, each was read from the table |
| A dependency finding in the lists of held and unheld work is never asked whether it is a flaw | A flaw records a code finding's occurrence; asked of every finding, the occurrence was read from the table for each |
| The trend and the burndown name each component once, after reducing | 198,198 moments over 7,137 components; named per moment, the names were 1.2 s of a 1.9 s trend |
| Whether an issue was present before the window reads the latest closure of each build, component and closing reason, and names the components after | Grouped on the names, PostgreSQL sorted every closed finding of the issues on disk: the product's 90-day backlog took 1.27 s against 706 ms (`design-docs/analytics-measurements.md` § Charts against v0.15.0) |
| Whether an issue was present before the window names up to 10,000 issues a statement | Each statement reads every build's history before the window and keeps the issues it names; asked 500 at a time, a 12-week backlog of the chart estate read it four times (`design-docs/analytics-measurements.md` § Closures before the window) |

## The period a report covers

Deadline compliance, remediation, triage latency, approval coverage, effort,
advisories issued, administrative changes and the audit log each take one
period, in one shape, so a link between reports carries the same two
parameters.

| Rule | Reason |
|---|---|
| A period is two dates; a rolling window is a number of days; sending both is refused | A window cannot say "last financial year"; answering one of two quotes the wrong period |
| The end is the day it stops, as in the audit log | |
| A screen's "To" is the last day in the period, sent to the server as the day after, translated once where the screen reads its address | Picking March 31 means March 31 is in it. Files, sections and headings follow |
| A day not on the calendar is refused as an end | A parser rolls February 30 into March |
| A period ending before it starts is refused, and so is one holding no days, such as one day named twice | Either answers like a quiet quarter |
| Every report says back its period with the end resolved; an unstated start is the beginning, shown as absent | |
| A default window belongs to the report, stated in its own words | Thirty days, ninety, or the whole |
| What is open is always now; a period bounds what closed in it | Deadlines move with policy, the minimum severity and end of life, so past open sets are not recoverable |
| The rate asked for no period is the lifetime figure | |
| The change log takes no default window | It must not look like it answers about everything |
| A trend's window is a count of daily, weekly or monthly steps | It is a series |
| Every sheet calls a window by one rule, on its control and its printed heading alike: two years, a year, or the count of days, weeks or months; a trend sheet offers one set of windows per step | A reader comparing two sheets cannot otherwise tell whether they asked the same question |
| The longest window offered is two years | On the full-size image after a year of weekly rescans, 730 daily steps read in 448 ms on PostgreSQL and 1,031 ms on MySQL 8.4 (`design-docs/analytics-measurements.md` § Daily trend) |

## Settings

What an administrator changes inside the application; a configuration file is
the operator's.

| Setting | Controls |
|---|---|
| The five deadline windows | Exploited, critical, high, medium, low |
| The deferral threshold | How long something may be put off before a second person agrees |
| The session lifetime | Also how long somebody who left a team keeps what it gave them, by browser and personal token alike |
| The token ceiling | The longest a personal token may last |
| The bulk action limit | Reports one ruling may cover, occurrences one answer about one issue may cover, and rows a screen acts on in one request |
| The reviewed issue limit | Issues one answer about many issues may cover where a second person agrees |
| The re-confirmation issue limit | Issues one re-confirmation may cover where nobody agrees again |
| The write ceiling | Findings one answer about many issues, or one flaw recorded here, may write |
| The minimum severity | Below it findings are recorded and counted but kept off the working list (REQ-30). A product may state its own |
| Quiet after | How long a build may go unscanned before it is quiet |
| Scan every | How often everything tracked is scanned again |
| Upstream currency | Whether public package indexes are asked for the newest version. Off by default; a component's name goes out, names this deployment calls its own are held back, and the no-upstream report says which |
| The two attachment bounds | The largest file, and the deployment total |
| The three query bounds | Groups one chart query answers, values one of its filters names, and breakdowns it asks for (`design-docs/analytics-queries.md` § Bounds) |
| Absent after | How long somebody may go unsigned-in before work they hold is raised |
| The three disclosure periods | How long a finding stays undisclosed, how far that date may move in total before a second person agrees, and the lead time before it |
| The four staleness periods | A decision waiting on a second person, one sent back, a deferral ending, and work in a team's queue |

The shipped numbers are a starting point: a deadline nobody agreed to makes an
estate permanently late.

| Rule | Reason |
|---|---|
| A value is checked against its kind before it is written: a duration, a whole number above zero for the limits, a severity word, on or off | Readers fall back to the default on an unreadable value, a policy quietly stopped |
| Zero and negative are refused | Readers treat them as unset |
| Only known names may be set | |
| A stored minimum severity outside the severity words reads as none, and says it cannot be enforced | |
| A failure to read a setting is reported, never read as unset | Defaults would change which deferrals need a second person |
| A stored switch that is neither on nor off reads as unset, as an unparsable duration or count does | A hand-written value must not turn a default-on behavior off |
| A renamed setting's own and former names are read in one statement | Read in two, a change moving the row between them reads as unset |
| Every setting offered is read: the administrator's value, then the process's startup value, then the built-in default | |

## Limits

| Limit | Detail |
|---|---|
| Analytics owns no table | Every figure reads what the findings and decisions already hold |
| The group index carries the fix state and fix date for the burndown and the open count, and every other read of it carries them too | The trend by build date on MySQL took 1.11 s against 1.03 s over 2,017,318 findings, and the index is 357 MiB against 342 at 8,069,776 on PostgreSQL (`design-docs/analytics-measurements.md` § A twenty-two build estate) |
| Three reads over a product's every build still read the finding table | On 15 builds of a real image: planned upgrades 1.9 s, reading a table larger than the database's memory, which more memory answers; remediation's count of opened issues 0.72 s, whose check of a matched finding needs the finding's identity; the burndown's first opened finding 0.34 s |
