# Program figures

How a program is doing over time: trends, deadlines and compliance, remediation,
who holds what, where the effort went, and how long triage takes.

Satisfies REQ-33, REQ-35, REQ-53, REQ-54, REQ-82.

## Contents

- [Trends](#trends)
- [Build date axis](#build-date-axis)
- [Subtree trends](#subtree-trends)
- [Burndown](#burndown)
- [Deadlines](#deadlines)
- [Deadline compliance](#deadline-compliance)
- [Remediation metrics](#remediation-metrics)
- [Holder workload](#holder-workload)
- [Effort by subject](#effort-by-subject)
- [Triage latency](#triage-latency)
- [Repeated deferrals](#repeated-deferrals)
- [Limits](#limits)

Every figure counts in the unit and period `design-docs/analytics.md` defines.

## Trends

Open at the end of each step, and four flows in it, each split by severity: an
open count that barely moves while its critical share rises is getting worse.
The unit is an issue at a component, the unit of `design-docs/analytics.md`
§ The counting unit, as Home's open figure counts: one issue in three packages
is three, each counted once however many products, builds and occurrences hold
it. A component is its identifying name, at any version.

The trend charts are chart queries (`design-docs/analytics-queries.md`
§ Tables over time): open is `backlog` with dismissed issues in it, by severity,
and the flows are the burndown's `moves` (§ Burndown).

| Viewing | Axis | Query | Reason |
|---|---|---|---|
| A branch | Calendar time, in daily or weekly steps | `backlog` and `moves` every `as_of` and `moved_at` | Scanned nightly (REQ-54); a team fixing dozens a day sees it by the day |
| Tagged releases | Release over release, oldest first, as bars | `open_findings` grouped by `release` and severity | Frozen points; a line between them draws a path nothing traveled |
| Any selection, by build date | The build time each inventory states, in weekly periods (§ Build date axis) | `backlog` and `moves` every `built_at` week | Two inventories sent close together show no change on a trend dated by scans (REQ-54) |

| Flow drawn | Move |
|---|---|
| New | `new` |
| Returned | `returned` |
| Corrected | `fixed` |
| Returned after a gap, a mark | `returned_after_gap` |
| First scan, a mark | `baseline` |

### Counts by identity

Each issue at a component is one identity (REQ-54), derived from content
(REQ-08), so one that leaves the open set and comes back is returned, and a
build's first scan is a baseline rather than new work. The `backlog` and
`moves` tables count by these rules, for the trend charts and the burndown
alike; § Burndown adds what a dismissal answers.

| Count or move | An issue at a component counted in the day |
|---|---|
| Open, `backlog` | Open at the day's end: some finding of it in the selection opened at or before that moment and had not closed |
| `new` | Open at the day's end, open at no moment before in the selection, and not brought by a build's first scan |
| `returned` | Open at the day's end, not at the end of the day before, and open at some moment before that in the selection, day 0's start or earlier included; not returned after a gap |
| `returned_after_gap` | Returned, its last departure a removal by an upload that moved its build's inventory sharply; drawn as a mark, never a bar |
| `fixed`, drawn as corrected | Open at the end of the day before, closed at this one's end, every closure in the day a resolution (`design-docs/analytics.md` § The counting unit) or a statement and one a resolution, and not open since |
| `baseline` | Open at the day's end for the first time, brought by a build's first scan; drawn as a mark, never a bar |
| `left_not_done` | Open at the end of the day before, not at this one's end, and neither fixed nor dismissed: every closure that took it out no progress, or open again since; drawn as a mark, never a bar, and counted in the projection's pace |

| Rule | Reason |
|---|---|
| A component is its identifying name, at any version (`design-docs/data-model-components.md` § The identifying name) | A version bump carrying an issue is no flow, and one fixing it is one corrected, the kernel renamed by its bump included |
| Present before is asked of the issue at its component | An issue fixed in one package says nothing about another |
| A bounce is one return and no correction | A broken inventory that drops every component for a scan otherwise counts the whole estate resolved and then new |
| A sharp upload is the one the alert about a sharply moved inventory names, with its share and floor as set when the backlog is read (`design-docs/notifications-alerts.md` § An inventory that moved sharply), worked out from the inventories stored | One rule for one event; nothing new is stored, so a changed threshold re-reads past marks |
| A removal's upload is the latest to take the component out of the build, arriving at or before the closure | The run that closed the row read that inventory |
| Only a removal is a gap; an upgrade a sharp upload made is a fix, and its return is returned | A component missing is the inventory broken; a version moved is work |
| A removal by a sharp upload is fixed while the component stays out; once it is back, the departure is left, not done, and the return returned after a gap | An inventory still without the component ships without it; one put right was broken |
| Every departure from the backlog is fixed, dismissed or left, not done, on the day it leaves | A day's change in the line is its moves and marks in less its moves and marks out |
| A closure that is no progress, with another of the issue's findings open across it, takes nothing out; the closures after it decide the departure | A version bump carrying the issue, then a fix the same day, is a supersession then an upgrade, and the upgrade is how it left |
| Returned after a gap is out of the arrivals a reading compares with corrected | The inventory coming back is not work arriving |
| A fix stops counting when its issue returns, at whatever later moment | Fixed means still closed now; past bars move when an issue comes back |
| A build's first scan is its earliest run by start that did not fail | A failed run opened nothing |
| A first scan's issues are baseline, and a chart marks a first scan on the day its baseline holds something | The inventory arriving is not work arriving; a new branch or variant is its own baseline |
| An issue already open elsewhere in the selection is no flow when another build's first scan finds it | It was already open |
| An issue present before, counted again only through a first scan, is returned | It was in the selection once |
| A finding recorded by hand has no run and is never baseline | |
| The first day's moves are its difference from day 0's start | The moment before the first day is in the read |
| A finding the reader cannot read says nothing about whether its issue was present before | Returned against new would disclose it (REQ-43) |

### Steps and windows

| Rule | Reason |
|---|---|
| A step is a day or a week, asked as the last 1 to 730 days or 1 to 104 weeks; a week is its last day's backlog and every move in it. A chart query also steps by calendar month (`design-docs/analytics-queries.md` § Every) | Two years is the widest window (`design-docs/analytics.md` § The period a report covers) |
| Steps end at midnight UTC, the last at the coming one; each point is dated by its last day | A day holds whole days, and a fix at 23:00 lands on its own date |
| A step holds the interval after the previous step's end, up to and including its own end | A moment on a boundary belongs to the step it ends |
| The read covers findings open at day 0's start or opened since, through now; whether an issue was present before day 0 is asked of the findings closed before it, for the issues the read did not reach opened at or before day 0's start | Cost follows day 0, not the deployment's age (REQ-74) |
| A build's first scan is asked only for the runs that opened something since day 0 | |
| Whether an upload was sharp is worked out only for the uploads deciding a closure a return since day 0 reverses, each build's in one comparison, from the graph up to the latest such closure | A build that drops packages every night otherwise costs a read per removing upload it ever received; every past closure of a returning component is still read, so such a build costs more as it ages (`design-docs/analytics-measurements.md` § Daily trend) |
| The backlog over time sheet steps daily unless weekly or monthly is picked: 14, 30, 90, 365 or 730 days, thirty unless picked; 4, 13, 26, 52 or 104 weeks, thirteen unless picked; or 3, 6, 12 or 24 calendar months, the query catalog's month window unless picked; all in the address | A monthly sheet asks once the catalog is read, so its first answer is on the catalog's window |

| Rule | Reason |
|---|---|
| Answered against today's vulnerability data | Re-scanning a release is for the advisory published after it shipped |
| Rates stay on calendar | Between releases they measure how far apart they were cut |
| Release over release names a product and needs two releases | Tags across products interleave; one bar reads as broken |
| Release over release reads the twelve latest tags with something open, in the order they went out, or as many as one filter may name where that is fewer | A tag holding nothing open is no group of a count; the chart names each tag in one filter |
| The query asks every tag by severity, newest first, and the chart keeps the twelve latest | A limit counts groups of every breakdown, so a limit would cut a release's bands apart; the newest come first, so the groups bound cuts the oldest |
| Release over release counts each issue at a component open against the release, a component by its identifying name at any version | One identity per issue at a component, as every trend counts (REQ-54 and REQ-89) |
| A fixed issue counts at the severity it held while open, at the end of the day before | |

## Build date axis

The trend with each period at a build date: one period per week, each build
read as its newest upload by the period's end left it, and each finding counted
from the later of its upload's build time and the earlier of its issue's
publication date and its first sighting here (REQ-54). An old image uploaded beside today's shows the drop between them,
which the calendar puts inside one step, and a back catalogue uploaded on one
day shows each issue arriving when it was disclosed. The query language reads
it as `backlog` and `moves` every `built_at` (`design-docs/analytics-queries.md`
§ Build date).

| Rule | Reason |
|---|---|
| Any selection: every product, a product, a branch or tag, or one build, on products the reader may read | The same question at every scope Home offers |
| A period is a day, a week or a calendar month ending at midnight UTC, the last at the coming one, as on the calendar; every period from the one holding the earliest build time through today is a point unless `last` or `since` bounds them, each dated by its last day; Home asks the last twelve weeks | A chart's axis has every period, and a week with no build reads the uploads the one before read; each period reads every build, so the cost follows the window, and twelve weeks read in under two thirds of a second on every engine (`design-docs/analytics-measurements.md` § Build date axis) |
| At a point, each build is read as its newest upload built by the step's end; a build with none by then adds nothing | Builds are released at different dates, and each counts as what it shipped then |
| An inventory is current from its arrival until the next applied one arrives | The replaced-inventory check reads currency the same way (`design-docs/findings-closure.md` § Replaced inventories) |
| A replaced inventory is read at the start of the last successful scan of its build, other than a check, that started while it was current | What was known of it then; dating it today would cost a scan each (REQ-54) |
| The inventory a build holds is read now, once a scan has reached it | |
| An inventory no scan has reached is passed over, held or replaced, and its build read as the upload before it left it | Nothing ever judged it |
| An issue at a component is open at a point when, in some build, one of its findings opened at or before that build's moment and closed after it, or not at all, and the issue was published or first seen here by the point's end, or has no publication date | The backlog's rule (§ Counts by identity), applied to each build at its own moment |
| A finding counts from the later of its upload's build time and the earlier of its issue's publication date and its opening here (REQ-54) | Every scan runs against today's data, so inventories uploaded long after they were built would otherwise show every later disclosure on their first day |
| A finding a scan reported before its issue's publication counts from that sighting, an upload replaced before the publication included | This deployment carried it then; the later publication date does not unsee it |
| An issue with no publication date, never asked of OSV or given none, counts from the build time | Nothing says it was disclosed later |
| The publication date is the issue's from OSV (`design-docs/findings-issues.md` § Issue dates), read with the findings at every query; nothing is stored on a finding | A date OSV answers later moves the trend at the next query, where a stored copy would need rewriting; the read adds no measurable time (`design-docs/analytics-measurements.md` § Disclosure dates and fitted pace) |
| An issue published or first seen in a period holding no build time moves in that period | It was disclosed then, and the uploads read are the period before's |
| The trend by calendar time, the burndown by scan date and deadlines count from the first sighting here | They say what this deployment knew, and when (REQ-33) |
| Each build's findings are reduced apart, never merged with another build's | Each build is read at its own moment; a flaw recorded in two builds at once is otherwise one row read at one build's moment |
| The unit, the severity split, the never-present closures and the narrowings to a component, a package identifier prefix or a subtree are the backlog's by scan date | One definition of open on one screen |

### Flows between points

| Series | An issue at a component counted at a point |
|---|---|
| Open | Open at the point |
| New | Open, at no earlier point, and held by a build not read for the first time here, or by one whose upload read here was built before the issue was published and before it was first seen here |
| Baseline | Open for the first time, held only by builds whose first upload this point is, each upload read here built at or after the issue's publication or its first sighting here (REQ-54) |
| Returned | Open, not at the point before, and open at an earlier one; not returned after a gap |
| Returned after a gap | Returned, the closure it reverses a removal by an upload that moved its build's inventory sharply, by the backlog's rule (§ Counts by identity); drawn as a mark, never a bar |
| Corrected | Open at the point before, not at this one, and every one of its findings that closed in between closed by a resolution (`design-docs/analytics.md` § The counting unit) |

| Rule | Reason |
|---|---|
| The first point has nothing before it; only its baseline moves | A flow is a difference between points |
| A build is first read where its first upload is plotted, and not at a point whose step cuts off its earlier uploads | Baseline is an inventory arriving, never the window starting |
| An issue published and first seen after the upload holding it was built is new at the point the earlier of the two falls in, never baseline; there is no move of its own | A deployment scanning daily sees it arrive as new on that day, and a build uploaded and scanned daily reads the same either way |
| The closure a return reverses is the latest of its findings to close, in a build the point before reads, by the moment that build is read at | The departure the point before shows |
| The findings are read once, from the earliest moment any build is read at through now | Cost follows the oldest point plotted (`design-docs/analytics-measurements.md` § Build date axis) |

### Home

| Rule | Reason |
|---|---|
| Home's trend and severity panels plot by build date unless scan date is picked, in weekly periods on an axis to scale in time | A deployment sending each build more than once reads as exposure build by build; scan date answers workload, one click away |
| The open figure and open by severity are the backlog's last day by `as_of`, at either axis | The figure beside it is today's |
| The trend and severity over time stay on their axis at every scope | The panel in a place answers one question |
| A product with two releases has a panel of its own after them: open issues in each release, by band, stacked | Tags are frozen points (REQ-54) |
| Release over release names each release as its tag is shown, from the answer's labels | The chart reads only its answer |
| The trend's counts are named in its queries: `open_issues`, `new`, `returned`, `corrected`, `first_scan` and `returned_after_a_gap` | Each legend entry and heading is the query's |

## Subtree trends

The same series for an area: a team owns a kernel or a runtime, not an image.

| Rule | Reason |
|---|---|
| It takes the findings list's narrowings: a component at any version, or a component and everything under it, or every component of one package identifier and everything under them (`design-docs/data-model-graph.md` § Path traversal) | |
| Under a component, a finding on a version a rescan replaced counts where the build's present version of its name sits, for every series alike (`design-docs/data-model-graph.md` § Path traversal) | A bump closes what it fixed on the version it replaced |
| Whether an issue was present before the window is asked under the same narrowing | An issue that sat elsewhere in the build is new to the area; by a component's name it costs 722 ms on MySQL 8.4 and 471 ms on MariaDB against 45 ms on PostgreSQL, accepted until a deployment shows it as a problem (`design-docs/analytics-measurements.md` § Daily trend) |
| Across several builds it refuses | A subtree is one build's walk |
| A selection naming no product refuses before any build is counted | |
| The component resolves as on the findings list, after the selection is authorized | An unreadable product refuses the same whatever it holds |
| The export resolves the component before the file begins | A later refusal can only cut a file sent as success |

A carried patch shows as a step down: one naming what it resolves closes the
finding as patched on the first scan carrying it, one moving the version closes
it as revised (`design-docs/findings-closure.md` § Build-declared claims).

## Burndown

The backlog of one selection from a day 0, in daily steps, and where the recent
pace takes it: down to what has no fixed version, or to zero (REQ-54). Counted
in the trend's unit, an issue at a component, with the trend's identity rules
(§ Counts by identity). The query language reads it as two tables, `backlog`
and `moves` (`design-docs/analytics-queries.md` § Tables over time).

| Term | Meaning |
|---|---|
| **Left** | Open at a moment, with some finding of it in the selection open and not answered by a dismissal in force |
| **Done** | Left the backlog by a fix, a dismissal in force, or a publisher's statement that it is not affected, and not left since through now |
| **Added** | New or returned |
| **No fix** | Left at a moment, with no open finding of it in the selection holding a fixed version then |
| **No-fix floor** | What has no fix at the end of a day; the projection's target unless the reader turns it off |

| Series | An issue at a component counted in the day |
|---|---|
| Left | Left at the day's end, split by the severity it held |
| No fix | Left at the day's end with no fix, split by the severity it held |
| New | Left at the day's end for the first time, open at no moment before in the selection, not brought by a build's first scan |
| Returned | Left at the day's end, not at the end of the day before, and open at some moment before; a dismissal that lapsed or was withdrawn is one |
| Fixed | Left at the end of the day before, closed at this one's end, every closure in the day a resolution or a statement and one a resolution, and done; a closure another open finding of it spans is passed over (§ Counts by identity) |
| Dismissed | Left at the end of the day before, open at this one's end with every finding answered, or closed in the day by statements alone, and done |
| Returned after a gap | As on the trend; a mark |
| Baseline | As on the trend; a mark |
| Left, not done | Left at the end of the day before, not at this one's end, and neither fixed nor dismissed; a mark |

### Answered by a dismissal

| Rule | Reason |
|---|---|
| The dismissals are not applicable, wrong match, will not fix and already fixed (`design-docs/analytics-controls.md` § Dismissals and last uploads) | A dismissal is part of the work |
| A dismissal answers a finding where the deadline's test matches it: the product, the issue under any name it merged into, the occurrence, and the versions the finding holds, a wrong match at any version | One test for what a decision answers |
| A dismissal keyed on a consumer version answers a finding over the spans the build's edges held the component under that version, from the first run after the scan opening the edge to the first run after the scan closing it | A finding continues across its consumer's version (`design-docs/findings-closure.md` § Continued findings), so the edge intervals record the consumer it sat under |
| With one consumer name at two versions at one occurrence, a dismissal keyed on either version answers every row there over its edge's spans | The edges record the versions that held the component and name no row |
| One needing a second person is in force from each agreement to its withdrawal; one needing nobody from its proposal; either until the decision stopped applying | The deadline stops for a decision in force and for nothing else |
| A waiting proposal, a deferral, a planned upgrade and a promised patch answer nothing | A promise is not the fix |
| An issue at a component is answered only where every finding of it open at the moment is | Answered at one occurrence and open at another is not done (REQ-17) |
| A dismissal that lapses or is withdrawn puts the issue back, counted as returned, and its dismissed day stops counting | Done means still done now |
| A disclaimed closure counts as dismissed; a superseded or unexplained one is no departure that counts | `design-docs/analytics.md` § The counting unit |

### Day 0 and steps

| Rule | Reason |
|---|---|
| Day 0 is a picked day, or the day the earliest finding in the selection opened at any severity | Every severity of one selection is drawn from one day, so switching the severity never moves the axis |
| With no day picked, the moments are read from 729 days back and day 0 is the earliest opening among them; where the selection holds a finding closed by that day, day 0 stays 729 days back; the first opening is read on its own only where no moment is | Every finding opened since that day closed after it, so the read is the one day 0 asks for. Read on its own, the first opening cost a pass over every finding of the selection: 1.0 s on PostgreSQL over 8,069,776 findings, 26 to 31 s on MySQL over 2,017,318 (`design-docs/analytics-measurements.md` § A twenty-two build estate). A finding closed by that day opened before it, and the group index reads those as a range of each build, empty for a younger history |
| Steps are days ending at midnight UTC, from day 0's start through the coming midnight | The trend's steps |
| A day 0 more than 729 days back is moved to 729 days back, so at most 730 days are drawn, today included, and the answer and the file name the day used | Two years is the widest window (`design-docs/analytics.md` § The period a report covers) |
| What was left at day 0's start, and what had no fix then, is stated beside the first day | The lines start from it |

### No fix

What upstream had done about each finding at the end of a day, read from the
finding's row.

| Fix state the row holds | No fix at a moment |
|---|---|
| No fix released, or no fix scheduled | At every moment |
| Awaiting its installing package (`design-docs/findings-installed.md` § Judgment at an occurrence) | At every moment |
| A fixed version, with the day it became available | Until that day's end |
| A fixed version with no date | At no moment |
| Not given by the scanner, and no package judgment written | At no moment |

| Rule | Reason |
|---|---|
| An issue at a component has no fix where no open finding of it in the selection has one, whether a dismissal answers that finding or not | A fixed version anywhere in the selection is work this team can do |
| A fix state the scanner did not give is no claim that nothing is fixed | The floor is the part of the backlog nobody can finish, and a gap in a report proves nothing |
| A finding counted at its installing package is in no line of the burndown | Its package's finding is the one counted (`design-docs/findings-installed.md` § Counting) |
| The floor reads each finding through the same narrowing as left, visibility included (REQ-43) | An undisclosed finding moves no count for a reader who cannot see it |

### The projection

The best-fit pace over every day the chart draws, and the day the line reaches
its target at it (REQ-54). The burndown's query states both in its `PROJECT`
clause (`design-docs/analytics-queries.md` § Projection): `PROJECT open TOWARD
no_fix_yet, 0`. The target is today's no-fix floor, or zero where the reader
turns the floor off.

| Rule | Reason |
|---|---|
| The rate is the least-squares slope of the open count each day, from day 0's start through today, with what moves that are no work brought in taken out of each day's count, negated | A batch of fixes or disclosures on one day does not swing it; the fit adds no measurable time (`design-docs/analytics-measurements.md` § Disclosure dates and fitted pace) |
| The window is every day the chart draws, so a changed day 0 changes the window | The verdict follows the line a reader sees, all of it |
| `PACE LAST n DAYS` or `WEEKS` reads the same fit over the latest days it names, every day drawn where fewer are | A narrower window is a question a reader asks on purpose |
| The sheet's query names no `PACE` | The default is the window drawn |
| A window of fewer than two counts has no rate, and no date | A slope needs two points |
| The target is the no-fix floor at the end of today, with the floor on; on is the default | An issue nobody has fixed is not work this team can finish |
| With the floor off, the target is zero | A reader who wants everything gone asks for it |
| Where the rate is above zero, the date is today plus what is left above the target over the rate; past ten years no date is given | A date nobody plans by is noise |
| Where what is left is at the target, no date is given; with the floor on the screen says nothing with a fix is left | The floor is never above what is left, so at it everything with a fix is done |
| Where the rate is zero or below, a flat line included, there is no date; the screen says it is not converging and how many a day the fitted line grows by | A line drawn to a date that never comes reads as a plan |
| An issue moving onto or off the floor is no move of the rate | A fix published upstream is not work done here |
| First scans and returns after a gap are out of the rate | The inventory arriving or put right is not work |
| A departure left, not done is out of the rate: a closure that is no progress, or one since come back from | A line lowered by a removal or an unexplained closure is no work done |
| A return whose departure was inside the window is out of the rate with it; one whose departure was before the window is in it | A fix that did not hold nets to nothing, and work coming back from before the window is work arriving |
| The answer states the window's days, the count at its start and today, and what the moves taken out brought in, net | A reader checks the rate against the line drawn |

### Narrowing

| Rule | Reason |
|---|---|
| It takes the subtree trend's narrowings, with the same refusals (§ Subtree trends) | One meaning of a subtree |
| A component is chosen by name, or by a package identifier prefix (`design-docs/data-model-components.md` § Package identifier prefixes) | A repository is named by its identifier, never by the name its producer gave it |
| The answer names the packages a name or a prefix chose before the severity floor, with each one's ecosystem, at most 20, and whether it chose more | A name two ecosystems share reads as one otherwise, and a name with nothing at the floor still names its package |
| A severity names the least severe band kept; an unrated issue reads as medium | As every band filter reads it |
| Visibility applies to every read, the dismissals included, and the export reads through the same method (REQ-43, REQ-50) | |

### Added and done

Two running totals from day 0, on one axis: added, and done. The gap between
them is the net move. Each day's done is split into fixed and dismissed, so the
mix stays visible.

| Rule | Reason |
|---|---|
| Totals start at zero on day 0; the first scan, restored and left, not done marks are out of both | The inventory arriving or breaking is not work |
| The totals need not sum to the line's move; the totals and the marks together do | A superseded or unexplained closure lowers the line by a mark, and an issue done and back is a mark out and a return |

### Burndown sheet

The catalog's findings burndown page draws its three panels for the scope picked: what is left, the day's flows, and added and done.

| Rule | Reason |
|---|---|
| The left panel is the line from day 0's start, with the marks as dashed rules whose counts hover reads | The trend's chart shape |
| The flows panel beneath it draws the day's added above a zero rule and its fixed and dismissed below, in two colors | Done split, so the mix stays visible |
| Beside the total, the left panel draws a line for each severity band holding anything; an unrated issue is among the medium | A total falling while critical holds steady reads as progress |
| The left panel draws the no-fix floor as a dashed line, where it held anything on a day drawn | The gap between it and the total is the work this team can finish |
| The day's flows take one scale on both sides of the zero rule | A day's in and out compare |
| Hover on a day reads left, each band, the no-fix floor, each flow, both running totals and the dotted line where it reaches the day, and a mark's counts | |
| The three panels are one chart on one time axis, zoomed and hovered together, the zoom reset by a control | |
| The day the dotted line reaches its target is written under the axis where it falls inside the chart | |
| A legend entry switches a line, a flow, the dotted line or the marks off and on | |
| Each panel's legend sits just above it: the left panel's names the total, the bands, the no-fix floor, the dotted line and the marks; the flows panel's each flow; the third's the two running totals | `design-docs/interface-look.md` § Charts drawn with ECharts |
| A dotted line runs from today's count toward the target at the rate and ends there; the chart widens by as much again as is drawn at most, and past that the line ends at the edge at the count it would reach there | Two years of history and a ten-year date on one axis flatten the history |
| The added and done panel spans the left panel's days, the dotted line's included | A day sits at one place in both, so the two are read against each other |
| Every panel runs half the closest gap between days past day 0 and past the last day, or to the dotted line's end where that is further | The bars at either end stay whole (`design-docs/interface-look.md` § Charts) |
| One sentence above the chart, and the chart's label to a screen reader, say nothing is left where nothing is, and nothing with a fix is left where what is left is at the no-fix floor; otherwise they name the date the target is reached, more than ten years, or that it is not converging and about how many a day the backlog grows | The two are one statement |
| The screen-reader label also says how much of what is left has no fix | |
| Day 0 is a date field, empty for the first scan | |
| A severity switch keeps a band and worse | |
| A box beside it, "Stop at no fix", turns the no-fix floor off and on; it is on by default and kept in the address only where off | A link carries the choice. The severity switch picks a band, and this one a target, so the two carry different words |
| One field takes a name or a purl prefix: text starting `pkg:` is a prefix, anything else a name | Nobody types a prefix not starting with its scheme |
| The field holds the address's choice, emptied where Everything or a step back clears it | A box still reading a name says the chart is narrowed |
| The packages a choice matched are listed beneath the controls, each with its ecosystem where two share a name, and "and more" where the answer says it chose more | |
| A choice matching nothing open since day 0 says so in those words | "Matches nothing" reads as a typo |
| At or under a component arrives in a link from the dependency tree, a repository row or the component screen, and needs one build; without one the sheet asks for a build and reads nothing | The walk is one build's |
| The sheet asks two queries through the reader's own visibility: the daily `backlog` counted whole as `open`, with no fix released as `no_fix_yet` and by band, projected toward `no_fix_yet` then zero as `at_this_pace`; and the daily `moves`, a filtered count a move, `first_scan`, `returned_after_a_gap` and `left_not_done` among them, `added` counting new and returned and `done` fixed and dismissed (`design-docs/analytics-queries.md` § Counts) | Each line drawn is a column of the answer, named in the query, so "Open", "No fix yet" and "At this pace" are the query's words |
| The display draws `added` and `done` as running totals in the third panel | A running sum is presentation, which the display holds (`design-docs/interface-chart-builder.md` § Display) |
| The sheet draws its definition through the builder's renderer, and Open in builder carries the definition whole | The builder draws the identical chart (`design-docs/interface-chart-builder.md` § Built-in charts) |
| Turning the floor off asks the backlog again, projected toward zero alone | The line runs to the query's first target, so a target chosen is a query written |
| A first scan is marked on a day its baseline brought something | A count of builds first scanned is no row of `moves` |
| The toolbar's file is the backlog query's file, and a link beside the pace line is the moves query's file | Each file is one query's answer (`design-docs/analytics-queries.md` § Files) |
| The backlog file holds the backlog's counts a day, and names day 0, what the counts held then and where the pace takes it toward each target; the moves file holds each move a day | A file read later says what its line aimed at |

## Deadlines

A configured window from the finding's urgency, counted from first sighting
(REQ-33). Overdue is reported, never acted on.

| Rule | Reason |
|---|---|
| Known-exploited has its own window, the shortest | Otherwise the deadline contradicts the ranking |
| Anything unrated takes the medium window | Silence is no claim of mildness |
| Days remaining round down | Truncated, twelve hours overdue reads as due today |
| Stored at ingest, recomputed when the policy changes | Computed per request it is about eight seconds over 441,108 findings; stored, an indexed range scan |
| The clock stops only for a decision that applies: approved or needing nobody, at the versions this build ships. A dismissal takes the finding off; a deferral replaces the deadline with its date. A waiting proposal stops nothing, and "who is holding what" counts overdue by the same condition | |
| The overdue list is one range scan ordered on the stored deadline | Ordering by a computed deadline needs date arithmetic, which has no portable spelling, so it would be asked band by band; oldest-first and filtered loses an exploited finding due tomorrow behind old lows |
| A person is named on a row only where every occurrence has the same one | |
| Urgency is stored at ingest the same way | |

## Deadline compliance

Per severity: closed within the deadline against closed in total, and open past
it against open in total. A closed row keeps its deadline; only open rows lose
one, at end of life or below the minimum severity.

| Rule | Reason |
|---|---|
| Deferred by decision is split from plainly late: three numbers | Counted as failure, deferring stops and work runs late quietly |
| Only a deferral in force counts, until its date and at the versions it was made at | A waiting one would let a person take their own late work off. The outcome filter and the deferral-ending notice use the same test |
| A product is required, and every band returns, even empty | An occurrence carries no product |
| It says what carries no deadline: below the product's line, in a tag, out of support, and nothing upstream to take, the last linked to its own report | |
| Taking a population off the clock moves the rate upward, and the reader is told; a period spanning such a change is computed from two rules | The rows leaving are mostly late |
| Only the whole figure opens a list | The findings list reads a severity as that band or worse |
| Open in total is a column beside deferred and overdue | They are numerators |
| Occurrences are grouped by issue and component on their own columns, then the issue and its rating are joined | A rating is one per issue in a product, so the band is the issue's; 7.9 million findings in 22 builds read in 941 ms against 17.9 s (`design-docs/analytics-measurements.md` § Deadline compliance) |
| A closed occurrence is read only where it carried a deadline and closed in the period | Any other adds nothing to a figure, and a long history is mostly closed |
| The open occurrences a standing deferral covers are counted apart, from the decision side, and joined to each group after | Asked of each open occurrence, it is one lookup for each: 440,440 for 7.9 million findings (`design-docs/analytics-measurements.md` § Deadline compliance) |

## Remediation metrics

Fix velocity, time to remediate by severity, and aging buckets over a period.
Resolution is computed from scans (REQ-35), and a duration is a subtraction.

| Rule | Reason |
|---|---|
| A fix is counted in issues, fixed in the period its last occurrence the reader may see, in any product, closed by a fix | Fixed at one occurrence and open at another is not gone |
| An issue with any occurrence open is fixed in no period; an occurrence closed for a reason that is no fix is left out | |
| A fix is timed from the earliest occurrence opening to the last closing | |
| Time to fix is given twice per severity: from that opening, and from the issue's publication date (REQ-82), each to the last closing | The first measures this deployment's work; the second is what a customer or an auditor asks for |
| An issue with no publication date is in the first figure, out of the second, and counted per severity beside it | Timed from its first sighting instead, a sighting reads as a disclosure |
| A fix at or before its publication date counts as no time from publication | At disclosure nothing was left to fix; left out, the earliest fixes raise the average |
| A merged issue is timed from the date it holds, which a merge carries from the absorbed issue where the kept one has none (`design-docs/findings-issues.md` § Merged issues) | Every finding moves to the issue kept |
| Both figures and the undated count are over the same fixed issues, narrowed for the reader as the fix count is (REQ-43) | The date is public; which issues were fixed is not |
| Both figures and the undated count come from the one statement averaging the fixes | No slower at 102,645 findings: 98 ms on PostgreSQL either way (`design-docs/findings-measurements.md` § Time to fix from publication) |
| A code finding's figures have one clock | A rule has no publication date |
| The Program overview shows the two side by side per severity, "Since we saw it" and "Since published"; a severity with no dated fix shows a dash | |
| A publication figure leaving fixes out is underlined, and its hover counts them; the printed sheet writes the count beside it | The count stays beside the figure it changes, and a hover does not print |
| An occurrence one run recorded already closed is neither opened nor fixed | It was never open |
| A replaced inventory's check match on an issue with a known publication date is opened and fixed, timed from its opening to the replacement (`design-docs/findings-closure.md` § Replaced inventories) | It was open over that stretch |
| A check match marked publication date unknown is in no remediation figure | Its opening is the widest stretch it could have, so its duration is a guess |
| A check match withdrawn as never exposed is in no remediation figure, as in no run's opened count | It was never present |
| The check matches are one set each row is looked up in, never a condition asked of each row | Asked of each row, PostgreSQL compiles every figure: 1,685 ms against 170 ms at 103,095 findings (`design-docs/findings-measurements.md` § Remediation beside a check) |
| An issue with an occurrence open where the reader looks is left out before the occurrences are grouped, the open ones read through the build | Most issues closing in a month are open elsewhere: 11,144 issues closing in a month held 3,278,900 occurrences, and 424 were fixed (`design-docs/analytics-measurements.md` § A twenty-two build estate) |
| Over the whole deployment, or a scope of more than 500 builds, the fixes' occurrences are joined to their builds on an expression, so no index reads them build by build | InnoDB sampled 22 builds holding 2,017,318 findings as 455 findings a build, and MySQL read the product's findings build by build through an index: 147 s against 5.0 s (`design-docs/analytics-measurements.md` § A twenty-two build estate) |
| A scope narrower than the deployment, of at most 500 builds, lists its builds; the issues closing there are read first and listed too, up to 1,000, and asked as a subquery past that; below 200 builds MySQL and MariaDB estimate the list from the index, and from sampled statistics above | Joined on an expression, a small product's fixes read the occurrences of every issue closing anywhere: 565 ms against 11 ms on SQLite for one of 200 products; asked as a subquery, MySQL probes it once per occurrence, 176 ms against 13 ms (`design-docs/analytics-measurements.md` § Many products). MySQL gives up range access for a whole statement once its list of ranges passes the optimizer's memory bound, at about 2,000 values, and reads the table |

Each aging bucket carries its count by severity and how many hold no standing
decision.

| Rule | Reason |
|---|---|
| A bucket names its start and end in days; the last has no end | |
| A bucket's link asks for open at least its start and under its end, and lifts the list's defaults | It counts tags, end-of-life releases, planned work and below the line |
| Matched on the live key, never on both versions | The query joins no components; the question is whether anybody has said anything |
| An issue in two buckets counts in both, undecided in one only where an occurrence there is unanswered | |
| A rating naming no band ranks below every band | |
| The time difference is one engine-specific expression returning a fraction of a day | No portable spelling; a whole number scanned on none of the four |

The buckets are counted in three steps:

1. Each issue's open occurrences are counted per bucket, chunk by chunk of builds (`design-docs/analytics.md` § Computed on demand), from the group index alone.
2. The answered occurrences are counted per bucket apart: the decision occurrences in force, built from the decision side and joined on the finding.
3. An issue is open in a bucket holding an occurrence, and undecided there where its occurrences outnumber its answered ones; issues are then counted by bucket and strictest rating, a handful of rows.

## Holder workload

Work each person holds and how much is overdue, on the assignments screen.

| Rule | Reason |
|---|---|
| Counted in pieces of work: an issue in a component in a product | It agrees with the list behind it |
| Narrowed as every query is | A count discloses as a row does |
| Bounded, worst first | Unbounded, it grows and yields names |

## Effort by subject

What a period's decisions were about, most argued first: component, product,
arguments, reach, people, and outcomes.

| Rule | Reason |
|---|---|
| Counted in decisions, with occurrences beside them | Rows measure fan-out |
| Outcomes are part of the answer | Forty dismissals and forty promised upgrades differ |
| The subject is reached through findings at the decision's occurrences, in its own product, readable by the reader | A decision about something removed still names it; an unreadable finding's name is the disclosure |
| Dated by proposal | The audit log's rule |
| It takes the common period, and one product or one team picked from the teams that exist | |
| Only an administrator narrows it to a team, and the screen offers the team picker to an administrator alone | `design-docs/access-assignment.md` § Teams; a team's figures differenced against the audit log's proposers name its members |
| It pages, its total counting every row before the limit | |

## Triage latency

Two waits per severity, each the median, the ninetieth percentile and the
longest:

1. From a finding appearing to anybody proposing anything.
2. From a proposal to a second person agreeing.

| Rule | Reason |
|---|---|
| Percentiles are nearest-rank, the first observation at or past the position | Waits of one, two and thirty days have a median of two |
| The arithmetic runs in the application | Subtraction and percentiles are spelled four ways |
| A wait is measured from the finding the decision is about | An occurrence sits in every product |
| Bounded to the most recent few thousand decisions, saying how many and whether the ceiling was reached | |
| Throughput is per person: a decision in the window it was proposed, an agreement in the window it was given, a withdrawal to whoever withdrew it in the window the decision was proposed | Any triager on the product may withdraw. A withdrawal recorded with nobody named counts for nobody |
| Throughput, waits and send-backs count decisions, made, agreed and withdrawn alike; a wait runs from a decision's earliest finding to its first proposal | |
| Send-backs are counted for the deployment | The record holds no sender |
| It narrows to one product or one team's people | |
| A team narrows waits by proposer and throughput by who did each piece | |
| A team with nobody on it measures nothing | A narrowing never widens |
| Only an administrator narrows it to a team; anybody else is refused before the team is looked up | `design-docs/access-assignment.md` § Teams; a team's totals differenced against the audit log's proposers name its members |

## Repeated deferrals

Occurrences deferred more than once: how often, counted in decisions, and for
how long, counted as the deferral threshold counts
(`design-docs/triage-approval.md` § The deferral threshold). A withdrawn or lapsed
deferral counts for the part that ran, and overlapping stretches count once.

| Rule | Reason |
|---|---|
| The list is grouped in the application from every deferral the reader may read, and its file reads it once | A page of it costs the whole read |

## Limits

| Limit | Detail |
|---|---|
| An issue rated differently in two products counts once, in the strictest band | Trends, aging buckets and fixes agree on one screen |
| A removal before a narrower pace window, put right inside it, reads as no change in the pace | Only the return is in the window, and the departure is already in the line the window starts from |
| A band's change in level when one product's rating of an issue stops being its strictest open one is no move or mark | The band an issue counts in follows its strictest open rating; the total is held to its moves and marks, each band only where products agree |
| By build date, a replaced upload is read as of its last scan, never against today's vulnerability data | An issue published after it was replaced never counts against it, so an old upload can read cleaner than it was; a tag is rescanned daily and is the way to compare releases against today's data |
| By build date, a point moves when a later scan of an inventory it reads runs, and an upload replaced the moment it arrived is passed over | Each is what was known of it; nothing is stored |
| By build date, builds released in one week share a period however far apart they arrived | The axis is the date an inventory states, and Home's period is a week |
| A component a rescan removed, with no component of its name left in the build, sits beneath nothing | Its closures leave the trend of the component it sat beneath; there is no present version to count them at, as for code findings |
| A finding two dismissals answer at once counts twice toward its moment on the burndown | The moment's answered findings are summed over dismissals; one live decision per key keeps it rare |
| A dismissal needing nobody that was sent back is read as never in force, and one sent back after an agreement keeps the agreement's span | The record keeps whether it is sent back, not when |
| A build's own suppression or a statement applied to an open finding is no answer on the burndown | Neither records when it took effect |
| A lapsed or withdrawn dismissal later revised reads as in force across the gap, to the revision where it needs agreement | Revising clears when it stopped applying |
| The no-fix floor reads a finding's fix state as it stands now at every moment, the day a fixed version became available excepted | A finding's row holds no history of its fix state, so a fix withdrawn upstream moves no past day |
| A fixed version with no date it became available counts as fixed from the finding's opening | Nothing held says when it became available |
| Remediation over the whole deployment of many small products reads slower on SQLite and PostgreSQL than joining builds by index | 1.53 s against 1.27 s on SQLite and 480 ms against 445 ms on PostgreSQL across 200 products (`design-docs/analytics-measurements.md` § Many products); joined by index, MySQL read a 22-build product's findings build by build, 147 s against 5.0 s (`design-docs/analytics-measurements.md` § A twenty-two build estate) |
