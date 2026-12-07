# Counts opened as lists

The list behind one count of a chart query's answer, and what changed over a
range dragged across one: which count or range a link names, how each table's
rows are read so the list holds exactly what the count counted, how the list is
summarized and narrowed, what a row names, and its file.

Satisfies REQ-42, REQ-43, REQ-50, REQ-54, REQ-91, REQ-92.

REQ-92: every count a chart draws opens as the list of what it counted, under the
query's filters and the reader's visibility. The list is read by the computation
the count is read by, never by a second query written to agree with it.

REQ-91: the count is named by the query it belongs to, checked as any query is,
so the list takes the catalog's filters, exclusions, names by their start and
a count's own conditions without a vocabulary of its own.

REQ-54: on `backlog` and `moves` a row is one issue at a component by its
identifying name, as the burndown and the trend by build date count it; a move
is one of their moves, marks included. On a code finding table a row is one
code finding by its occurrence, as the code finding trend and the release line
count it.

REQ-42 and REQ-43: the rows come from the subject's own burndown, trend or
statement, and every finding a row is named by is read through the subject's
visibility.

REQ-50: the list exports as a file, read the same way.

## Contents

- [The cell](#the-cell)
- [Changes over a range](#changes-over-a-range)
- [Windowed reads](#windowed-reads)
- [Rows of each table](#rows-of-each-table)
- [Summaries and narrowing](#summaries-and-narrowing)
- [Row contents](#row-contents)
- [Refusals](#refusals)
- [Visibility](#visibility)
- [The file](#the-file)
- [The screen](#the-screen)
- [Tests](#tests)
- [Limits](#limits)

## The cell

A link names one count of one query: the query, as text or as its JSON, and the
cell.

| Part | Rule |
|---|---|
| The query | Checked as `POST /v1/query` checks it, after the asker is authorized |
| `count` | A count's column by its name; absent, the first count |
| `from` | Over time, the period the count sits in, by the date the answer writes it; refused on a count of what is open now |
| `through` | The last period of a range from `from`, both included; on `moves`, `code_moves` and `open_findings` by `opened_at` alone |
| `value` | One value of each breakdown the series sits at, as `field:value`; a breakdown named in none is every value, as a series summed over it draws |
| `change` | The change over the range from `from` through `through` in place of one count, as § Changes over a range describes |
| `narrow` | The rows at one key of a summary, as `field:key`, as § Summaries and narrowing describes |
| `grouped` | The rows grouped by component as well |

A count with conditions of its own keeps them: `COUNT(*) FILTER (WHERE move IN
('fixed', 'dismissed'))` opens fixes and dismissals alone.

## Changes over a range

A change answers why a line moved over a range: every row that put an issue at
a component on the line or took one off it, both ways, with each kind's count.

| Table | A change holds | It explains |
|---|---|---|
| `moves`, `code_moves` | Every move of every period dated from `from` through `through`, whatever the count, of the selection the query keeps | The backlog line under the same selection, from the period before `from` to `through` |
| `backlog` | Each issue at a component one of the snapshots at `from` and `through` holds and the other does not, as `joined` or `left`, at the count's conditions | The count, from `from` to `through` |

| Rule | Reason |
|---|---|
| The moves in less the moves out, marks included, are the line's change | A first scan, a return after a gap and a departure not done move the line as any move does; the chart marks them rather than counting them as work |
| A move out is fixed, dismissed, left not done, or on `backlog` left | The moves that take an issue at a component off the line |
| A change of moves names no count | Every move moves the line; one count's conditions would leave part of the change out |
| The selection's filters hold, and the floor that stops a projection at what has no fix does not | The floor shapes a projection, never a move |
| The answer holds each kind's count, and on `backlog` the two snapshots compared | The page says both sides of the change before any row is read |
| A change of `backlog` by `built_at` compares the two readings | The trend by build date is a snapshot at each reading |

## Windowed reads

Moves by the day moved are read from the burndown walked over the range alone.

| Rule | Reason |
|---|---|
| The walk starts at the range's first period, or at day 0 where that is later | An issue's state at the start is read from the findings open then; whether a move in is new, a return, a first scan, or a departure done is read from the issue's own findings, runs and dismissals, whenever the walk starts |
| It reads the issues with a finding in the selection opened or closed inside the range, or a dismissal holding one starting or stopping inside it | Only those change state inside it; a fixed version becoming known moves nothing |
| The openings and closings are read as rows, never grouped, and the read stops at the first issue past the threshold | A window holding day 0 moves nearly every issue; grouped, SQLite sorts every one before it answers |
| Past one batch of 500 issues, every issue is read in one pass | More batches cost as much as one read of all, or more (`design-docs/analytics-measurements.md` § A window of moves) |
| The moves the window tells on its days are the moves the whole walk tells on them | Pinned on every day and every range of up to a week of every burndown shape |
| A backlog snapshot, a change of `backlog`, and moves by `built_at` read the whole walk | Every issue open at a snapshot is needed, and the trend by build date is a walk of its own |

## Rows of each table

| Table | A row | Read from |
|---|---|---|
| `moves` | One move of an issue at a component, on the day it moved | The burndown the answer reads, worked out again with each move it counts told |
| `backlog` | One issue at a component at the period's snapshot, once however many builds hold it | The same burndown, with each stretch of days an issue held one state told: on the backlog, or open and answered by a dismissal |
| `moves` by `built_at` | One issue at a component in one period's snapshot and not the one before, or the reverse: new, baseline, returned, returned after a gap, or fixed | The trend by build date the answer reads, worked out again with each move it counts told at the reading it moved in |
| `backlog` by `built_at` | One issue at a component open in the period's snapshot, each build read as its newest upload by then left it | The same trend, with each issue open at a reading told |
| `open_findings` | One issue at a component in a product, with its open findings counted; by `release` or `opened_at`, at the component's identifying name | The answer's own statement, its first level ungrouped and kept to the cell |
| `code_findings` | One code finding not fixed at the period's last snapshot, by its occurrence, once however many builds hold it | The code finding trend the answer reads, worked out again with the days each occurrence is not fixed told |
| `code_moves` | One code finding opened or fixed on a day of the period, the window's first day excepted | The same trend: an opening at the start of a stretch not fixed, a fix at its end |
| `code_releases` | One code finding a release the answer shows counts, with every state it stands in on the release's builds | The release line the answer reads, worked out again with each occurrence it counts told |

| Rule | Reason |
|---|---|
| The burndown tells each issue as it counts it, in the same walk | A second computation agreeing with the count is a copy that drifts; one walk cannot disagree with itself |
| A burndown worked out without a list tells nothing, at no cost | The chart's own reads are unchanged |
| A move is kept by the query's moves and bands, the count's own conditions, and the cell's values, as the count adds it | The same three tests the count applies, in the same order |
| A backlog row is kept by band, fixed version and dismissal the same way, read at the period's last day | A period of a snapshot column is its last snapshot |
| A range of moves holds every move of every period dated inside it | A dragged range is the sum of the bars it covers |
| A range of a backlog or of `code_findings` without `change` is refused | A snapshot is one moment, and two snapshots' issues are no count the chart draws |
| By `built_at` a period is one reading, and a move compares it with the reading before | The trend reads each build at its newest upload by the period's end, so its moves are the difference between two snapshots, never a day's events |
| By `built_at` a move is kept under no band and listed at the band the issue was open at | The answer counts a move by build date under no band, since a baseline carries none; the list says the band it read |
| By `built_at` a backlog row is fixed and not dismissed | The trend by build date tells neither, and the answer counts every issue that way |
| By `built_at` an issue published and first seen after its upload was built is listed as new at the reading the earlier falls in, and in no snapshot before it | The walk counts a finding from the later of the build time and the earlier of the publication date and its first sighting (REQ-54), and the list is that walk's |
| A code finding row is one occurrence, named by one of its findings | The trend counts an occurrence once however many builds hold it: at a snapshot, the latest opened of its findings not fixed then; on an opening, the finding that opened; on a fix, the one fixed |
| A code move in the window's first day is not listed | The answer leaves a period holding it unknown, since that day has no day before it |
| A `code_releases` row is kept by the state or tiers its count names, and the cell's release, day and tier | The tests the count applies, in the same order; a count naming no release lists every release the answer shows, after its order and limit |
| An `open_findings` row is the first level's group, filtered on each cell value at the second level and on the count's own conditions | The count adds those groups; `count` is the measure's own aggregate over the rows |
| `total` is how many rows; `count` is the cell's number | They differ only for a count of distinct issues or components, whose rows are issues at components |
| Moves order by day, then the move's place in the catalog, then band worst first, then issue | The order a reader scans a spike in |
| Code findings order by day or release, then move, then tier highest first, then occurrence | The same scan, by the code finding's own rating |

## Summaries and narrowing

On `moves` and `backlog` the answer spreads every row of the list over six
fields before a page is cut.

| Field | Key | Label |
|---|---|---|
| move | The move | The move |
| day | The day | The day |
| severity | The band | The band |
| component | The identifying name | The component's name |
| build | The build's identifier | Product, branch or tag, and variant |
| run | The run's identifier, or `none` for a row no run moved | The run and its build |

| Rule | Reason |
|---|---|
| A summary holds its 50 largest values, most first, and how many values there are | A reader picks among the largest; the count says what is left |
| The run of a move out is the run that closed its finding; of every other row, the run that opened it | The upload or rescan that moved the row |
| `narrow` keeps the rows at a key of each field named, one key a field | A summary entry is a link to its rows |
| `count` and `moved` stay the whole list's under `narrow`; `total`, the summaries and the groups are the rows kept | The page keeps saying what the whole change was, while the summaries spread the part listed |
| `grouped` adds up to 30 components holding most, each with its first 5 rows | The largest components hold most of a spike; the rest are a narrowing away |
| `open_findings` and the code finding tables have no summaries, and refuse `narrow` | Their rows are read by other computations, which tell no runs or identifying names |

## Row contents

A row names the issue, the component at the version it was read at, and one
finding behind it, read after the page is cut.

| Field | Moves | Backlog | Open findings |
|---|---|---|---|
| Day | Day moved | Snapshot day | Day the earliest open finding opened, by `opened_at` |
| Move | The move | — | — |
| Severity | Band counted | Band at the snapshot | Band of the rating in force |
| Fix released, dismissed | — | As at the snapshot | — |
| Product, branch or tag, variant | Of the finding moved | Of a finding holding it | Of the finding naming it |
| Finding | The finding moved: on the way in, the one open at the severity counted; on the way out, one that closed that day, a fix before a statement before any other, or the one open the day before | One open at the snapshot | The first open finding of the row, by identifier |
| Opening run | The run that opened the finding, and the upload it read | The same | The same |
| Closing run and reason | On a move out, the run that closed the finding, the upload it read, and the closure reason | — | — |
| Decision | On a dismissal, a return or a departure, the dismissal that started or stopped answering it that day, and its outcome | — | — |
| Occurrences | — | — | Open findings it holds |

| Rule | Reason |
|---|---|
| A run names the upload it was the first of its build to read, or says it was a rescan of an upload an earlier run read, as it recorded at its start (`design-docs/ingest.md` § The upload a run read) | An upload arrives before its graph is applied, and a failed one never is, so the run that read it is what can say |
| A run stored before runs recorded what they read names neither, nor does one whose upload failed after it read it | Nothing held says which upload it read |
| Each page reads what its rows' runs read in one lookup by run | Bounded by the page, as the names are |
| An `open_findings` row is one row of the chart's first level, so a breakdown the cell leaves out, such as variant under a series by product, splits an issue at a component into a row per value | The row's finding is chosen inside that row, so each names its own variant, and the finding orders rows that tie |
| Names are read for a page at a time, over the builds the page's rows sit in; a file names its rows in pages of 500 | A row's names come from three lookups, bounded by the page, never by the reader's estate |

A code finding row names other things.

| Field | Code findings | Code moves | Code releases |
|---|---|---|---|
| Day | Snapshot day | Day moved | — |
| Move | — | `opened` or `fixed` | — |
| Issue | The rule | The rule | The rule |
| Occurrence, path and line | Of the finding read by | The same | The same |
| Component and version | The component it is placed on, or the build itself | The same | The same |
| Tier | Its rule's, as rated now | The same | The same |
| Series and method | The analyzer series and testing method counted | The same | — |
| Release and states | — | — | The release counting it and every state it stands in there |
| Product, branch or tag, variant | Of the finding read by, which addresses its evidence | The same | The same |

## Refusals

Each refusal answers 422 and says what to send instead.

| Asked | Refusal |
|---|---|
| A count over time with no `from`, or one of what is open now with one | A count over time sits in a period, one of what is open now in none |
| `through` before `from`, or a range on `backlog` or `code_findings` without `change` | A snapshot count is one moment; on `backlog` a change compares two, on `code_findings` a range's moves are `code_moves` |
| `change` on `open_findings`, `code_findings`, or a query not over time | A change is read from moves, code moves or a backlog over time |
| `change` on `backlog` without a later `through` | A change of a backlog compares two snapshots |
| `change` with `count` on `moves` or `code_moves` | A change lists every move |
| `narrow` not written as `field:key`, of a field no summary holds, naming a field twice, or on a table without summaries | Names the fields, or says to leave `narrow` out |
| A `value` of a field the query does not break down by, or a value its field does not take | Names the breakdowns, or the values the field takes |
| A count the query does not hold | Names the counts it holds |
| A `value` not written as `field:value`, or one naming a field twice | Says to send `field:value`, one value a field |

## Visibility

| Rule | Reason |
|---|---|
| The burndown and the statement read with the asker's subject | REQ-43: the list is the count with the details |
| A finding naming a row is read through the subject's visibility | A row whose finding is unread names no product and no finding |
| A product the asker cannot read lists nothing, as one never declared, with the cell still checked | REQ-42: a held and an unheld name answer alike |
| A non-person is refused before the query is read | Authorization comes before any name is resolved |
| A code finding table's count is security testing material: a product named whose material the asker does not read is refused with 403 before any other name is resolved; none named is every product whose material the asker reads | The answer's own selection, read by the same resolution |
| A code finding naming a row is read through the subject's code finding visibility in its product | A row is never wider than the trend it came from |

## The file

`GET /v1/query/counted.{format}` holds every row, read whole before the first
byte, as `design-docs/analytics-exports.md` describes. It states the query, its
text where sent as text, the count, the period or range, the values, whether it
is a change, and the count the rows make. A change's file holds every move of the change; `narrow`
does not apply to a file.

## The screen

The list at `/analytics/counted` carries the link's parameters in its address,
with `back` naming the screen it was opened from. A chart reaches it as
`design-docs/interface-chart-builder.md` § Counts opened from a chart describes.

| Part | Content |
|---|---|
| Back link | The screen named by `back`: a report by its catalog name, the chart builder or home by theirs, any other screen as Back, restoring the chart as it was. A `back` that is not a path of this application, or holds a control character or a backslash, draws no link |
| Heading | One sentence: "12 new on 2026-03-02", or for a change "Open fell from 140 on 2026-03-01 to 128 on 2026-03-04 (−12)" |
| Filters | One chip a filter of the query and of the count's own `FILTER (WHERE …)`, with "Every product" and "all severities" where none narrows them, then a chip for each field every row shares. A change of moves lists every move whatever its count keeps, so it takes the query's alone |
| Query | The query's text behind "Show query" |
| Sides | On a change, Left and Joined, each move with its count, a mark saying so; each narrows the rows to its move |
| Summaries | By component, build, upload or rescan, severity, day, and on a count by move: six entries with a bar each, the rest on request, each narrowing the rows to it |
| Narrowed | One chip a narrowing, each removing it |
| Rows | Grouped by component, the three largest open, each with its first 5 rows by version and a link narrowing to the rest; a flat list of pages of 50 on request, or when narrowed to a component. A move in shows the run that opened it, a move out the run that closed it, as the summary by upload or rescan keys it |
| Files | CSV and JSON of the whole list |

| Rule | Reason |
|---|---|
| The heading and filters are drawn from what the chart hands the screen before the list is read | The page says what it is about at once, and fills in its rows after |
| A change claims the line's move only while the list's moves in less its moves out equal it | A sentence the rows contradict is a wrong number; the fallback says the moves and their net |
| A column every row shares is said once as a chip | A column of one value is read once and skipped thereafter |
| A row is one run: the closing run of a move out, the opening run otherwise | The upload or rescan that moved it |
| Why shows the closure reason and the decision on a move out | What took it off the line |
| No link opens the rows in Dependency findings | The findings list filters open findings now; a move, a snapshot and a change are none of those |

| Column | Shown |
|---|---|
| Day, or As of | Where rows differ in it |
| Move | Where rows differ in it |
| Issue, opening its finding | Always |
| Component and version, its purl on hover | Always |
| Severity | Where rows differ in it |
| Product · branch or tag · variant | Where rows differ in it |
| Fix released, Dismissed | A backlog snapshot |
| Findings | `open_findings` |
| Upload: the run, and the upload it read linked to what it changed, or Rescan | Where rows differ in it |
| Why | Where a row is a move out |

A run stored before runs recorded what they read, or whose upload failed after
it read it, shows the run alone, and says so on hover.

A code finding table lists Release, Rule, opening the code finding's evidence on
its build, Where as path and line, Component, Tier, and Series, or on
`code_releases` the states it stands in.

## Tests

| Test | Pins |
|---|---|
| `TestEveryCountOpensAListOfExactlyWhatItCounted` | For every cell of queries over `moves`, `backlog` and `open_findings`, by the day moved and by build date, with breakdowns, a component left out, a band floor, count conditions and periods by day and week, and for every series of a query broken down twice, the list's count equals the answer's, no page lists a row twice, a series lists its cells' rows, and a range from the first period known to the last holds their sum where the table takes one; on every engine |
| `TestAFileOfMoreRowsThanABatchNamesEveryRow` | A file of more rows than one batch names every row's build and finding; on every engine |
| `TestAWildcardCountOpensAListOfExactlyWhatItCounted` | A `component` or `purl` start kept or left out, on `moves`, `backlog` and `open_findings`, lists exactly its count, and only the components the start chooses, or only the rest; on every engine |
| `TestASeriesOverABreakdownItLeavesOutListsEachValueOnce` | One issue at one component in two variants is two rows of a series by product, each naming its own variant |
| `TestACountByBuildDateListsTheDifferenceBetweenSnapshots` | An upload moving the kernel past two issues and the next moving it back list two fixes, then two returns, a snapshot between them nothing, and a range both |
| `TestACountByBuildDateListsAnIssueAtItsPublication` | By build date, an issue published after its build is listed as new on its publication day alone and an undated one in the build's baseline; by the day moved, both on the scan's day and nothing on the publication day; every count of both lists exactly what it counts; on every engine |
| `TestEveryCountOfACodeFindingTableOpensAListOfExactlyWhatItCounted` | The invariant over `code_findings` by tier, series and method, `code_moves` with a count condition, and `code_releases` by state, tier and release; each code move names its rule, series and tier; a change of `code_moves` holds a day's every move by kind; a release's file holds its code findings |
| `TestACountOfACodeFindingTableOpensOnlyWhatTheReaderMaySee` | A reader without security testing material is refused 403 on each table and its file, a made-up branch alike; a product unseen lists nothing; a range of `code_findings` is refused |
| `TestARangeOfMovesHoldsEveryMoveOfItsPeriods` | A range lists every move of its periods, each fix with its reason, each dismissal with its decision, in the list and its file |
| `TestACountOpensOnlyWhatTheReaderMaySee` | Each role lists the issues its own count holds, in the list, its count and its file, by the day moved and by build date, each opened by a run naming the upload it read; an unseen product and an undeclared one list alike; nobody signed in is refused |
| `TestAMoveNamesTheUploadItsRunRead` | A run after an upload names it, a rescan of it names none, and a run after a second upload names the second, in the list and its file |
| `TestAMalformedCountIsRefusedSayingWhatToSend` | Each refusal above |
| `TestADraggedRangeExplainsTheLinesChange` | Over every range of every day of a week, under no filter, a band floor, a product, a component left out, and a component start kept and left out, the moves in less the moves out equal the backlog line's change from the day before the range, and each kind's count sums to the list; on every engine |
| `TestAChangeOfABacklogIsTheDifferenceBetweenItsSnapshots` | Over every pair of snapshots of a backlog count, with a component left out and with a count condition, the joined less the left equal the count's change, and each row is held by exactly the snapshot its move says; on every engine |
| `TestAListNarrowsToEachValueItsSummaryNames` | Each summary spreads every row of a change, a list narrowed to each entry holds the rows the entry says with the whole change's count, and the groups hold every row; on every engine |
| "what a count counted" | The screen's rows and links, each run's upload linked to what it changed, a rescan, an older run alone with its hover, a code finding table's rows and their evidence link, its file, a page moved in the address, and a refusal |
| "what a dragged range changed" | The heading and filters before the list is read, the back link, Left and Joined narrowing the rows, no line claimed against its moves, a shared column said once, and groups narrowing to a component's rest |
| `movedAsWalked`, inside the burndown tests | On every day and every range of up to a week of every burndown shape, the moves the window's walk tells are the whole walk's, by move, band, issue at a component and dismissal |
| `listedAsCounted`, inside the burndown tests | On every day of every burndown shape, the moves and states the burndown tells are its counts, by move, band and fixed version |
| `builtListedAsCounted`, inside the trend by build date tests | At every reading of every trend shape, the issues told open and each move told (new, baseline, fixed, returned, returned after a gap) are its counts, by band |

## Limits

| Limit | Detail |
|---|---|
| A range of `code_findings` is refused | No change of code findings is read; a range's code moves are on `code_moves` |
| The list is worked out again | Opening a count reruns the burndown the chart read, over its range where it lists moves by the day moved; nothing is kept between the two requests |
| A window starting at day 0 reads every issue | Nearly every issue moves on its first day, so the window costs what the chart costs |
| A backlog snapshot and a change of a backlog cost what the chart costs | Every issue open at a snapshot is read from the whole walk |
| A change is explained against a line only on a chart that draws one, unbroken down | The screen compares the line's two ends; a line per series has no one change |
| `open_findings` and the code finding tables have no summaries or groups | Their lists are read by statements that tell no runs or identifying names |
| A row names one finding | An issue at a component held by several builds is named by one of its findings; the finding's page names the rest |
