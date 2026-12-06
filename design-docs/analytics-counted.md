# Counts opened as lists

The list behind one count of a chart query's answer: which count a link names,
how each table's rows are read so the list holds exactly what the count
counted, what a row names, and its file.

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
- [Rows of each table](#rows-of-each-table)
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

A count with conditions of its own keeps them: `COUNT(*) FILTER (WHERE move IN
('fixed', 'dismissed'))` opens fixes and dismissals alone.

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
| A range of a backlog or of `code_findings` is refused | A snapshot is one moment, and two snapshots' issues are no count the chart draws; a dragged range lists the moves between them instead |
| By `built_at` a period is one reading, and a move compares it with the reading before | The trend reads each build at its newest upload by the period's end, so its moves are the difference between two snapshots, never a day's events |
| By `built_at` a move is kept under no band and listed at the band the issue was open at | The answer counts a move by build date under no band, since a baseline carries none; the list says the band it read |
| By `built_at` a backlog row is fixed and not dismissed | The trend by build date tells neither, and the answer counts every issue that way |
| A code finding row is one occurrence, named by one of its findings | The trend counts an occurrence once however many builds hold it: at a snapshot, the latest opened of its findings not fixed then; on an opening, the finding that opened; on a fix, the one fixed |
| A code move in the window's first day is not listed | The answer leaves a period holding it unknown, since that day has no day before it |
| A `code_releases` row is kept by the state or tiers its count names, and the cell's release, day and tier | The tests the count applies, in the same order; a count naming no release lists every release the answer shows, after its order and limit |
| An `open_findings` row is the first level's group, filtered on each cell value at the second level and on the count's own conditions | The count adds those groups; `count` is the measure's own aggregate over the rows |
| `total` is how many rows; `count` is the cell's number | They differ only for a count of distinct issues or components, whose rows are issues at components |
| Moves order by day, then the move's place in the catalog, then band worst first, then issue | The order a reader scans a spike in |
| Code findings order by day or release, then move, then tier highest first, then occurrence | The same scan, by the code finding's own rating |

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
| `through` before `from`, or a range on `backlog` or `code_findings` | A snapshot count is one moment |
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
text where sent as text, the count, the period or range, the values, and the
count the rows make.

## The screen

Behind the count, at `/analytics/counted`, carries the link's parameters in its
address and lists a page of 50, with the file's links beside its heading.
A chart reaches it as `design-docs/interface-chart-builder.md` § Counts opened from a chart
describes.

| Column | Table |
|---|---|
| Day, or As of | `moves`, `backlog`, `code_findings`, `code_moves` |
| Move | `moves`, `code_moves` |
| Issue, opening its finding | `moves`, `backlog`, `open_findings` |
| Component and version, its purl on hover | `moves`, `backlog`, `open_findings` |
| Severity | `moves`, `backlog`, `open_findings` |
| Product · branch or tag · variant | `moves`, `backlog`, `open_findings` |
| Fix released, Dismissed | `backlog` |
| Findings | `open_findings` |
| Opened by: the run, and the upload it read linked to what the upload changed, or Rescan | `moves`, `backlog`, `open_findings` |
| Closed by, Why: the run and the upload it read or Rescan, the closure reason and the decision | `moves` |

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
| `TestEveryCountOfACodeFindingTableOpensAListOfExactlyWhatItCounted` | The invariant over `code_findings` by tier, series and method, `code_moves` with a count condition, and `code_releases` by state, tier and release; each code move names its rule, series and tier; a release's file holds its code findings |
| `TestACountOfACodeFindingTableOpensOnlyWhatTheReaderMaySee` | A reader without security testing material is refused 403 on each table and its file, a made-up branch alike; a product unseen lists nothing; a range of `code_findings` is refused |
| `TestARangeOfMovesHoldsEveryMoveOfItsPeriods` | A range lists every move of its periods, each fix with its reason, each dismissal with its decision, in the list and its file |
| `TestACountOpensOnlyWhatTheReaderMaySee` | Each role lists the issues its own count holds, in the list, its count and its file, by the day moved and by build date, each opened by a run naming the upload it read; an unseen product and an undeclared one list alike; nobody signed in is refused |
| `TestAMoveNamesTheUploadItsRunRead` | A run after an upload names it, a rescan of it names none, and a run after a second upload names the second, in the list and its file |
| `TestAMalformedCountIsRefusedSayingWhatToSend` | Each refusal above |
| "what a count counted" | The screen's rows and links, each run's upload linked to what it changed, a rescan, an older run alone with its hover, a code finding table's rows and their evidence link, its file, a page moved in the address, and a refusal |
| `listedAsCounted`, inside the burndown tests | On every day of every burndown shape, the moves and states the burndown tells are its counts, by move, band and fixed version |
| `builtListedAsCounted`, inside the trend by build date tests | At every reading of every trend shape, the issues told open and each move told (new, baseline, fixed, returned, returned after a gap) are its counts, by band |

## Limits

| Limit | Detail |
|---|---|
| A range of a snapshot table is refused | A backlog or `code_findings` count is one snapshot; a range's moves are on `moves` and `code_moves` |
| The list is worked out again | Opening a count reruns the burndown the chart read; nothing is kept between the two requests |
| A row names one finding | An issue at a component held by several builds is named by one of its findings; the finding's page names the rest |
