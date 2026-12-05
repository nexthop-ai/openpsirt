# Counts opened as lists

The list behind one count of a chart query's answer: which count a link names,
how each table's rows are read so the list holds exactly what the count
counted, what a row names, and its file.

Satisfies REQ-42, REQ-43, REQ-50, REQ-54, REQ-91, REQ-92.

REQ-92: every count a chart draws opens as the list of what it counted, under the
query's filters and the reader's visibility. The list is read by the computation
the count is read by, never by a second query written to agree with it.

REQ-91: the count is named by the query it belongs to, checked as any query is,
so the list takes the catalog's filters, exclusions and a count's own
conditions without a vocabulary of its own.

REQ-54: on `backlog` and `moves` a row is one issue at a component by its
identifying name, as the burndown counts it; a move is one of the burndown's
moves, marks included.

REQ-42 and REQ-43: the rows come from the subject's own burndown or statement,
and every finding a row is named by is read through the subject's visibility.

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
| `through` | The last period of a range from `from`, both included; on `moves` and on `open_findings` by `opened_at` alone |
| `value` | One value of each breakdown the series sits at, as `field:value`; a breakdown named in none is every value, as a series summed over it draws |

A count with conditions of its own keeps them: `COUNT(*) FILTER (WHERE move IN
('fixed', 'dismissed'))` opens fixes and dismissals alone.

## Rows of each table

| Table | A row | Read from |
|---|---|---|
| `moves` | One move of an issue at a component, on the day it moved | The burndown the answer reads, worked out again with each move it counts told |
| `backlog` | One issue at a component at the period's snapshot, once however many builds hold it | The same burndown, with each stretch of days an issue held one state told: on the backlog, or open and answered by a dismissal |
| `open_findings` | One issue at a component in a product, with its open findings counted; by `release` or `opened_at`, at the component's identifying name | The answer's own statement, its first level ungrouped and kept to the cell |

| Rule | Reason |
|---|---|
| The burndown tells each issue as it counts it, in the same walk | A second computation agreeing with the count is a copy that drifts; one walk cannot disagree with itself |
| A burndown worked out without a list tells nothing, at no cost | The chart's own reads are unchanged |
| A move is kept by the query's moves and bands, the count's own conditions, and the cell's values, as the count adds it | The same three tests the count applies, in the same order |
| A backlog row is kept by band, fixed version and dismissal the same way, read at the period's last day | A period of a snapshot column is its last snapshot |
| A range of moves holds every move of every period dated inside it | A dragged range is the sum of the bars it covers |
| A range of a backlog is refused | A snapshot is one moment, and two snapshots' issues are no count the chart draws |
| An `open_findings` row is the first level's group, filtered on each cell value at the second level and on the count's own conditions | The count adds those groups; `count` is the measure's own aggregate over the rows |
| `total` is how many rows; `count` is the cell's number | They differ only for a count of distinct issues or components, whose rows are issues at components |
| Moves order by day, then the move's place in the catalog, then band worst first, then issue | The order a reader scans a spike in |

## Row contents

A row names the issue, the component at the version it was read at, and one
finding behind it, read after the page is cut.

| Field | Moves | Backlog | Open findings |
|---|---|---|---|
| Day | Day moved | Snapshot day | Day the earliest open finding opened, by `opened_at` |
| Move | The move | — | — |
| Severity | Band counted | Band at the snapshot | Band of the rating in force |
| Fix released, dismissed | — | As at the snapshot | — |
| Product, branch or tag, variant | Of the finding moved | Of a finding holding it | Of an open finding of it |
| Finding | The finding moved: on the way in, the one open at the severity counted; on the way out, one that closed that day, a fix before a statement before any other, or the one open the day before | One open at the snapshot | One open now |
| Opening run and upload | The run that opened the finding, and the newest upload of its build received by the time the run started | The same | The same |
| Closing run, upload and reason | On a move out, the run that closed the finding, its upload, and the closure reason | — | — |
| Decision | On a dismissal, a return or a departure, the dismissal that started or stopped answering it that day, and its outcome | — | — |
| Occurrences | — | — | Open findings it holds |

| Rule | Reason |
|---|---|
| A run's upload is the newest of its build received by the time it started | A run reads the build's inventory as it stands; no column ties a run to an upload |
| A check run names no upload | It read an inventory no longer current |
| Names are read for a page at a time; a file names its rows in pages of 500 | A row's names come from three lookups, bounded by the page |

## Refusals

Each refusal answers 422 and says what to send instead.

| Asked | Refusal |
|---|---|
| A count by `built_at` | Its moves are differences between snapshots by build date; read `moved_at` or `as_of` |
| A count of `code_findings`, `code_moves` or `code_releases` | Their screens list them |
| A count over time with no `from`, or one of what is open now with one | A count over time sits in a period, one of what is open now in none |
| `through` before `from`, or a range on `backlog` | |
| A `value` of a field the query does not break down by, or a value its field does not take | |
| A count the query does not hold | Names the counts it holds |

## Visibility

| Rule | Reason |
|---|---|
| The burndown and the statement read with the asker's subject | REQ-43: the list is the count with the details |
| A finding naming a row is read through the subject's visibility | A row whose finding is unread names no product and no finding |
| A product the asker cannot read lists nothing, as one never declared, with the cell still checked | REQ-42: a held and an unheld name answer alike |
| A non-person is refused before the query is read | Authorization comes before any name is resolved |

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
| Day, or As of | `moves`, `backlog` |
| Move | `moves` |
| Issue, opening its finding | Every table |
| Component and version, its purl on hover | Every table |
| Severity | Every table |
| Product · branch or tag · variant | Every table |
| Fix released, Dismissed | `backlog` |
| Findings | `open_findings` |
| Opened by: the run and its upload | Every table |
| Closed by, Why: the run, its upload, the closure reason and the decision | `moves` |

## Tests

| Test | Pins |
|---|---|
| `TestEveryCountOpensAListOfExactlyWhatItCounted` | For every cell of queries over `moves`, `backlog` and `open_findings`, with breakdowns, a component left out, a band floor, count conditions and periods by day and week, and for every series of a query broken down twice, the list's count equals the answer's; on every engine |
| `TestARangeOfMovesHoldsEveryMoveOfItsPeriods` | A range lists every move of its periods, each fix with its reason, each dismissal with its decision, in the list and its file |
| `TestACountOpensOnlyWhatTheReaderMaySee` | Each role lists the issues its own count holds, in the list, its count and its file; an unseen product and an undeclared one list alike; nobody signed in is refused |
| `TestACountNamingNoListIsRefusedSayingWhatToRead` | Each refusal above |
| "what a count counted" | The screen's rows and links, its file, a page moved in the address, and a refusal |
| `listedAsCounted`, inside the burndown tests | On every day of every burndown shape, the moves and states the burndown tells are its counts, by move, band and fixed version |

## Limits

| Limit | Detail |
|---|---|
| No list by build date | A move by `built_at` is a difference between two snapshots of every build, and no walk tells which issue it was |
| No list of a code finding table | The security testing screens list code findings |
| The list is worked out again | Opening a count reruns the burndown the chart read; nothing is kept between the two requests |
| A row names one finding | An issue at a component held by several builds is named by one of its findings; the finding's page names the rest |
