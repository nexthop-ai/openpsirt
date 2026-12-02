# Chart builder

The screen a chart is built on from the query language: its form and text,
the chart types a query's shape takes, layers over one time axis, and the
link a chart travels in.

Satisfies REQ-43, REQ-50, REQ-54, REQ-60, REQ-91.

REQ-91: the screen builds a query from the catalog's names, or takes one
written as text, and draws what the server answers; it writes no SQL, and the
server checks every query and adds the reader's visibility.

REQ-43: every chart, table and file on the screen is the server's answer to the
reader, so two people opening one link may see different counts.

REQ-50: each query's answer downloads as CSV and JSON, through the same check
and visibility as the chart.

REQ-60: every filter in force is a chip, removed one value at a time, each
breakdown is a chip removed on its own, and the form names tables, measures,
fields, time columns and units by the catalog's labels, and bounds a count of
periods by the catalog's most.

REQ-54: a chart over time runs by calendar day or week, or by build date, on
the time columns each table over time offers, counted as those tables count.

## Contents

- [Placement](#placement)
- [The form](#the-form)
- [The text](#the-text)
- [Chart types](#chart-types)
- [Series and panels](#series-and-panels)
- [Layers](#layers)
- [The link](#the-link)
- [Files](#files)
- [Screen copy](#screen-copy)
- [Tests](#tests)
- [Limits](#limits)

## Placement

| Where | What |
|---|---|
| `/analytics/chart` | The builder, one panel per query, the chart, and each answer as a table |
| The analytics catalog | "Build a chart", first, above the named reports |
| Every chart drawn from chart queries | "Open in builder", opening its own queries with the chart's type for each |

| Chart | Opens as |
|---|---|
| Home trend, scan or build date | The backlog by severity as lines, its moves by move as bars |
| Home trend, release over release | Open findings by release and severity as stacked bars, filtered to the releases Home draws, the newest 12 at most, by name |
| Severity over time | The backlog by severity as a stacked area, or release over release as stacked bars |
| Open issues by severity | The backlog's last day by severity as a ring |
| Findings burndown | The backlog by severity as lines with its pace, its moves as bars |
| Backlog over time | The backlog as lines with its moves by move as bars; the backlog as a stacked area |
| Code findings over time, on its sheet, on Home and on a component | Not fixed by its split as a stacked area, its moves as bars |
| A component's history | The backlog under the component as lines, its moves as bars |

| Rule | Reason |
|---|---|
| The burndown and the backlog sheet open their backlog by one breakdown, and their moves by move | A second breakdown draws panels, which take no layer; the burndown's no-fix floor comes from its answer's notes |
| The backlog's moves open as the bars their chart draws, unless the chart filters the move itself: new, returned and fixed from a trend, and dismissed as well from the burndown | A baseline is the whole inventory arriving and would set the scale; both charts draw it and a return after a gap as rules |
| The builder draws every move as a bar above zero | What leaves the backlog is drawn below zero on the trend and the burndown alone |
| Opened with no link, the builder starts on issues at components open now by severity, with the scope picked as a filter per level | A filter the picker set is removed like any other |
| The scope picker changes nothing on the screen once it is open | A chart's queries are its link, and a link opens on what it names |

## The form

The form reads `GET /v1/query/catalog` and offers only what the catalog allows
for the table chosen.

| Control | Offers |
|---|---|
| From | Open findings, and each table read over time |
| Count | The table's measures |
| Over | Now, on open findings; the table's time columns; then a unit, and Last so many periods up to the unit's most, Since a day, or From the start where the table is not read over a window only |
| By | A chip per breakdown, and the breakdowns every measure asked supports, up to the catalog's bound, or one on a table split one way |
| Where | A chip per value kept, and every field the table filters on that the form keeps on adding it; a closed field offers its values, a boolean Yes and No, an open field a typed value |
| Show | The chart types the query's shape takes (§ Chart types) |

| Rule | Reason |
|---|---|
| A table over time is opened over the last 30 days, or over the window the query had | Every table over time requires EVERY |
| A table read over a window only is opened over the last 30 days where the query had no window | The checker refuses EVERY over it with neither SINCE nor LAST |
| A change of table keeps each breakdown and filter the new table offers, and drops the rest | The checker refuses a name the table does not hold |
| EVERY drops a sort and a limit | The checker refuses both over time |
| A filter keeping a band and every worse one is one chip, named for its least band in the ladder's order, and is removed whole | The table refuses any other set of bands; text may name them in any order |
| A boolean chip says Yes or No | As the form offers it |
| A field needing one product is offered only beside a product filter naming one, and goes with that product | The checker refuses it alone |
| A filter refining another goes with the one it refines, and is offered only beside it | The checker refuses it alone |
| A time column's lacking fields are neither offered nor kept over it | The catalog lists them on the column; the checker refuses them |
| A field taking one value replaces its value; any other field adds one | As the catalog states each field |
| A sort or limit the text wrote is kept and has no control | The form offers what charts need; the text says the rest |

## The text

| Rule | Reason |
|---|---|
| The query is shown as text and edited in place | The text is the query, and the link carries it |
| A change in the form rewrites the text at once and runs it | The form is a way of writing the text |
| Edited text runs on Run, or Ctrl+Enter, and fills the form from the tree the answer states | One parser, the server's, reads the text |
| A refused text shows the server's message, and the form keeps the last query that ran | A refusal names the position and what to send |
| Text past 4,096 characters is not sent, and says it can neither run nor travel in a link | The server refuses text past that bound |

The text the form writes is held against the server's parser in both
directions (§ Tests).

## Chart types

A query's shape is whether it runs over periods, whether its time column is an
event column, and how many breakdowns and measures it holds. EVERY over one
period is no time axis.

| Type | Offered for |
|---|---|
| Lines | Over time |
| Stacked area | Over time, with a breakdown |
| Bars | A breakdown without time; or over an event column |
| Stacked bars | Two breakdowns, or one with two measures, without time; or over an event column with a breakdown or two measures |
| Ring | Exactly one breakdown, without time |
| Heatmap | Two breakdowns, without time |
| Number | No breakdown, without time |
| Table only | Always; the only type for three breakdowns |

| Rule | Reason |
|---|---|
| The default follows the shape: lines over time, bars with a breakdown, a number with neither | |
| A type the link names is drawn where the shape takes it, and the default otherwise | A link written for another query still opens |
| The answer is drawn as a table beneath every chart, its first 500 rows, saying how many more the files hold | An answer over time runs to 730 periods by every value |
| A cut answer says it was cut and at how many groups | |

## Series and panels

| Shape | Drawn as |
|---|---|
| A breakdown | A series per value, switched off and on from the legend |
| Several measures | A series per measure, or per value and measure |
| Two breakdowns over time | Small multiples: a panel per value of the second breakdown, each a series per value of the first, on one time axis that zooms and hovers together |
| Three breakdowns | Table only |

| Rule | Reason |
|---|---|
| Small multiples draw 12 panels at most, and say the table and its files hold the rest | A product breakdown can run to the groups bound; the table shows its first 500 rows |
| A value keeps one color in every panel, and its legend entry switches it in all of them | |
| The severity bands and the moves take their own colors; any other value takes the series tokens in the order the answer gives them | `design-docs/interface-look.md` § Charts |
| A layer after the first takes the series tokens no earlier layer drew, never its values' own colors | A move shares its color with a band: "new" is drawn as high |
| Charts use the ECharts base: tokens, both looks, paper, the hover readout written as characters, zoom and image export | `design-docs/interface-look.md` § Charts drawn with ECharts |
| A ring's legend writes each name as text, its markup characters swapped for full-width ones and cut to its column, and scrolls past five parts | A name comes from a scan, and the legend's rich text reads braces and the bar as a style |

## Layers

"Add a layer" adds a further query drawn over the first one's periods, on a y
axis of its own, as lines or bars. It starts as the first query's moves,
by move, over the same window, where the first reads the backlog.

| Refused, in plain words | When |
|---|---|
| Layers need a chart over time | The first query has no EVERY, or one period |
| A layer needs Over | The layer has no EVERY, or one period |
| A layer counts every day, or week, like the first | The units differ |
| A layer covers the same window | The since or last differs |
| A chart of panels takes no layer | The first query has two breakdowns |
| A layer takes one breakdown at most | The layer has two |

| Rule | Reason |
|---|---|
| A refused layer is left off the chart and says why on its own panel | The rest of the chart still reads |
| The first query's axis is on the left, each layer's on the right | |
| Each layer is drawn on its own periods, the axis spanning all of them | Two queries from the start each start at their own earliest row |
| Where a layer's answer carries a pace, its total, the dotted line at that pace to the no-fix floor, and the floor are drawn on its axis; the total and its pace in ink, the floor muted | The burndown's projection aims at the floor; ink is no series token |
| Each layer's answer is a table of its own beneath the chart | |

## The link

| Rule | Reason |
|---|---|
| The address carries each query's text in `q` and its type in `show`, in drawing order | A chart is its queries and how each is drawn |
| The address follows every change, replacing the entry in history | A copied address is the chart on screen |
| Copy link copies the address; it is unavailable while a query is past 4,096 characters | The server refuses that text in a link and in a body |
| A link opens the queries it names, whatever scope is picked | |

## Files

| Rule | Reason |
|---|---|
| Each query offers CSV and JSON through `/v1/query.csv` and `/v1/query.json` with its text | One check, visibility and bound for a chart and its file (`design-docs/analytics-queries.md` § Files) |
| A query past 4,096 characters is not run, and offers no file and no link to copy | The server refuses it, and the address cannot carry it |
| Blank text is not run, and asks for a query | |

## Screen copy

| Label | Says |
|---|---|
| Build a chart | The catalog entry and the screen's heading |
| Counted with your own visibility. | Under the heading |
| Query, Layer 2 | Each panel's heading |
| From, Count, Over, By, Where, Show | The form's rows |
| + Breakdown, + Filter | Adding one |
| Run | Running the text |
| + Add a layer, Copy link | Below the queries |
| Open in builder | On each chart drawn from chart queries |
| Write a query and run it. | In place of the chart, while the text is blank |
| The first 12 panels. The table and its files have the rest. | Under small multiples past the bound |

## Tests

| Test | Pins |
|---|---|
| `TestTheTextTheChartBuilderWritesReadsBackAsItsTree`, and "a tree written as text" | Each pair in the builder's text fixture: the server parses the text to the tree, and the interface writes the tree as the text |
| `TestAnAnswerStatesItsQueryAsMembers` | An answer states the tree its text wrote |
| "the types a query's shape takes" | Every type against every shape, and the default |
| "a layer over the first query" | Each refusal |
| "a chart's link" | The link written and read back, and the bound in characters |
| "an answer over time" | Small multiples moving pointer, zoom and date range together, layers on their own axes, no two series of a layered chart in one color in either look, and the pace drawn from the notes |
| "the chart builder" | Opening on the scope, names and the period bound from the catalog, the form writing the text, Run filling the form, a refusal, layers, blank text, the bound with no run, file or link |

## Limits

| Limit | Detail |
|---|---|
| No saving | A chart is kept as its link |
| No conversion offline | Text fills the form only by running it; the server offers no operation that parses without running |
| Typed values | An open field's value is typed; nothing offers the values a reader holds, such as their products |
| The link as a whole | Each text is bounded; several near the bound percent-encode past what a load balancer commonly takes in one request line |
| Sort and limit | The form has no control for them; the text sets them |
| One period | A query over one period draws as what is open now, its date left off |
| The pace's target | A layer's pace is drawn to the no-fix floor; "to zero" and the sentence on a backlog not converging stay on the burndown sheet |
