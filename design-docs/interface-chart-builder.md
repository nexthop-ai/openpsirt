# Chart builder

The screen a chart is built on from the query language: its form and text,
its examples and help, the chart types a query's shape takes, layers over one
time axis, the display a chart is drawn with, and the link a chart travels in.
Every chart a screen draws is a definition drawn by this screen's renderer.

Satisfies REQ-43, REQ-50, REQ-54, REQ-60, REQ-91, REQ-92.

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

REQ-92: a mark, a number and a table's count of a chart drawn from chart
queries open the list of what the count counted, by pointer and by key.

REQ-54: a chart over time runs by calendar day, week or month, or by build date, on
the time columns each table over time offers, counted as those tables count.

## Contents

- [Placement](#placement)
- [The form](#the-form)
- [Help on the screen](#help-on-the-screen)
- [Examples](#examples)
- [The text](#the-text)
- [Chart types](#chart-types)
- [Series and panels](#series-and-panels)
- [Layers](#layers)
- [Display](#display)
- [Built-in charts](#built-in-charts)
- [The link](#the-link)
- [Counts opened from a chart](#counts-opened-from-a-chart)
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
| Home trend, scan or build date | As Backlog over time's first chart |
| Open issues in each release, on home | Open issues in each release by band as stacked bars, its total in the table, filtered to the releases home draws, the newest 12 at most, or as many as one filter may name, by name, in the order they went out, each named as its tag is shown |
| Severity over time | The backlog by severity as a stacked area |
| Open issues by severity | The backlog's last day by severity as a ring |
| Open findings by release, on Release comparison | Open findings by release, variant and severity as stacked bars, in the order the releases went out, drawn where the product has a tag; a build on a branch is in no release |
| Code findings by release | Not fixed in each release as bars; release by release as one table of filtered counts by tier and by state, a state's count linked to its list |
| Findings burndown | Its definition whole: the backlog's counts and projection as lines, its moves as bars in a panel beneath, added and done as running totals in a third |
| Backlog over time | Open issues as an area fitted to what it spans, new and returned above a zero line and corrected below it in a panel beneath, first scans and returns after a gap marked; open by severity as a stacked area; arrivals and departures by band as one table of filtered counts |
| Code findings over time, on its sheet, on Home and on a component | Not fixed as an area with new code findings above a zero line and fixed below it beneath, analyzer changes marked; not fixed by its split as a stacked area, tiers highest first in the bands' colors; on the sheet, period by period as one table of three queries joined on the period, with a column of analyzer changes |
| A component's history | As Backlog over time's first chart, under the component |

| Rule | Reason |
|---|---|
| The backlog sheet opens its backlog by one breakdown, and its moves by move | A second breakdown draws panels, which take no layer |
| The backlog's moves open as the bars their chart draws, unless the chart filters the move itself: new, returned and fixed from a trend, and dismissed as well from the burndown | A baseline is the whole inventory arriving and would set the scale; both charts draw it and a return after a gap as rules |
| A move is drawn above zero unless the display sets it below | The burndown's display draws what leaves the backlog beneath the zero line |
| Opened with no link, the builder starts on open findings by severity every week of the last 12, as lines, with the scope picked as a filter per level | Most charts asked for are a count over time; a filter the picker set is removed like any other |
| The scope picker changes nothing on the screen once it is open | A chart's queries are its link, and a link opens on what it names |

## The form

The form reads `GET /v1/query/catalog` and offers only what the catalog allows
for the table chosen.

| Control | Offers |
|---|---|
| From | Open findings, then each table read over time but the one counting open findings over time, by the catalog's labels; under it, the catalog's summary of the table read |
| Count | A row of counts: each a measure of the table, a condition of its own on one field the catalog marks counted, and a name; "+ Count" adds one, a chip removes one. The condition's values are chips, each removed by its ×, and "+ Value" adds one the field offers |
| Project | On the first query, where it is read by scan date with no breakdown on a table that projects: the count projected, the targets in order as chips, zero or another count, the pace over every day drawn, or the last 7, 14 or 28 days or 4 or 13 weeks, and the line's name |
| Over | Now on open findings, and each unit the table's time columns divide by, by the catalog's unit labels; over a period, the time column where more than one counts it, then Last so many periods up to the unit's most, Since a day, or From the start where the table is not read over a window only |
| By | A chip per breakdown, and the breakdowns every measure asked supports, up to the catalog's bound, or one on a table split one way |
| Where | A chip per value kept or left out, Not before a field's first chip where the catalog marks it `excludes`, and every field the table filters on that the form keeps on adding it; a closed field offers its values, a boolean Yes and No, an open field a typed value, its hover saying a `*` at the end chooses everything starting with it where the catalog marks it `wildcard` |
| Show | Every chart type, those the query's shape cannot draw dimmed (§ Chart types) |

| Over, on | Now | A period |
|---|---|---|
| Open findings | Open findings with no `EVERY` | The table the catalog's `over_time` names, by its first time column taking the unit; Date opened, on open findings, is offered beside its columns |
| The table counting open findings over time | Open findings with no `EVERY`, From unchanged | The same table |
| Any other table | Not offered | The same table |

| Rule | Reason |
|---|---|
| From names open findings over time as Open findings, and Over says whether it is now or over periods | Nobody has to know a table's name to get a trend |
| From on Open findings keeps a query over periods over periods, on the table counting them over time | A trend stays a trend |
| Over offers no Now on a table read over time but the one counting open findings | On a table of moves its last day alone counts today's moves, a period's fraction nobody asks for; the code finding tables are counted over time only |
| A query over its last day alone reads as Every day, Last 1 | Over says what the text says |
| A period starts on the catalog's window for its unit: the last 30 days, 12 weeks or 12 months; a unit changed keeps the window, cut to the unit's most | The catalog holds each unit's window beside its most, so a unit the server adds starts on its own window |
| A table over time opened from another keeps the window the query had, or starts on the last 12 weeks | Every table over time requires EVERY |
| A table read over a window only is opened over the unit's first window where the query had no window | The checker refuses EVERY over it with neither SINCE nor LAST |
| A change of table keeps each breakdown and filter the new table offers, and drops the rest | The checker refuses a name the table does not hold |
| A change of From, Count, Over or its column that drops a count, breakdown or filter the new table does not take names them, with Undo; a count picked in place of another is no drop | The reader sees what the new table cannot take, and takes it back in one step |
| The note and its Undo show only while the query they were made for is on screen | Undo never throws away a query run since |
| EVERY drops a sort and a limit | The checker refuses both over time |
| A filter keeping a band and every worse one is one chip, named for its least band in the ladder's order, and is removed whole | The table refuses any other set of bands; text may name them in any order |
| A boolean chip says Yes or No | As the form offers it |
| A field needing one product is offered only beside a product filter naming one, and goes with that product | The checker refuses it alone |
| A filter refining another goes with the one it refines, and is offered only beside it | The checker refuses it alone |
| A time column's lacking fields are neither offered nor kept over it | The catalog lists them on the column; the checker refuses them |
| A field taking one value replaces its value; any other field adds one | As the catalog states each field |
| A typed field taking several values stays open after each is added | Several components are added in a row |
| Not leaves every value of its filter out, written `NOT IN`, and pressed again keeps them; a value added or removed keeps the filter's form | One component can hold most of an image's findings |
| A filter leaving values out is dropped where the new table's field only keeps | The checker refuses it |
| A value ending in `*` is dropped where the new table's field takes no start, and the filter with it where it held nothing else | The checker refuses it on a code finding table's `component` |
| A product left out is no one product for a field needing one | The checker refuses it |
| A count's condition leaving values out says not before each value, and keeps that form through an edit of its values | The text writes it; the form edits values alone |
| A sort or limit the text wrote is kept and has no control | The form offers what charts need; the text says the rest |
| A count with no condition and no name is held as its measure alone | The text stays as short as the query |
| A count's condition holds every value the text gives, and the form writes back every value it holds; a condition left with no value counts everything | The burndown's added and done each count two moves |
| A projection goes when its count or a target is no longer asked, or the query stops being projectable | The checker refuses it |
| A count's conditions past its first, written in the text, are kept through an edit of the form and shown as how many more | The form edits one condition a count; the text edits the rest |
| The pace over every day drawn is written as no PACE, offered first as Every day drawn | The server's default |

## Help on the screen

| Where | Says |
|---|---|
| Each row's name: From, Count, Over, By, Where, Project, Show | On hover, what the row does, in one sentence |
| A count's condition, its name, a target and the pace | On hover, what each sets |
| Under From | The catalog's summary of the table read |
| Issues at components, and each date counted by | On hover, a short hint of the screen's own |
| Now | On hover, "What's open today" |
| Each example | On hover, what it charts, from the fixture |
| A dimmed chart type pressing makes | Its note, then "Click to change it" |
| Every other option | Nothing on hover; its label says it |
| A dimmed chart type | On hover, and on pressing it, what to change to get it (§ Chart types) |
| The text, while blank | A query's shape as its placeholder |
| Under the text | The order of the clauses in one line, and that Ctrl+Enter runs it |
| Under the heading | "How queries work", the published guide to chart queries |

## Examples

A row of starter charts above the queries. Each replaces every query on the
screen, layers included, with its own, narrowed to the scope picked as the
opening query is.

| Example | Queries | Drawn as |
|---|---|---|
| Open by severity | Open findings by severity, every week of the last 12 | Lines |
| New against fixed | New and fixed findings, by move, every week of the last 12 | Bars |
| Fixed each month | Findings fixed each month, the last 12 | Bars |
| Open now by ecosystem | Issues at components open now by ecosystem, the 20 largest | Bars |
| Burndown | Open findings no dismissal answers by severity, every day of the last 90; new, returned, fixed and dismissed findings over the same days | Lines; bars |
| Open by build date | Open findings by severity as each week's builds left them | Lines |
| Code findings | Code findings not fixed, by tier, every week of the last 12 | Stacked area |

| Rule | Reason |
|---|---|
| Each example is a tree and its text in one fixture the interface and the server both read | The interface writes each tree as its text; the server parses each text to its tree and answers it |
| Pressing an example already on screen keeps the form | Its answer comes from the cache, and the form refills from it |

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
event column, how many breakdowns and measures it holds, and where its table
counts what holds now: on itself, on open findings for a table of their
moves, or nowhere for the code finding tables. EVERY over one period is no
time axis.

| Type | Drawn for |
|---|---|
| Lines | Over time |
| Stacked area | Over time, with a breakdown |
| Bars | A breakdown without time; or over an event column |
| Stacked bars | Two breakdowns, or one with two measures, without time; or over an event column with a breakdown or two measures |
| Ring | Exactly one breakdown, without time |
| Heatmap | Two breakdowns, without time |
| Number | No breakdown, without time |
| Table only | Always; the only type for three breakdowns |

Show lists every type. A type the shape cannot draw is dimmed and says what
to change: the change nearest its shape, as one or two steps joined by "and".

| Type | Needs | Said where the shape lacks it |
|---|---|---|
| Lines | Over a period; two breakdowns at most | "Lines: set Over to Every day, week or month"; over one period, "Lines: set Last above 1" |
| Stacked area | Over a period; one or two breakdowns | "Stacked area: set Over to Every day, week or month and add a breakdown" |
| Bars | Now with one or two breakdowns; or over an event column | "Bars: set Over to Now"; on code findings, "Bars: count new and fixed code findings" |
| Stacked bars | Now with two breakdowns, or one and two measures; or over an event column with a breakdown or two measures | "Stacked bars: add a second breakdown" |
| Ring | Now with one breakdown | "Ring: set Over to Now"; on a table of moves, "Ring: set From to Open findings and Over to Now"; on code findings, "Ring: not for code findings, which are counted over time only" |
| Heatmap | Now with two breakdowns | "Heatmap: set Over to Now and add a second breakdown" |
| Number | Now with no breakdown | "Number: remove the breakdowns" |
| Table only | Nothing | |

| Rule | Reason |
|---|---|
| Each need holds its rule, its words and the shape its change makes, together | A note never names a change the rule does not take |
| A note on a table of moves asks for From on Open findings beside Now | The language has no total over a window, and Over there offers no Now |
| A note on a code finding table never names open findings; a type needing Now says it is not for code findings, and nothing else | Open findings hold no code findings, so no change there draws it |
| Pressing a dimmed type that Over alone lacks makes the Over change, where the query it makes draws the type | One step, and a safe one: a change dropping a breakdown or filter names it with Undo; a change whose drops leave the type undrawable is left to the reader |
| Over a period with Last at 1, that change sets Last to the unit's first window | Over already reads a period |
| Pressing any other dimmed type says what to change under the row, and changes nothing | Which breakdown to add or remove is the reader's call |
| The first chart is drawn in the shape of the query its answer states | An answer kept while the next is read is never drawn on the next one's axes |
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
| Small multiples share one legend; panels of layers each have their own, just above the panel, of its series and marks | A small multiple draws the same values in every panel, and a layer's panel draws its own (`design-docs/interface-look.md` § Charts drawn with ECharts) |
| The table beneath small multiples lists the answer's own rows, each breakdown its own column | A table of one column per panel and value is wider than a page |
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
| Layers need a chart over time. Set Over on the first query. | The first query has no EVERY, or one period |
| Set Over on this layer too. | The layer has no EVERY, or one period |
| Use every day here, like the first query. | The units differ; "week" or "month" where the first counts those |
| Use the same date range as the first query. | The since or last differs |
| Can't add layers to a chart split into panels. | The first query has two breakdowns |
| A layer can have one breakdown at most. | The layer has two |

| Rule | Reason |
|---|---|
| A refused layer is left off the chart and says why on its own panel | The rest of the chart still reads |
| The first query's axis is on the left, each layer's on the right | |
| Each layer is drawn on its own periods, the axis spanning all of them | Two queries from the start each start at their own earliest row |
| A query's projection is drawn dotted through the points the server answers, in its projected count's color, named as PROJECT names it | The server owns the pace and the day a target is reached (`design-docs/analytics-queries.md` § Projection) |
| A layer may be drawn in a panel of its own, beneath the first, on the same time axis | The burndown draws its moves beneath what is open |
| Each layer's answer is a table of its own beneath the chart | |

## Display

A chart's **definition** is its queries, each with its type and panel, and its
**display**: everything drawn besides the data. Data is in the queries; the
display never adds a count. The Display section beneath the queries edits it.

| Setting | Draws |
|---|---|
| Title | The chart's heading, and its name when saved as an image |
| Panel, per query | The panel a query is drawn in, from the top; four at most |
| Panel title and axis | A panel's heading inside the chart, and its y axis name |
| Color, per series | One of the theme's tokens: accent, ink, muted, faint, green, amber, a severity band, or a series token. By value otherwise |
| Below zero | The series drawn downward from the zero line; a panel holding one is a panel of flows, in and out sharing each period's place |
| Running total | Each period adds the ones before it, drawn as a line; the legend and the table call it a running total |
| End label | Its last count written at its end, with its name in lower case |
| Table only | Listed in the table alone; lines, areas and bars leave it out |
| Mark | A dashed rule on each period the series counts anything, named in the legend, its count in the hover readout |
| Line | Solid, dashed or dotted |
| Panel, per series | A series moved to another panel than its query's |
| Marks column | A column in the table saying each period's marks, and the analyzer changes a code findings answer notes |
| Fit, per panel | The panel's y axis spans its counts |
| Changes | A rule on each period a code findings answer notes an analyzer change in, named by product where the query names no one product |
| From the first | The chart starts at the first period any series counts anything in |
| Order | The order series are drawn, stacked and listed in, by key |
| Link counts to the list | Each count in the table links to the list it counts, where there is one: a release's code findings in a state |

| Rule | Reason |
|---|---|
| A series is keyed by its count's name with no breakdown, by its value with one, and by value and count with several counts | The key is what the query names, so a display outlives a reworded query that keeps its names |
| Every series name, legend entry and table heading comes from the query: a count's AS name made readable, the catalog's label, or a breakdown value's label | A chart says what its query counts, nothing the screen invents |
| A color is a token name, never a color value | Both looks and paper redraw from the tokens |
| A display read from a link keeps only what this form offers, and is dropped past 4,096 characters | A hand-edited link cannot style the page |
| An edit taking the display past 4,096 characters is refused, and says to clear a series' settings to change another | A link holds no more |
| A series key is any spelling to 200 characters, spaces kept, read only as the display's own key | A key is a breakdown value from a scan, and a name such as constructor is a value like any other |
| An area colored accent fills with the soft accent, as a lone total | Home's trend read so as a line over a tint |
| A null count is drawn as a gap and written as "—" | The server answers null where it cannot compare; nothing is counted there |
| A series counting zero in every period is left off a lines panel, except the panel's first | An empty band adds a legend entry and nothing else |

## Built-in charts

Every chart a screen draws is a definition drawn by the builder's renderer, and
its Open in builder link carries that definition whole: its queries as text and
its display. A screen holds no drawing code of its own.

| Rule | Reason |
|---|---|
| A screen asks its chart's queries as text | The builder opens exactly what the screen drew |
| Open in builder opens the queries and the display | The builder draws an identical chart |
| A screen's sentences, such as the burndown's projection in words, are read from the answers the chart draws | One answer for the chart and its words |
| A chart starting at the first period counting anything does so by its display | A trend whose window opens before the first scan starts where history does |
| A chart's upper panel may be fitted to the span of its counts, by its display | A backlog of thousands moving by tens reads as flat from zero |
| A display may order series and mark analyzer changes noted by a code findings answer | Tiers read highest first; a change in an analyzer explains a step |
| A test opens every built-in definition through its link and draws it, and a source test fails a file outside the renderer mounting a chart | Nothing drawn on a screen escapes the builder |
| A screen asks one text per query it draws: the trend's backlog text carries the bands and its moves text the flows by band, so the trend, Severity over time and the arrivals table read two texts | A count another view draws is a column of the same answer |
| A count a chart lists and does not draw is table only | Home's release panel draws its bands and lists their total |
| Home's panels read and draw what they did as their own components: the open trend over weeks by build date, or days by scan date, with its moves; open by severity over the same periods; the ring of what is open now; at a product with two releases, a further panel of each release's open issues by band | A definition carries a panel's meaning; its drawing is the renderer's |

## The link

| Rule | Reason |
|---|---|
| The address carries each query's text in `q`, its type in `show` and, where any is past the first, its panel in `panel`, in drawing order | A chart is its queries and how each is drawn |
| The address carries the display as JSON in `display`, where it holds anything | The display is part of the chart |
| The address follows every change, replacing the entry in history | A copied address is the chart on screen |
| Copy link copies the address; it is unavailable while a query is past 4,096 characters | The server refuses that text in a link and in a body |
| A link opens the queries it names, whatever scope is picked | |

## Counts opened from a chart

Every chart drawn from chart queries, on a screen or in the builder, opens a
count as the list behind it (`design-docs/analytics-counted.md`), with the
layer's query, the count, the period and the series' values.

| Mark | Names |
|---|---|
| A point, bar or area of a series over time | Its layer's query, its count, its period, and its value of the first breakdown |
| A line of small multiples | Its period and its values of both breakdowns |
| A bar without time | Its step's values and its part's count and value |
| A ring slice, a heatmap cell | Its value; a cell its two |
| A number | Its count |
| A count in a chart's table | Its row's period and values, or its series' and period |
| A range dragged across a chart of moves | The change over the first layer counting moves or code finding moves, from the first period inside the range to the last |
| A range dragged across a backlog line with no moves beside it | The change of the line's first count between the snapshots at the first and last periods inside the range; one period alone is its count |

| Rule | Reason |
|---|---|
| A chart whose counts open a list takes the pointer as a hand and the readout ends saying so | |
| A click on a line or an area between points opens the nearest point | A line drawn without symbols has none to click |
| A running total, the projection and a mark rule open nothing | None is one period's count |
| A count by build date and a count of a code finding table open as any other | Each table a chart reads has a list |
| A release's count in a state links to that state's code findings list, ahead of its own list | The code findings list is the screen a state is worked from |
| On a chart of moves or of a backlog, a drag inside the plot draws a range and opens it, on any panel; the Ctrl wheel and the slider zoom it | A drag cannot both pan and pick a range |
| The list opened links back to the screen as it stood, and is handed the series' name, its count, the query's filters, and the backlog line at both ends of a range | The list states its subject before its rows are read |
| The line's ends handed are the period before the range and its last on a chart of moves, and the two snapshots otherwise; none for a line broken down | The moves of a period move the line from the one before |
| One line under the chart says what a click and a drag open | A control nobody sees is a control nobody uses |
| A press on the slider, a legend or the toolbox, or a touch, draws no range, and a drag stays no pan after a change of look or width | The slider zooms, and a swipe scrolls the page |
| A click on a line between points names its series as a click on a point does | A line's own event carries no series id |
| A chart that opens counts is in the tab order; Left and Right move along a series, Up and Down between series, each showing its readout, and Enter opens the point | A count reached only by pointer is no count a keyboard reaches |
| Each point a key moves to is said in a polite live region beside the chart: its series, where it sits and its count. A slice says its name; a heatmap cell its column, its row, then its count; a point on a category axis its category; one on a time axis its day | The readout is a tooltip inside an image, which no screen reader reads |
| A number opens as a link | |
| Every count of a chart's table is a link to its list, but one in a running total | The table is the chart's text equivalent |

## Files

| Rule | Reason |
|---|---|
| Each query offers CSV and JSON through `/v1/query.csv` and `/v1/query.json` with its text | One check, visibility and bound for a chart and its file (`design-docs/analytics-queries.md` § Files) |
| A query past 4,096 characters is not run, and offers no file and no link to copy | The server refuses it, and the address cannot carry it |
| Blank text is not run, and asks for a query | |

## Screen copy

Each string is said as one engineer says it to another. The words the
screen's own labels use are kept; otherwise none of the query language's.
The reader's visibility goes unsaid, because every screen counts under it. The catalog's
descriptions define names for the API and are never a hover here.

| Label | Says |
|---|---|
| Build a chart | The catalog entry and the screen's heading |
| Query, Layer 2 | Each panel's heading |
| From, Count, Over, By, Where, Show | The form's rows |
| What to count: open findings, new and fixed ones, or code findings | On hover over From |
| Count findings, issues at components, issues or components | On hover over Count |
| Now, or a line over time: every day, week or month | On hover over Over |
| Split it up, say one line or bar per severity | On hover over By |
| Only count what matches, say one product, or critical and high | On hover over Where |
| Chart type. Hover a dimmed one to see what it needs | On hover over Show |
| Now | Over's first choice |
| What's open today | On hover over Now |
| … Click to change it | After a dimmed type's note, where pressing it makes the change |
| Lines: set Last above 1 | On Lines, over one period |
| Ring: not for code findings, which are counted over time only | On a type needing Now, on a code finding table |
| Bars: count new and fixed code findings | On Bars over code findings |
| by | Before the time column, over a period |
| Start from | Before the examples |
| How queries work | Under the heading, alone, linking the published guide |
| Dropped …: not available here. Undo | After a change that dropped a count, breakdown or filter, while its query is on screen |
| Replaces the chart | On hover over Start from |
| Over 4,096 characters: too long to run or share as a link. | Under text past the bound |
| Showing 500 of … rows. Downloads have them all. | Under an answer's table past its rows shown |
| Only the first … groups. | Under a cut answer |
| + Breakdown, + Filter | Adding one |
| Not | Before a filter's first chip, pressed while it leaves its values out |
| not … | A chip of a value left out |
| Count everything but these, Count only these | On hover over Not |
| End with * for everything starting with it | On hover over a typed value the catalog marks `wildcard` |
| Run | Running the text |
| + Add a layer, Copy link | Below the queries |
| Open in builder | On each chart drawn from chart queries |
| Write a query and run it. | In place of the chart, while the text is blank |
| Showing the first 12 panels. The table and downloads have the rest. | Under small multiples past the bound |
| Each issue once per component, however many builds have it | On hover over Issues at components |
| As each day ended | On hover over Scan date |
| As each build left it | On hover over Build date |
| When each open finding first showed up | On hover over Date opened |
| When each one came in or left | On hover over Date moved |
| Click to list, Click or drag to list | Ending a chart's readout, where its counts open |
| Click a point or bar to see what's behind it; drag across days to explain a change. | Under a chart whose counts and ranges open; without the drag where only its counts do |
| List them | On hover over a number |

## Tests

| Test | Pins |
|---|---|
| `TestTheTextTheChartBuilderWritesReadsBackAsItsTree`, and "a tree written as text" | Each pair in the builder's text fixture: the server parses the text to the tree, and the interface writes the tree as the text |
| `TestAnAnswerStatesItsQueryAsMembers` | An answer states the tree its text wrote |
| "the types a query's shape takes" | Every type against every shape, and the default |
| "what a type needs of a shape" | Every type listed; a note exactly where the shape cannot draw the type; every note's changes, made, drawing it; the words; no "set Over to Now" on a table offering no Now; no open findings in a code finding table's notes; Last over one period; the Over change made only where Over alone is lacking |
| "Over, whatever From says", "From" | Open findings now to the backlog on a period and back on Now, both sides in the shared text fixture; what is kept and left out; a count left out named; each unit's window read from the catalog; Now offered on open findings alone; Date opened beside the backlog's columns; From keeping a trend |
| "the builder's examples", `TestEveryChartBuilderExampleRunsAsItsTree` | Each example's tree written as its text and drawn as a type its shape takes, with its own time column and table; the server answering each text and stating its tree |
| `TestTheQueryCatalogListsEveryTableOverTime` | A label and summary for every table, a summary of open findings, and `over_time` |
| "a layer over the first query" | Each refusal |
| "a chart's link" | The definition written and read back; a missing type and panel; a display edited by hand keeping only what the form offers; the bound in characters |
| "the burndown written as a query and a display" | The burndown drawn from its definition in every projection case, with the series names its query gives, where its legends, panels, titles and slider sit and the id and click target of each series set aside |
| "a click on a chart over time", "a click on a chart of what is open", "small multiples", "a range dragged across moves", "a chart's table" | Every drawn point of a series over time names its layer, count, period and value; a running total names nothing, and a chart by build date or of code findings opens as any other; a bar's step and part, a heatmap cell, a ring slice skipping an empty value, a number, a table row, a line of small multiples; a range of moves from its first period inside to its last, the backlog line beside it from the period before, a line broken down claiming nothing; a range of a backlog as its two snapshots, one period as its count |
| "a chart whose counts open" | A chart in the tab order whose keys and Enter open the point moved to; a chart of a table no list is read from out of it |
| "a chart whose points open" | Through the chart's own pointer handler: a click on a line between points opens the nearest, with its series; a drag across the plot opens every point inside it and no click; a drag on the slider opens nothing; a change of look leaves a drag no pan; a key's point is said in the live region, as is a heatmap cell, a slice and a category bar |
| "a chart of several panels over time" | In every burndown projection case: each panel's legend lists exactly that panel's series and marks, every series in one legend, each legend one scrolling line clear of every panel and above its own, and a panel's title above its legend |
| "draws the trend, severity over time and the ring in their places", "keeps the trend in its place at a product with releases, and adds a panel of the releases" | Each home panel by its heading and place: the table, the time column and window or the breakdown, and each series drawn with its kind; the trend at a product with releases, and the release panel there alone |
| "a chart's link" keys and bound | A series key or a value of any spelling read as the display's own, a trailing space kept, and the bound a link holds |
| "keeps a count's further conditions through an edit of another count" | A count's conditions past the first, kept |
| "give their table the answer's own rows, each breakdown its own column" | The table of two breakdowns over time, the type a table or small multiples |
| "leaves a count the display keeps to the table out of the bars" | Table only in bars |
| "a built-in chart opened in the builder" | Every built-in definition read back from its link draws the option and the table its screen draws |
| "a chart on a screen" | No file outside the renderer mounts a chart; one input mounting its own chart is reported and one drawing a definition is not |
| `TestAReleaseBreakdownLabelsEachTagAsItIsShown` | A release breakdown labels a tag by its shown spelling, on every engine |
| "names no more releases than one filter of a query may" | Release comparison and home name no more tags than the filter-values bound |
| "refuses a style past what a link holds, keeping the link's display and saying why" | An edit past the display bound leaves the link as it was and shows the hint |
| "keeps a style picked for a series named like an object's own keys" | A series keyed `__proto__` keeps the style picked |
| `TestReleaseComparisonsChartCountsEachTagAsTheReleasesListDoes` | Release comparison's query counts each tagged build as the releases list does, in release order, on every engine |
| "the burndown chart" | The panels, axes, flows, running totals, marks, readout, dates and paper of the burndown drawn by the renderer |
| "small multiples", "an answer over time", "an answer without time" | Small multiples moving pointer, zoom and date range together; series named as the query names them; layers on their own axes and in their own panels; no two series of a layered chart in one color in either look; the projection drawn through the server's points; a null as a gap and a dash; each display setting; one period read as now |
| "leaves a filter's values out and back in, through every value added or removed", "offers no Not on a field that only keeps, and drops a value left out there", "takes a product left out as no one product for a branch", "keeps a count's condition leaving values out through an edit of its values" | A filter's values left out through every edit, `NOT IN` written, Not offered by the catalog, and a product left out naming no product |
| "drops a start where the new table's field takes none" | A start dropped, and a filter holding only a start dropped, on a move to a table whose field takes none |
| "offers a start ending in * where the catalog takes one, and leaves it out" | The hover on a typed value the catalog marks `wildcard` and on no other, and a start added and left out, written `NOT IN` |
| "adds several components in a row and leaves them out, the link following" | Typed names added in a row, Not once per filter, and the text, the run and the link carrying `NOT IN` |
| "the counts and the projection" | A count's condition and name read and written, every value of a condition held, added and removed, a bare count held as its measure, the fields offered, where a query may project, and a projection dropped with its count or a breakdown |
| "the chart builder" | Opening on the scope, names and the period bound from the catalog, the form writing the text, Run filling the form, a refusal, layers, blank text, the bound with no run, file or link; Over moving to a period and back with the summary under From; no option's hover a catalog description or summary; hover help on every row and the guide's link; an example replacing every query; Show listing every type, a dimmed one's note, and the one-press Over change; no one-press change whose query would not draw the type; one period widened to its first window for Lines; the form kept after an example already on screen; the left-out note gone once another query is on screen; no Now on a table of moves, and its ring's note; the burndown example's counts, values and projection in the form; its added and done edited value by value in the form, the text following |

## Limits

| Limit | Detail |
|---|---|
| No saving | A chart is kept as its link |
| No conversion offline | Text fills the form only by running it; the server offers no operation that parses without running |
| Typed values | An open field's value is typed; nothing offers the values a reader holds, such as their products |
| Components now | Open findings break down by no component, so no example counts what is open by component |
| The guide's version | "How queries work" opens the latest published guide, which may describe a later release than the one running |
| No total over a window | A table read over time has no chart of one window's total, such as a ring of a quarter's moves; its query runs over periods |
| The link as a whole | Each text is bounded; several near the bound percent-encode past what a load balancer commonly takes in one request line |
| Sort and limit | The form has no control for them; the text sets them |
| A count's conditions | The form offers one condition per count; the text sets several |
| One period | A query over one period draws as what is open now, its date left off |
| Builds on a branch on Release comparison | Its chart counts open findings by release, which holds tags alone; a branch has no order among releases |
| The projection in words | The builder draws the projected line and names no day; the sentence saying where the pace takes the backlog is the burndown sheet's |
