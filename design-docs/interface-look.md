# Interface look

How the interface is drawn: tokens and the two looks, state colors, layout and
control shapes, keyboard reach, how severity and exploitation are marked,
where it differs from the mockup, and how charts are drawn.

Satisfies REQ-32, REQ-55, REQ-57, REQ-60.

## Contents

- [The look](#the-look)
- [State chips](#state-chips)
- [Interface-wide rules](#interface-wide-rules)
- [Reachable from a keyboard](#reachable-from-a-keyboard)
- [The ordering signals](#the-ordering-signals)
- [Divergence from the mockup](#divergence-from-the-mockup)
- [Charts](#charts)
- [Limits](#limits)

## The look

The shell (the rail, the top bar, the scope picker) is the restyled mockup's,
settled (REQ-60). The work surface is quieter than the mockup drew it
(§ Divergence from the mockup). The mockup's frame is the page: its tokens sit
on the root element and its grid on the application container.

A look is a token set (colors, the two typefaces, radii, shadows) over one
markup. Light mode is a dark rail over a light surface; dark mode is dark
throughout. There are two, named light and dark, as every other application
names them.

### The work surface

| Rule | Reason |
|---|---|
| One plane: canvas and surface are one color, and a card, table or figure is set off by a hairline | A shadow says two planes; it is kept for what floats: suggestions, the picker, a drawer |
| Corners are 6 px on a control, 8 on a card, 4 on a tag | |
| A label is sentence case, muted, at the small step: block labels, column heads, field names, captions. Uppercase is kept for the known-exploited and bulk-decision marks | They are read as marks |
| The primary button is ink: black on the light canvas, white on the dark. A secondary button is the outline in two weights of text | The accent is for what opens something |
| A pressed filter chip or segment is ink; a filter in force above the list sits on the raised tone, its label quieter than its value | A state and a link must not read alike on one toolbar |
| Every state is ink or the raised tone: picked, pressed, checked, selected, the current page, the component a path leads to, a set setting. The accent is links, focus rings, hover on what opens, and the row or option the keys are on. A web test fails a state rule using the accent | |
| Severity is a dot and a word colored by the band, with no fill | Fifty tinted pills compete with the column read first |
| A count beside a tab is a number, quieter than its word, the same selected or not | |
| A warning and an all-clear each have three tokens: a panel on the surface, a wash over anything, the line around either. A different strength is a raw mix that says why beside it | Two screens' warnings are one shade |
| A shape many rules share is one rule listing every selector: the sentence-case label, the small uppercase group heading, a chip's tint arms, the editor column's reserved height, the block a person's reasoning or comment is read in, the dependency tree's two count badges | A change lands everywhere it is drawn |
| A mark drawn on a filled control, such as the key cap on a primary button, is drawn in the control's own text color | A fixed white vanishes on the dark look's light button |

### Look choice

| Rule | Reason |
|---|---|
| Nothing chosen follows the operating system, and keeps following it | |
| Picking one pins it; picking "system" hands it back | Choosing once must not be one-way |
| Stamped on the root element before the first paint | Otherwise every fresh page flashes the wrong look |
| The page's stamp holds its own copy of the key and the looks; a web test holds the two copies together. A look the stamp does not know is replaced by the system's on load | It cannot import them |
| Kept in the browser, changing nothing anybody else sees | |
| Each look has its own accent beside the same five-band severity scale, exploited above critical; severity never borrows the accent | "Critical" in the brand color leaves nothing meaning "act on this" |

## State chips

A state is a word on a tint of its color.

| Class | Means | Color | Examples |
|---|---|---|---|
| `closed` | Asked for and done | Good | Scanned, met |
| `agreed` | Agreed to | Good | Decided, approved, in force |
| `waiting` | Under way, or waiting on somebody | Amber | Pending, scanning |
| `warn` | Not wrong yet, and close | Amber | A queue at its limit |
| `lapsed` | Ended without standing | Orange | Lapsed, withdrawn, sent back |
| `open` | A state read, not acted on | Muted | A branch, undecided, identifier cannot be read |
| `bad` | Wrong; somebody should look | Red | Failing, failed, stopped |
| none | A fact, neither good nor bad | Muted | Left, held back |

| Rule | Reason |
|---|---|
| A problem is never drawn in the done color; a web test fails a done chip whose words say something is wrong | Green reads as good news |
| A decision is drawn in the color of what it does: warm where it hides risk (every outcome but affected), green where not. An outcome with no color draws as the neutral base; a web test fails an outcome the client names that the stylesheet does not color | |
| A decision's card carries a stripe for where it stands, one mapping on the decision page and the finding screen | |

| Decision | Chip | Stripe |
|---|---|---|
| Waiting for a second person, or still argued | Waiting | Pending |
| Agreed, or proposed where nothing waits on a second person | Agreed | In force |
| Sent back | Lapsed | Pending |
| Withdrawn | Lapsed | None: its proposer ended it |
| Stopped applying | Lapsed | Lapsed |

The chip says whether a decision is finished; the stripe says whether it is in
force.

## Interface-wide rules

Every screen works on a phone (REQ-55).

| Rule | Reason |
|---|---|
| A small screen is shaped for review and respond: read a finding, agree or send back, see what is assigned. Wide-only screens stay wide and say so | Nobody triages three hundred findings on a phone |
| A table wider than its box says so at every width, in a note above it pinned while it scrolls, with the clipped edge shaded; only tables that are wider, measured by the table itself | A stylesheet cannot ask, and a note over a table that fits teaches people to skip notes |
| A table that scrolls takes a tab stop while there is somewhere to scroll | Arrow keys move a box only once it has focus |
| On a narrow screen a panel's header wraps: title, eyebrow and controls each take the line they need | Held on one line, a header holding a switch runs out of its panel |
| Headings and field labels are noun phrases (REQ-60); the explanation sits under them; a card always has a name of its own | Somebody scanning reads thirty names, never thirty sentences |
| Labels use the conventional word (REQ-60): Reject, Trend, Assignments, Unassigned, Justification, Path, EPSS, Occurrences, Access, Lapsed decisions, Submit. A caption is a sentence at most | |
| Every text and number box says it is not a credential in the four attributes password managers read | `autocomplete` alone is ignored for saved logins; this deployment holds no password |
| A control carries no prose and is named for what it holds; its explanation sits on the label | A manager reads any text it can reach through a control |
| Two rows are ambiguous only when both ends match (REQ-57): one subproject reaching one component by two routes; expanding the row or the tree resolves it | Nothing is invented for a case the reader can see |
| Panel order and what is left out are decided, never accumulated | |
| What sits over the page is positioned against the viewport | The frame grows with content, so a drawer would be the whole document tall |
| Stacking is one named scale, and every overlay (the sheet, the floating action, the drawer, the two scrims) is styled in one file read against it | Two overlays on one step resolve on document order |
| The way back in after a session ends is the top step | Under an open sheet or the phone rail, its controls are covered |
| The stylesheet's order is the cascade; print rules are imported last and win by position | |
| A closed vocabulary the server owns is rendered from the generated client | A hand table has members it cannot label |
| An outcome's class is what the server publishes in the caller's description, read once at start: hides risk, carries a date, states a reason, is a dismissal. The dismissal reports, the audit log's filter and labels, every form asking for a reason, and the decision form's second-person hint (`design-docs/interface-finding.md` § The decision form) read it. Nothing is classed before the answer arrives, and a report asking for dismissals waits for it | An outcome the server moves moves here |
| A count is never shown before it is known: a faint placeholder in flight, a dash with the reason on hover on failure, the figure once answered. An empty state is drawn once every read it depends on has answered. One renderer does all three, held by a web test | A zero while loading answers a question not yet asked |
| A word the table does not know is shown as it arrived | Unfamiliar beats blank |
| A choice with a consequence is a card per option carrying what picking it does: where a flaw came from, filing or recording, a recorded flaw's disclosure, a ruling's disposition. An option somebody may not pick is left out and said below. A radio group to the keyboard | |
| A switch between values is a segmented control: buttons, the picked one filled, the frame dashed while nothing is picked, keeping its own width in a panel | |
| A row that looks openable opens: pointer and hover fill only where a click anywhere opens its one target | |
| That target stays a real link. Other controls and a second link keep their clicks; a cell holding a form field is the field's; a modified click and a click ending a text selection open nothing; a row with several targets or none is flat | |
| An identifier that opens something is drawn as a link: accent, underlined on hover | The base stylesheet gives a link the surrounding text's color |
| A file is picked in a drop zone: click or drop, a button look at its end, picked files listed as removable chips | The browser's input varies and takes no drop |
| A control is drawn with what the bundle carries: a character a bundled font has, or an icon from the rail's set; never an emoji | No emoji font ships; it is a missing glyph on machines without one |
| One reduced-motion rule covers the page | |

## Reachable from a keyboard

| Rule | Reason |
|---|---|
| The findings list is worked from the keyboard: `j` and `k` move a cursor, `Enter` opens the row in place, `Escape` closes it, `o` opens the finding | It is the screen a triager spends the day on |
| No key acts while focus takes typing; a modified key is the browser's; a key a control already answered is the control's | `j` in a justification is a letter |
| The cursor is drawn, and goes when the question changes | A cursor on row nine of a re-read list points at another finding |
| The focus ring is added to, never replaced: an accent border and a wash around the global ring | A checkbox or radio is browser-painted; a border reaches nothing and a tenth-strength wash is 1.16:1, under 3:1 |
| Where a control has no border, the ring goes on the box around it | The search boxes draw their own frame |
| Nothing a person operates is `display: none`; a drop zone's input is out of sight and focusable, and the zone draws the ring | It leaves the tab order |
| Text on a severity color reads the token that flips with the look | Dark-look severity tokens are light tints; white on one is 2.54:1 |
| A focused control keeps Enter: on the review sheet Enter confirms only where no button, link or field has focus | |
| One contrast ratio for one meaning: a disabled chip and a disabled button match | |
| A chart whose counts open takes focus, its points stepped through by arrow keys and opened by Enter (`design-docs/interface-chart-builder.md` § Counts opened from a chart) | A count reached only by pointer is no count a keyboard reaches |

## The ordering signals

The findings list is ordered by urgency (REQ-32): known exploited, then whether
the build reaches customers, then severity, then likelihood. Every signal is on
the row, because an order on something unshown reads as unsorted.

| Rule | Reason |
|---|---|
| Every weakness is shown and named from what the server sends beside the identifier: the short name for a common weakness, the catalog's name otherwise, whole, the catalog's on hover | A bare "CWE-401" names nothing |
| Named alike on the finding, the filter's chips and panel, and the record-a-flaw picker; on the finding each links to its write-up, built from the identifier | |
| The weakness filter takes identifiers only; other words search, and a word that is not an identifier is dropped | A filter matching nothing |
| A feed's two words for "no classification" are stated, never drawn as one | |
| The band a row is drawn in and the word it says are two answers: the two words a scanner reports below low rank and color as low, and the row says what was rated | "Rated negligible" must not read "Unrated" |
| Known exploited is its own badge beside the severity word | An exploited medium is still a medium |
| The feed's flag reads "Known exploited" on the badge and every caption, column and tile counting it | A bare "Exploited" reads as an attack on this product |
| An incident is a filled badge; the feed's flag an outline of the same color, saying on hover it is not on its own a sign this product was attacked (`design-docs/incidents.md` § Three conflated facts) | The record is the rarer, attested fact |
| Where both apply the incident's badge comes first | |
| Every row the server marks with an incident draws its badge, and every caption counting the feed's flag counts incidents beside it where there are any | |
| The score sits beside the word | A 10.0 reads high under CVSS v2 and critical under v3; real disagreement is 3 of 2,645 |
| The word compares down a column (`design-docs/findings-severity.md` § One ladder for every scheme) | Two schemes weigh differently |
| Where a product rated an issue itself, that orders and filters its list, and both ratings are shown; across products each row reads its own product's rating (REQ-29) | The world's beside ours keeps ours from reading as the world's |

## Divergence from the mockup

Each screen was compared with the restyled mockup control for control.

| Mockup | Here |
|---|---|
| A known-exploited tile at every scope | `design-docs/interface-shell.md` § Limits |
| Builds past the fix shown and not offered on the reach sheet | Every build at another version is offered and the not-offered card is empty (`design-docs/interface-finding.md` § The reach sheet) |
| Reaffirms a lapsed occurrence inline on the queue card | On the finding; whole decisions from the To reaffirm tab |
| Variants and branches screens carry their own product select | The scope picker |
| The queue card separates "matching automatically" from "ticked deliberately" | `design-docs/interface-review.md` § Limits |
| The users table lists user, identity, last sign-in, roles and assigned | User, identity, roles and a grant control; sign-in and assigned work are on the person's own screen |
| Administration in the grant grid | A control of its own beside the grid: it is global |
| A pipeline key created elsewhere; a token's reach chosen after it is made; a withdrawn credential leaving the list | `design-docs/interface-administration.md` § The administration screens |
| The sign-in screen drawn where there is one way in | Forwarded straight to the provider, except: over live work after a session ended, straight after sign-out (the provider's session would sign somebody back in), after a refused or failed sign-in and for a browser the proxy named and this deployment refused (`design-docs/access-signin.md` § Refused sign-in), and a second arrival in a tab that already forwarded |
| Uploads' SBOM table carries product, branch and variant columns | The scope bar; it adds when the producer says the build was made |
| Settings write "3 days" in the field | The field holds the server's duration syntax, with the reading beside it |
| A gray canvas with raised white cards | One white plane with hairlines (§ The work surface) |
| Uppercase letter-spaced labels; the accent on the primary button, a pressed chip and a selected tab; a tinted severity pill | § The work surface |

## Charts

Every chart is drawn with ECharts through one base (§ Charts drawn with
ECharts). The issue trend is two panels on one time axis: open as an area above,
and beneath it on its own scale new with returned stacked above a zero line and
corrected below it. A build's first scan, and a return after an upload that
moved a sharp share of its build (`design-docs/analytics-program.md`
§ Counts by identity), are dashed rules whose counts hover reads, never bars, so
the inventory arriving or coming back sets no scale. The findings burndown is
three such panels (`design-docs/analytics-program.md` § Burndown sheet).

| Chart | Shape |
|---|---|
| Trend | Open above; new and returned up, corrected down, beneath; first scans, returns after a gap and analyzer changes as dashed rules |
| Severity over time, and a split over time | An area per part, stacked, so the top edge is the total |
| Severity ring | A ring of the bands holding anything, its legend carrying each band's count |
| Releases, and open findings by build | A bar per release or build, stacked by severity where split |
| The chart builder's | Lines, stacked area, bars, stacked bars, ring, heatmap, a number, and small multiples, as the query's shape takes them (`design-docs/interface-chart-builder.md` § Chart types) |

| Rule | Reason |
|---|---|
| Every trend panel on calendar steps offers Daily, Weekly and Monthly, daily first, each over the query catalog's window for its unit, asked once the catalog is read; where it cannot be read, every period: from day 0 on a dependency trend, and from two years back on a code finding trend, whose tables refuse a query with neither a window nor a first day | A panel and the chart builder start on one window, and a window the server changes reaches both |
| Home's trend panel offers Build date and Scan date, build date first; Daily, Weekly and Monthly appear by scan date alone | Each says on hover what a point is; a point by build date is a week, placed to scale |
| A dated chart's x axis is a time axis; by build date its weeks fall to scale, and a date is written where it clears the date after it on a chart 560 pixels wide, the library hiding one that still overlaps | Two years of weeks read as the time between them |
| On a day axis carrying bars, the trend's and the burndown's, a bar is as wide as the closest two days leave room for, and the axis runs half that gap past the first and last steps; the burndown's dotted line may run it further. Areas run from the first step to the last, and a lone step across a day | A bar centered on an end step stays whole however few steps there are |
| A month to date is drawn at its month's end; hover and the date beneath it name the day it ends, with "to date" on hover | A time axis sizes every bar from the closest two steps, and a month to date one day past the last month's end draws every bar a few pixels wide |
| The trend starts at the first step holding anything, so the open scale starts where scanning began | Before the first scan nothing is open, and drawn, the line spans zero to the whole inventory |
| The open scale is fitted to what open spans, its grid at round values | A flat backlog reads as flat rather than as a line pinned to the floor |
| The open axis is labeled in whole numbers where brief labels would read the same | A fitted scale over a backlog moving by tens puts 8,271 and 8,290 both at 8.3k |
| The flows take one scale on both sides of the zero line, from the larger side | A step's in and out compare |
| On the trend, Returned and the marks have legend entries only where a step holds them; the burndown keeps every entry | An entry that switches nothing off is noise |
| The legend entry for analyzer changes says on hover what one is | |
| The open line names its latest count at its end | |
| A date is written under every few steps and under the last; the one before the last is left out within a step of it | Thirty daily steps put the last two 17 pixels apart |
| A release or build axis names every one | A name every other bar leaves somebody counting to find theirs |
| On a chart of one count per release, a release with nothing in it draws a sliver; stacked by severity, an empty build draws nothing above its name | It is visibly there |
| The count axes of severity over time, the splits and the release bars are labeled briefly, as 5.0k; the flows and the burndown write whole numbers | Counts run to five figures, and a short label keeps the axis's width steady |
| The ring has no zoom control | It has no axis |
| The ring is laid out from the width it is drawn at, at full size where there is room; narrower, the ring shrinks first and then the name column, so every count stays in view in the narrowest panel of a fitted grid. Its image control sits in the top left corner the ring leaves empty | The counts are what the legend is for, and a layout in fixed pixels runs past a 280 pixel panel |
| Narrower than 240 pixels, the legend sits under a small ring, every name and count whole | Beside the ring, Home's ring panel of about 170 pixels cuts each name to a few letters |
| A series that is no band and no move takes the next series token, each look its own set, none equal to a band, a move, ink or muted | A breakdown by product or ecosystem has no color of its own, and severity colors on it would read as severity |

### Chart library

| ECharts has | Used for |
|---|---|
| Zoom by the wheel, a drag and a slider | Two years of daily steps read a week at a time |
| A legend whose entries switch a series off and on | A line per severity beside the total |
| A hover readout of every series at one date | The values at a point, which a title per mark cannot give |
| Image export | A chart carried into a report |
| Heatmaps, calendars and dependency graphs | Charts beyond lines, areas, bars and rings |
| Long daily series across many lines | Two years of daily steps, a line per severity |
| A chart described as one object of data | An option built by a pure function and tested without drawing |
| Apache 2.0 | REQ-01 |

### Charts drawn with ECharts

| Rule | Reason |
|---|---|
| A chart draws from one result: breakdown columns, then measure columns, a row per combination of breakdown values, and notes for what belongs to the whole answer | One shape whatever produced it: a chart query's answer, or an adapter over an analytics endpoint |
| The findings burndown reads its result from chart queries over `backlog` and `moves` (`design-docs/analytics-queries.md` § Tables over time), summed into a column per series and per band | A line per band is a column per band |
| The option is built by a pure function of the result and the page's token values | Tested without drawing |
| Every color and font is written as its token and read from the page before drawing; a fill laid over a mark takes its token's value at an opacity | The library draws with values and cannot read a custom property |
| A change of look, the operating system's included, and the move to paper redraw with the tokens then in force | Paper takes the light tokens |
| A redraw for the look keeps the zoom and the series switched off | Only colors differ |
| Nothing animates | A page captured or printed before an animation ends shows an empty plot |
| The SVG renderer | A printed chart stays sharp, and a test's DOM holds what was drawn |
| Hover on an axis is a crosshair, and the readout names the date or the name of the step and every series with a point on it, with its value; hover on a ring slice names its band, count and share | A line ending today is not read on a day it does not reach |
| Days are UTC days on the axis, under the crosshair and in the readout, the crosshair naming the day, a whole count, or a category as written | In local time a day's start falls on the evening before, west of UTC |
| A flow drawn below zero reads as its count | |
| The readout writes every name and mark in it, a release, a build, a series or an analyzer's words, as the characters it is | The library sets the readout as markup, and the names come from uploads (REQ-66) |
| The wheel zooms inside the plot only with Ctrl held, as a trackpad pinch sends it; a drag inside the plot pans, but on a chart of moves, where it picks a range (`design-docs/interface-chart-builder.md` § Counts opened from a chart), and a swipe there still scrolls the page; a slider beneath sets the span; a control resets it | A plain wheel or a swipe scrolls the page, which a tall chart would otherwise trap, on a phone as well |
| A daily axis writes its dates by the rules above, as MM-DD, and a day past the last step only where the chart names it | The library's own labels mix levels and overprint, as "Oct 6 8" |
| Panels on one time axis zoom and hover together | A day sits at one place in every panel |
| Each of several panels on one time axis has its own legend, in room reserved just above the panel and beneath its title, listing that panel's series and marks alone | A key reads beside what it names |
| On screen a legend is one line that scrolls where its entries run wider than the chart | A second line would need room the panel beneath holds |
| A legend entry switches its series off and on | |
| A control saves the chart as an SVG image, on the page's surface color | |
| The chart is one image to a screen reader, labeled with what it shows; one whose counts open is focusable and stepped through by key | The drawing's parts are not read |
| The chart takes its container's width, follows it as it changes, building its option again at a new width, and is released when it leaves the page | A chart laid out from its width, as the ring is, keeps its layout |
| On paper the chart is drawn at a width the page holds, over its whole span with every series, each legend whole and no controls; the reader's zoom and switched-off series come back with the screen | It keeps the pixel width it was drawn at, its controls are drawn inside it where the print stylesheet cannot reach, and the printed header names the whole span (`design-docs/analytics-catalog.md` § The analytics catalog) |
| The library is imported module by module | `design-docs/interface.md` § The initial load |
| A chart's result is rebuilt only when what the screen hands it changes in content | A screen maps its rows afresh on each render, and a new result redraws the chart, dropping its zoom |
| The parts every chart shares, the frame, the zoom and the axes, are built in one place | A second copy drifts from the first |

## Limits

| Limit | Detail |
|---|---|
| How an operator overrides color and the brand mark is not built | Both resolve through tokens in one stylesheet, so the answer is a stylesheet |
| A spacing scale is not built | The values in use run continuously from 3 to 18; a scale is a judgment made against a running browser |
