# Components

What is kept about a component beyond its identity: who supplied it, its
license, how a scanner matched it, its declared scope, the addresses a reader
is offered, and the line saying what it is.

Satisfies REQ-08, REQ-13, REQ-93.

## Contents

- [Component interning](#component-interning)
- [Component suppliers](#component-suppliers)
- [Component licenses](#component-licenses)
- [Match methods](#match-methods)
- [Declared dependency scope](#declared-dependency-scope)
- [Derived addresses](#derived-addresses)
- [Index responses](#index-responses)
- [Inventory descriptions](#inventory-descriptions)
- [Limits](#limits)

## Component interning

A component identified by its content (REQ-08) is one row whoever writes it.

| Rule | Reason |
|---|---|
| The lookup is inside the writing transaction | A retry runs against a moved database |
| A row another writer got to first is left alone | A unique violation is not retryable, and two replicas applying two scans at once is the shipped arrangement |
| Identifiers are read back, never taken from the written rows | A skipped row carries none |

## Component suppliers

| Rule | Reason |
|---|---|
| From the inventory, never an index | It is what this build's producer said |
| Absent for most components, and said so | 759 of 6,866 on a switch image carry one |
| Two spellings in one format are resolved after the whole description is read; the object beats the plain string | Key order is the producer's choice |
| A party's kind prefix is dropped ("Organization: Debian"); the format's word for nobody is nobody | |
| Never part of identity | Producers name suppliers differently, and identity moving with it takes every decision along |
| Held on the build's node, as that build's own inventory states it; every inventory applied rewrites it where it differs (REQ-08) | The component row is shared by every product, and one held there shows a build what another product's producer said. A correction is one upload |
| Not stated and not recorded are two answers: the inventory names nobody, or the node was written by a release that held it on the shared row | An unknown shown as none is a false statement about the build |
| Shown as **vendor** on screens, in files and in the API | "Supplier" there is a publisher of advisories |

What a node written before the column existed says:

| Build | Until recorded | Recorded by |
|---|---|---|
| A tag | Not recorded | The server, which reads the inventory the build shows again where it is still held (`design-docs/ingest.md` § Retention) and writes the vendors and licenses alone (`design-docs/ingest.md` § Vendors and licenses of held inventories) |
| A branch | Not recorded | Its next upload, because its inventory is gone |

An unchanged inventory sent again to a branch counts as already held and is
not read (`design-docs/ingest.md` § The arrival decision).

## Component licenses

Kept beside the supplier and shown on the component's page; 4,483 of 6,866
components on a switch image declare one. A build's components are listed,
grouped and exported by license (`design-docs/analytics-licenses.md`).

| Rule | Reason |
|---|---|
| Kept as the producer wrote it: an SPDX expression or the producer's own name | It is what the producer said |
| Its name on the SPDX License List stands beside it and never in its place (`design-docs/analytics-licenses.md` § SPDX names) | A reader compares licenses by one name, and checks it against what was stated |
| Declared first, concluded where nothing is declared | A real producer declares NOASSERTION for most language packages and concludes from source |
| NOASSERTION and NONE are nothing stated | |
| Several licenses on one component are one conjunction: joined with AND, repeats dropped, producer's order; a compound entry is parenthesized; a name with spaces is one license | |
| An identifier beats a name beside it | Another tool can match it |
| A license element is resolved after the whole document is read | One format points at license elements in no fixed order, possibly at the license list's own address without describing it |
| A listed license is named by its address in the license list; a listed-license element at any other address is named by its name, and names none without one | An address outside the list is no license's name |
| Never part of identity; held on the build's node, and not recorded apart from not stated | As for suppliers |
| Bounded to 4,096 characters, cut on a character; the supplier likewise (REQ-69) | One component can list licenses to the document's size |
| Absent where nothing is stated, and a screen says so | A blank reads as a value lost |

## Match methods

A scanner reaches a finding two ways, which mean different things on a
distribution's package. The method is kept on the finding (REQ-13).

| Method | Meaning |
|---|---|
| By advisory | The packagers published one for this package in this ecosystem, counting their packaging, so its fix concerns the installed version |
| By identifier | An identifier against an upstream range. A backported fix leaves the upstream version unchanged, so it is neither confirmed nor refuted |

| Rule | Reason |
|---|---|
| The range and source are kept with the finding, compared against nothing | Comparing needs an ordering per ecosystem. The CVE record is read instead: `design-docs/findings-closure.md` § CVE record ranges |
| An unrecognized method reads as by identifier | An unchecked word must not read as authoritative |
| Unknown is not unconfirmed | Where a scanner said nothing, nothing is claimed |
| Kept on the finding, never the issue | One issue reached through two ecosystems has two answers |
| One answer per group | Every occurrence of an issue at a component comes from one report line |
| The source package a match was made through is kept, where every detail of the match was through one source other than the package | A correction by source paths answers on it (`design-docs/triage-source-paths.md`); a CPE match or one on the package's own name is about the package |
| The other names of the component's product a match was made under are kept, one a line in byte order, and none where the component's own name matched or the match was made another way (REQ-93) | The finding states the name it was matched under, and a correction by name answers on it (`design-docs/triage-names.md`) |
| A name is a CPE's vendor and product, with the part in front where the two are the component's own, as `o:linux:linux_kernel` | The scanner reads the part, and without it the name reads as the component's own |
| A finding naming no other name was matched under the component's own, whichever release's scan wrote it | A release matching under no other name matched under that one alone |
| A scan run records whether it recorded sources, which every run since v0.15.0 does | A finding whose build last applied a run that did not is not known to hold its source, so its match is unknown |

## Declared dependency scope

A producer's stated scope is stored on the graph edge in the producer's own
word. Recorded, and read by nothing that decides anything.

| Where it is stated | Words |
|---|---|
| A CycloneDX component | `required`, `optional`, `excluded`, carried to the edges arriving at it |
| An SPDX 3 relationship | `build`, `design`, `development`, `other`, `runtime`; `hasOptionalDependency` with no scope is `optional` |
| An SPDX 2 relationship type | `BUILD_DEPENDENCY_OF`, `DEV_DEPENDENCY_OF`, `RUNTIME_DEPENDENCY_OF`, `OPTIONAL_DEPENDENCY_OF` as `build`, `development`, `runtime`, `optional` |

| Rule | Reason |
|---|---|
| **Nothing acts on it**: no rank input, no prefilled outcome, no default narrowing, nothing hidden | `build` does not mean "does not ship": a compiled language links build-phase dependencies into the binary. Deciding is a person's |
| Recording is not inferring | It is a fact about the document received |
| The producer's own word, never folded onto one vocabulary | Folding is a reading |
| A word neither format defines is not recorded | Nobody can interpret or filter on it |
| The scope is part of the edge's identity | A changed scope closes the old edge and opens a new one |
| A pair declared twice takes the stated scope; two different scopes keep the first | |
| A test dependency places nothing and carries no word | Both readers drop that edge. The component is still held and scanned |

| Surface | What it does |
|---|---|
| A filter on the findings list | Asked of the component's incoming edges in the build, so a component under two scopes answers to both |
| An evidence line on the finding's dependency path | Beside its occurrence, next to the build's own VEX. Of two words, the earliest scan's, then the first in byte order |

## Derived addresses

Reading a finding offers addresses worked out from the identifiers held
(REQ-18): the issue's record under each of its names, the packaging
distribution's tracker, and the package's page in its ecosystem.

| Rule | Reason |
|---|---|
| Derived at read time, stored nowhere | A second copy of the templates falls behind |
| One table, on the server; the interface reads its answer, including the package's page on the component read | A second table sent Ubuntu packages to Debian's tracker |
| Kept apart from a report's references | Provenance is a different claim |
| Nothing is fetched | They are addresses handed to a person (REQ-69) |
| A name of `.` or `..` is refused; everything else is escaped into its path segment (REQ-66) | `design-docs/data-model.md` § Dot segments |
| An identifier matches an anchored scheme before it resolves | A minted identifier must not reach a public page about something else |
| A package kind nothing here knows gets no link | A wrong link is followed before it is disbelieved |

| References rule | Reason |
|---|---|
| Patches first; a patch is guessed from the address shape (commit, pull request, diff), erring toward discussion | A backporter needs the change |
| References from every identifier the issue answers to are kept, deduplicated, with the fix links OSV's record holds (`design-docs/findings-issues.md` § Issue dates) | A distribution's record points at its tracker; the fixing commits sit on the upstream record the scanner reports alongside |
| Two references are one where their addresses match apart from surrounding space; keyed by a digest | Addresses are case-sensitive past the host and longer than an index key |

## Index responses

Where an ecosystem has an index, the newest-version ask also reads one line
saying what the package is and where it is developed.

| Rule | Reason |
|---|---|
| One line, never the long description | Some indexes' description is the whole README: 2,894 characters for one ordinary package |
| The first paragraph of a markup description, on one line | Maven and nuget.org put a paragraph there |
| Absent is ordinary | One ecosystem's protocol has no such field, and distribution packages are not asked |
| The index's stated address beats one derived from the name | |
| Project pages before the repository; the first that may be stored wins | A home page of "UNKNOWN" falls through |
| Bounded and judged before storage: the summary made one line by the rule § Inventory descriptions gives; the address absolute, `http` or `https`, and held to the typed-link rules (REQ-66, REQ-69) | Third-party text rendered to the staff with most access |
| A refused half keeps the rest | |
| Maven Central costs a second request (the project document, which also gives the date); off unless turned on | |

A distribution package's description is not asked of an index: it lives in a
per-release index file, a different shape from per-package asks. An inventory
stating one supplies it (§ Inventory descriptions).

## Inventory descriptions

What a producer says a component is. A generic package has no index, so it is
the only line saying what the component is; 23 of 7,605 components on a SONiC
switch image carry one.

| Format | Where it is stated |
|---|---|
| CycloneDX, JSON or XML | The component's `description` |
| SPDX 2.x | The package's `summary`, else its `description` |
| SPDX 3.x | The element's `summary`, else its `description` |

| Rule | Reason |
|---|---|
| SPDX's summary beats its description, whichever order the producer wrote them in | Both versions define the summary as the short one, and one line is kept |
| One line: invalid bytes replaced, each space or line break one space, every other control or format character dropped, runs of space collapsed, cut to 300 characters on a character and trimmed (REQ-66, REQ-69) | Third-party text rendered to the staff with most access; a control or format character is invisible text changing what a reader sees, a right-to-left override reordering the line |
| An index's summary is made one line by the same rule and bound | The two take the same place on a screen |
| Cut while the document is read | A document of long descriptions holds one line of each |
| `NOASSERTION` and `NONE` are nothing stated | |
| One per component row: the first statement stands, and a later one fills it only where none was stated, within one document and across uploads | The row is shared by every build and product shipping the component. The latest upload winning lets one product's producer rewrite another product's page on every scan; one per build stores a line per node for a disagreement no measured producer has |
| One product's inventory states it for every product shipping the component: a reader of another product sees it on that product's page | It says what the component is, never which product shipped it, and the page lists a component only to readers of a product shipping it (REQ-42). Words a recorded flaw writes onto a shared issue are withheld instead, because they describe the undisclosed flaw (`design-docs/findings-flaws.md` § Recorded words on a shared issue) |
| Never part of identity | As for suppliers |
| Shown where no index gave a summary; an index's summary wins | The index holds the publisher's own words, refreshed by every newest-version ask |
| Filling a row reads which rows are still blank before writing | A description differs on nearly every component, so writes grouped by value alone are one statement per component on every scan |
| Absent where nothing is stated, and a screen shows nothing | A component held before the column existed carries none until a scan of a build shipping it states one |

## Limits

| Limit | Detail |
|---|---|
| Scope is shown and never acted on | The largest deferral class a vendor has stays a person's decision |
