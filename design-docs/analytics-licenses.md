# Licenses of a build

What one build ships, with the vendor and the license its own inventory states
for each component and the license's name on the SPDX License List: the list,
its filters, its groups and its files.

Satisfies REQ-08, REQ-42, REQ-50, REQ-66, REQ-95.

## Contents

- [The component list](#the-component-list)
- [SPDX names](#spdx-names)
- [Expressions](#expressions)
- [Filters](#filters)
- [Groups](#groups)
- [Files](#files)
- [The Licenses screen](#the-licenses-screen)
- [Limits](#limits)

## The component list

A row is a component the build holds now: name, version, package type, vendor,
license, SPDX license and package identifier. The list is filtered, counted and
exported as it is shown (REQ-95). The build's root is the product, and is not a row.

| Rule | Reason |
|---|---|
| The vendor and the license are the build's own, as `design-docs/findings-components.md` § Component suppliers holds them (REQ-08) | Another product's inventory can state others for the same package |
| The name, version and identifier are the build's own as well, an image's at the version it states now | `design-docs/data-model-graph.md` § The dependency graph |
| A label that is absent says why: **not stated** or **not recorded**, and for an SPDX license **no SPDX name** | The first is what the inventory says, the second is unknown, and the third is a license the SPDX list does not settle |
| The build's counts stand beside the list whatever narrows it: components, without a license, without a vendor, not recorded, with a license that has no SPDX name, and with one that has a name for part of it. A component not recorded counts as without neither | An unknown counted as missing is a false figure |
| Read by whoever may read what the build sent (`design-docs/access.md`), checked in the data layer with the subject before the build is read; a product, branch or variant out of reach answers as one never declared (REQ-42) | An inventory is the product's |
| Nothing about a finding is in a row, a count or a file | A count of issues beside a component would tell a reader of disclosed work of an undisclosed one |
| The build is read whole by one statement, then filtered, grouped, ordered and paged in the application | A build holds thousands of components, read in tens of milliseconds (`design-docs/analytics-measurements.md` § Licenses of one build). The package type is read from the identifier, which no engine parses, and engines fold capitals differently, so one answer on four engines is worked out in one place |

## SPDX names

A license stands twice: in the inventory's words, and by its identifier on the
SPDX License List. The second never replaces the first, on a screen or in a
file.

| Stated | SPDX license | Match |
|---|---|---|
| `Expat` | `MIT` | Full |
| `Apache 2.0` | `Apache-2.0` | Full |
| `Expat OR GPL-3.0` | `MIT OR GPL-3.0-only` | Full |
| `Apache-2.0 AND BSD-like` | `Apache-2.0 AND BSD-like` | Partial: `BSD-like` is not on the list |
| `GPL` | No SPDX name | None |

What is read as an identifier:

| Name | Read as |
|---|---|
| An identifier of the list | Itself, without regard to capitals, as SPDX compares them |
| The full name the list gives a license | That license, unless the name is used for others as well |
| A deprecated identifier | The current one where the list gives both one name: `GPL-2.0` is "GNU General Public License v2.0 only", as `GPL-2.0-only` is. Any other is itself: `AGPL-3.0` is named "v3.0", which does not say "only" |
| An identifier followed by `+` | That version or any later one, where the identifier does not say which already |
| A name on the written list | The license somebody publishes that name for |
| Anything else | Nothing |

| Rule | Reason |
|---|---|
| The written list is a file of names and identifiers, each group under the source that says so | A person reviews it. A name resembling a license is no evidence |
| A name that could be two licenses is not on it: `GPL`, `BSD`, `LGPLv2+`, `PSF` | Naming one is a statement about somebody's rights that nobody made |
| A version of a GNU license saying neither "only" nor "or later", such as `GPLv2`, is written there as that version and has no SPDX name | It is found by its version, and which of the two identifiers it is nobody said |
| No license string of a Linux kernel module is on it, `GPL v2` included | The kernel defines `GPL v2` as the same as `GPL`, saying nothing of "only" against "or later", and the tag as no way to determine the exact license (the kernel's `license-rules` document, § `MODULE_LICENSE`) |
| A `LicenseRef-` name is not on the list, whatever follows the prefix | It refers to a text only its own document holds |
| A letter outside ASCII is itself | One that only looks like another names no license |
| Both files are compiled in. `make license-list` rewrites the SPDX one, at the release and commit its program names | Nothing is asked of the network, and a run writes the same file until somebody moves the release |
| Every written name is held to a current identifier of the list by a test, with a table of names that stay without one | |
| The name is worked out when a license is read, and stored nowhere | Reading every distinct license of a full-size image takes a few milliseconds (`design-docs/analytics-measurements.md` § Licenses of one build), and a corrected list is in force at once, for every build held |

## Expressions

A statement that is one name whole is that license: "GNU General Public License
v2.0 or later" is one name. Any other is read as an SPDX expression.

| Rule | Reason |
|---|---|
| `AND`, `OR`, `WITH` and parentheses are kept. `WITH` binds first, then `AND`, then `OR` | |
| An operator in small letters is one only where every name is then on the list | SPDX allows it, and "or" stands in many a name |
| A name the list does not know stays as it was written, and the license is named **in part** | |
| A license none of whose names is on the list has no SPDX name | |
| An exception not on the list leaves its license in part | |
| A license repeated under one operator is named once, and parentheses changing nothing are dropped. A name holding an "or" of its own keeps them beside an `AND`: `(Artistic or GPL-1+) AND MIT` | Neither changes what an expression says. A distribution's package names one license in two words, and states dozens |
| An expression whose operators or parentheses do not pair is one name, as it was written | What it says is not known |
| Parentheses are followed 64 deep | |
| A license at the length one is kept to (`design-docs/findings-components.md` § Component licenses) has no SPDX name | It may have been cut, and what is left of `GPL-2.0-or-later` is `GPL-2.0` |
| Read in time that follows its length | A license is a producer's text (REQ-66) |

## Filters

| Field | Matches |
|---|---|
| Name | Any part of it, without regard to capitals; `%` and `_` are themselves |
| Package type | The type the identifier spells, without regard to capitals, or none |
| License contains | A license by name, alone or inside an expression |
| SPDX license | The whole SPDX license, or absent for a reason |
| SBOM license | The whole of what the inventory states, as written, or absent for a reason |
| Vendor | The same |

| Rule | Reason |
|---|---|
| Each field takes several values to keep and several to leave out | |
| Values kept on one field are alternatives; fields all apply; a value left out is left out whatever is kept | |
| A component without a license stays when a license is left out | It does not carry it |
| Leaving out what states none is a value of its own | |
| `Apache-2.0` and `Apache 2.0` are two SBOM licenses and one SPDX license | |

A license asked for inside an expression:

| Asked | Finds |
|---|---|
| `GPL-3.0` or `GPLv3`, a GNU version saying neither | Every statement of that version: `GPL-3.0-only`, `GPL-3.0-or-later`, either with an exception, and names saying neither, such as `GPLv3` |
| `GFDL-1.3` | The same, with invariant sections, without, or not saying |
| `GPL-2.0 WITH Classpath-exception-2.0` | That version with that exception, `-only` and `-or-later` |
| `GPL-3.0-only` | Itself, with an exception or without |
| `Expat` | `MIT`, which it is |
| `GPL`, a name the list does not know | That name as an inventory writes it, and no other |

| Rule | Reason |
|---|---|
| `GPL v2` is found by that name alone, and not by `GPL-2.0` | A Linux kernel module states it as another spelling of `GPL`, which names no version elsewhere |
| A name is read the same to keep, to leave out and to say what it matched | One read two ways says it matches a license the list does not hold |
| A license box takes a name whole, commas included, up to the length the server takes | "Apache License, Version 2.0" is one license |
| A later version is not found by an earlier one: `GPL-3.0` does not find `GPL-2.0-or-later` | The inventory names version 2. Taking a later one is the recipient's choice |
| Which of the build's licenses each name was found as is stated beside the list and in the file, whatever else is asked | `GPL-3.0` covers two licenses, and a name that finds none is told from a list narrowed to nothing |

## Groups

The components counted by SPDX license, by SBOM license, by vendor or by package
type, the largest first. Those without a value are a group for each reason.

| Rule | Reason |
|---|---|
| A group's count, the list it opens and the file read one filter object over one read | Two queries for one number come to disagree. A test opens every group and compares |
| The groups hold every component the filters keep, each once | |
| A group by SPDX license names what the inventory states for it, the five most common and how many more; a group by SBOM license names its SPDX license | Either wording is reached from the other |
| A search narrows which groups are answered and never what one counts. It finds a group without a value by the words saying why, such as "not stated" or "no SPDX name" | A build states hundreds of distinct licenses |

## Files

CSV, JSON and Excel, of every row the filters keep, in the list's order (REQ-50;
`design-docs/analytics-exports.md`).

| Rule | Reason |
|---|---|
| Both wordings of a license are columns, with a third saying whether the SPDX list knows the whole of it, part or none | A legal reader sees what was stated and what it was read as |
| The columns are chosen, all of them where none is, and are written in one order whatever order they are asked for in | |
| The file states the build, how many of its components it holds, and each filter in words | |
| An absent label reads `not stated`, `not recorded` or `no SPDX name` | An empty cell reads as a value lost on the way |

## The Licenses screen

| Rule | Reason |
|---|---|
| On the rail under Investigate, beside the dependency tree; linked from the tree's header and listed in the analytics catalog | Somebody asked for licenses looks for the word |
| Four views: components, by SPDX license, by SBOM license, by vendor. A group's count opens the components it counted, the other filters kept | |
| The view, filters, order and columns are in the address, in the server's own parameter names | A link carries the question |
| SPDX license, SBOM license, vendor and type each open a list of the values the build holds with how many components carry each, to include or to exclude | Licenses are free text; nobody types one from memory |
| Licenses, by either name, and vendors are searched on the server; types in the browser, by the label shown or the word the identifier spells | A build holds hundreds of licenses and a handful of types, and the server knows no type by its label |
| A picker opens from the keyboard on its search box. The arrows reach and move between the values, with Home and End; Escape returns to the control; Tab past the values closes it | As the menus of `design-docs/interface-filters.md` § Multi-value filters are worked, with a search box to reach first |
| Another build, or another question in the address, starts at its first page, and nothing of the last build is drawn while the next is read | A page belongs to one question, and one build's licenses under another's name are a false statement |
| A picker's values are counted under every filter but its own | Under its own it offers only what is already picked |
| Every filter in force is a chip that removes it | |
| The components whose license has no SPDX name, and those with a name for part of one, are counted above the list | A reader of the SPDX column alone would take it for the whole answer |
| The files carry the screen's filters, order and columns, in every view | |
| A build whose labels are not recorded says so above the list, that a newer SBOM records them and the same file does not, and gives no count of components without one | A file already held is not read again (`design-docs/ingest.md` § The arrival decision) |

## Limits

| Limit | Detail |
|---|---|
| Nothing is judged or completed; license policy and legal analysis are out of scope | An SPDX name says which license the inventory names, and nothing of whether the inventory is right. A license stated as `GPL` names no version, and none is guessed. A component whose inventory states none is listed as such, and no package index is asked |
| `GPLv2`, `GPLv3` and `GNU General Public License v3` have no SPDX name | GNU writes the first two for that version alone, and packages state all three without meaning to refuse a later one. Asked for by version, each is found |
| `GPL-2.0-with-classpath-exception`, a deprecated identifier, is found by `GPL-2.0` and by itself, and not by `GPL-2.0 WITH Classpath-exception-2.0` | The SPDX list gives the two no name in common |
| `MIT AND ISC` and `ISC AND MIT` are two SPDX licenses | The order is the producer's |
| One build at a time | |
| No grouped view, by SPDX license, SBOM license or vendor, has a file of its counts | Its files hold the components, as every view's do; a spreadsheet counts them |
| A build of an earlier day is not listed | A node holds what its build's latest inventory stated |
