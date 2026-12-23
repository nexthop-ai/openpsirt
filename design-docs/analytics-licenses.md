# Licenses of a build

What one build ships, with the vendor and the license its own inventory states
for each component: the list, its filters, its groups and its files.

Satisfies REQ-08, REQ-42, REQ-50, REQ-66, REQ-95.

## Contents

- [The component list](#the-component-list)
- [Filters](#filters)
- [Groups](#groups)
- [Files](#files)
- [The Licenses screen](#the-licenses-screen)
- [Limits](#limits)

## The component list

A row is a component the build holds now: name, version, package type, vendor,
license and package identifier. The list is filtered, counted and exported as it
is shown (REQ-95). The build's root is the product, and is not a row.

| Rule | Reason |
|---|---|
| The vendor and the license are the build's own, as `design-docs/findings-components.md` § Component suppliers holds them (REQ-08) | Another product's inventory can state others for the same package |
| The name, version and identifier are the build's own as well, an image's at the version it states now | `design-docs/data-model-graph.md` § The dependency graph |
| A label that is absent says why: **not stated** or **not recorded** | The first is what the inventory says; the second is unknown |
| The build's counts stand beside the list whatever narrows it: components, without a license, without a vendor, not recorded. A component not recorded counts as without neither | An unknown counted as missing is a false figure |
| Read by whoever may read what the build sent (`design-docs/access.md`), checked in the data layer with the subject before the build is read; a product, branch or variant out of reach answers as one never declared (REQ-42) | An inventory is the product's |
| Nothing about a finding is in a row, a count or a file | A count of issues beside a component would tell a reader of disclosed work of an undisclosed one |
| The build is read whole by one statement, then filtered, grouped, ordered and paged in the application | A build holds thousands of components, read in tens of milliseconds (`design-docs/analytics-measurements.md` § Licenses of one build). The package type is read from the identifier, which no engine parses, and engines fold capitals differently, so one answer on four engines is worked out in one place |

## Filters

| Field | Matches |
|---|---|
| Name | Any part of it, without regard to capitals; `%` and `_` are themselves |
| Package type | The type the identifier spells, without regard to capitals, or none |
| License | The whole of what the inventory states, as written, or absent for a reason |
| Vendor | The same |

| Rule | Reason |
|---|---|
| Each field takes several values to keep and several to leave out | |
| Values kept on one field are alternatives; fields all apply; a value left out is left out whatever is kept | |
| A component without a license stays when a license is left out | It does not carry it |
| Leaving out what states none is a value of its own | |
| `Apache-2.0` and `Apache 2.0` are two licenses | A license is shown as its producer wrote it |

## Groups

The components counted by license, by vendor or by package type, the largest
first. Those without a value are a group for each reason.

| Rule | Reason |
|---|---|
| A group's count, the list it opens and the file read one filter object over one read | Two queries for one number come to disagree. A test opens every group and compares |
| The groups hold every component the filters keep, each once | |
| A search narrows which groups are answered and never what one counts. It finds a group without a value by the words saying why, such as "not stated" | A build states hundreds of distinct licenses |

## Files

CSV, JSON and Excel, of every row the filters keep, in the list's order (REQ-50;
`design-docs/analytics-exports.md`).

| Rule | Reason |
|---|---|
| The columns are chosen, all of them where none is, and are written in one order whatever order they are asked for in | |
| The file states the build, how many of its components it holds, and each filter in words | |
| An absent label reads `not stated` or `not recorded` | An empty cell reads as a value lost on the way |

## The Licenses screen

| Rule | Reason |
|---|---|
| On the rail under Investigate, beside the dependency tree; linked from the tree's header and listed in the analytics catalog | Somebody asked for licenses looks for the word |
| Three views: components, by license, by vendor. A group's count opens the components it counted, the other filters kept | |
| The view, filters, order and columns are in the address, in the server's own parameter names | A link carries the question |
| License, vendor and type each open a list of the values the build holds with how many components carry each, to include or to exclude | Licenses are free text; nobody types one from memory |
| Licenses and vendors are searched on the server; types in the browser, by the label shown or the word the identifier spells | A build holds hundreds of licenses and a handful of types, and the server knows no type by its label |
| A picker opens from the keyboard on its search box. The arrows reach and move between the values, with Home and End; Escape returns to the control; Tab past the values closes it | As the menus of `design-docs/interface-filters.md` § Multi-value filters are worked, with a search box to reach first |
| Another build, or another question in the address, starts at its first page, and nothing of the last build is drawn while the next is read | A page belongs to one question, and one build's licenses under another's name are a false statement |
| A picker's values are counted under every filter but its own | Under its own it offers only what is already picked |
| Every filter in force is a chip that removes it | |
| The files carry the screen's filters, order and columns, in every view | |
| A build whose labels are not recorded says so above the list, that a newer SBOM records them and the same file does not, and gives no count of components without one | A file already held is not read again (`design-docs/ingest.md` § The arrival decision) |

## Limits

| Limit | Detail |
|---|---|
| Nothing is judged, normalized or completed; license policy and legal analysis are out of scope | A license stated as `GPL` names no version, and none is guessed. A component whose inventory states none is listed as such, and no package index is asked |
| One build at a time | |
| A grouped view has no file of its counts | Its files hold the components, as every view's do; a spreadsheet counts them |
| A build of an earlier day is not listed | A node holds what its build's latest inventory stated |
