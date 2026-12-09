# Installed components

A component an operating system package installed is judged through that
package: which package that is, how its finding and the component's are
counted, and what is not built.

Satisfies REQ-08, REQ-17, REQ-30, REQ-31.

## Contents

- [Packages built elsewhere](#packages-built-elsewhere)
- [The installing package](#the-installing-package)
- [Judgment at an occurrence](#judgment-at-an-occurrence)
- [Representation](#representation)
- [Counting](#counting)
- [Limits](#limits)

## Packages built elsewhere

A **package built elsewhere** is an operating system package the product does
not build: a Debian, RPM or Alpine package another distributor publishes
(REQ-31).

| Rule | Reason |
|---|---|
| An operating system package is one whose package identifier type is `deb`, `rpm` or `apk` | The identifier says what installed it; a producer's free-text supplier does not |
| A product names its own operating system packages as package identifier prefixes, such as `pkg:deb/sonic/` | SONiC builds Debian packages of its own, and their contents are its own work |
| A prefix is a whole package, a path ending in `/`, or a start of a name ending in `*`, matched as `design-docs/data-model-components.md` § Package identifier prefixes says, at any version | One reading for every typed prefix |
| A prefix is stored trimmed and in lower case, each once; one naming no `deb`, `rpm` or `apk` package, holding a space or line break, or longer than 512 characters, is refused naming it | A prefix of another type changes nothing, and the prefixes are stored one to a line |
| A product's own packages are in one of three states | Unset judges nothing through a package: every component keeps its own fix state. An empty list says the product builds none, so every operating system package is built elsewhere. A list exempts what its prefixes name |
| A product's own packages start unset | Judging through a package changes findings, so it starts when an administrator states what the product builds |
| Every operating system package a stated list does not name is built elsewhere | A product naming none judges everything through its distributor |
| Setting, naming none and unsetting are an administrator's acts, recorded in the administrative trail, and read by each build's next scan | The judgment is written by the run (§ Representation) |
| The prefixes offered to an administrator are the namespaces of `deb`, `rpm` and `apk` packages in the product's most recent build, the one whose scan was applied last, each with its component count | The namespace is the grain a distributor's packages share, such as `pkg:deb/debian/`. A package with no namespace is not offered, and is typed as a prefix of its own |
| The namespaces are grouped from each component's package identifier as the build stated it, in the application, never in the query | Reading a type and a namespace out of an identifier is string work each engine spells differently. Reading every identifier of the full-size image's 6,866 components takes 9 to 17 ms on each engine (`TestMeasureListingAProductsPackageNamespaces`) |
| The namespaces are offered to an administrator who sees the product | Administering the catalog shows what is in it; the findings in it are a separate question |

## The installing package

Ownership comes from the build's edges: a Debian package shipping a program
holds an edge to it, and the program to the Go modules compiled into it; a
Debian package of a Python library holds an edge to the Python package. A
producer's property naming an installer is never read, because identity and
structure come from content (REQ-08).

A component's **installing package** is the package built elsewhere every route
from the root meets first.

| Case | Installing package |
|---|---|
| Every route from the root to the component crosses the same package built elsewhere, with no other operating system package between | That package |
| A route reaches the component without crossing a package built elsewhere: from the root, through a program the root holds, or through one of the product's own packages | None |
| Two packages built elsewhere each reach the component first | None: neither answers for it alone |
| The component is itself an operating system package | None: it is judged on its own record |

A route stops at the first operating system package it meets, so a Debian
package depending on another installs nothing beneath it; the second is judged
on its own record. The walk is two passes over the build's edges in memory, as
the supplier-statement placer's is (`design-docs/triage-evidence.md` §
Supplier statements applied): what the root reaches without crossing a package built
elsewhere, then what each such package reaches before the next operating system
package.

## Judgment at an occurrence

A finding is one component at one occurrence (REQ-17), so the judgment is made
per occurrence, from the occurrence's consumer.

| Occurrence | Judged |
|---|---|
| The component is an operating system package | On its own |
| The consumer is the root | On its own |
| The consumer is a package built elsewhere | Through that package |
| The consumer is one of the product's own packages | On its own |
| The consumer is anything else | Through the consumer's installing package, where it has one; on its own otherwise. Judged through a package, an occurrence is `at_package` where any occurrence of the issue at the component is, because the issue at the component is the counting unit |

One component can be judged both ways in one build: `requests` pulled in by a
program the root holds is judged on its own at that occurrence, and through
`python3-requests` at the occurrence beneath that package.

With `python3-urllib3 -> urllib3` and `requests -> urllib3` under
`python3-requests`, an issue the urllib3 deb carries makes urllib3
`at_package` at both occurrences, although `python3-requests` carries nothing
of it. An occurrence judged on its own keeps its own fix state.

Judged through a package, an occurrence takes one of two fix states.

| Fix state | Where | Meaning |
|---|---|---|
| `at_package` | The run reports the same issue against the installing package, or the issue at the component is `at_package` at another occurrence | The package's finding is the one counted, however it stands: open, patched, cleared or answered |
| `awaiting_package` | Every other occurrence judged through a package | A fix to take is a newer version of that package. None is known (§ Limits), so it has no fix to take |

Both carry no fixed version, no date one became available and no deadline,
whatever the component's own ecosystem says: the version a Python index names
is not one a Debian system takes. Both are among the states with no version to
take, so neither is fixable, `awaiting_package` counts toward a backlog's
floor (`at_package` is left out of it with the rest of the burndown), and
neither carries a deadline. The occurrence stays open and visible as where the issue
sits; this rule never closes or dismisses it.

## Representation

The judgment is stored as the occurrence's fix state, written by the run that
applies the scan.

| Rule | Reason |
|---|---|
| The fix state is the existing column, with two more words | A fix state holds each finding's state as it stands now and is rewritten by every run, which is when the graph and the reports this rule reads change |
| The installing packages are worked out once per run, from the graph the run applies against and the product's prefixes, read in the run's transaction | Nothing the judgment depends on is read outside the transaction |
| A count leaves out `at_package` by a condition on the fix state | The fix state is in the group index, so totals, burndown and product counts still read from the index alone. That index holds MySQL's maximum of sixteen columns, so a new column cannot join it |
| Nothing is derived at read time | Every count of open findings would walk the graph per occurrence |

## Counting

The counting unit is an issue at a component (`design-docs/findings.md` § Fan-out).
A finding at `at_package` is not counted again, because its installing
package's finding is counted.

| Surface | `at_package` |
|---|---|
| Product and catalog counts, the home page's totals | Left out |
| The findings list, its total and its file exports | Left out, and the list says how many it left out (REQ-30); asking for the fix state `at_package` lists them |
| The fixable filter | Never fixable |
| Trend and burndown | Left out |
| Charts over open findings | Left out; the fix state is not offered as a chart value |
| Compliance, remediation, aging, readiness, release and comparison figures | Left out |
| Assignment queues, what each person holds and the digest of unassigned work | Left out |
| The released-tag critical notice and the absent-holder notice | Left out |

A finding at `awaiting_package` is counted where it sits, with no fix to take.

## Limits

| Limit | Detail |
|---|---|
| No source of newer package versions | Nothing records which versions of a package built elsewhere its distributor publishes, so a finding at `awaiting_package` never has a fix to take; its reason is that it waits on its package. A currency pass over a distributor's package index, a third-party apt repository included, would supply one, and is not built |
| No closure on the distributor's record | The component's finding stands until the distributor's record says the installed package is fixed or unaffected. Reading that record from OSV, by the package's own name and version, is not built, so the finding stays open at `awaiting_package` |
| History reads the current fix state | A trend and a burndown read each finding's fix state as it stands now, so a past day counts an occurrence the way the latest run judged it |
| Another product's merge of two issues | A merge an issue takes in another product's run reaches this build's judgment at this build's next run |
| The component's own fixed version is not kept on a judged occurrence | Where the installing package stops carrying the issue, the next run writes the state `awaiting_package`; where the occurrence stops being judged through a package, the next run writes the component's own fixed version from the report |
| A package's own patch is not compared against the component | Whether the distributor patched its copy is the distributor's record's to say, which is the closure not built above |
