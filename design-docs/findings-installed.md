# Installed components

A component an operating system package installed is judged through that
package: which package that is, how its finding and the component's are
counted, the distribution's record that ends the component's, the newer
package that is its fix, and what is not built.

Satisfies REQ-08, REQ-12, REQ-13, REQ-17, REQ-30, REQ-31.

## Contents

- [Packages built elsewhere](#packages-built-elsewhere)
- [The installing package](#the-installing-package)
- [Judgment at an occurrence](#judgment-at-an-occurrence)
- [Newer packages](#newer-packages)
- [Distribution records](#distribution-records)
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

Judged through a package, an occurrence takes one of three fix states.

| Fix state | Where | Meaning |
|---|---|---|
| `at_package` | The run reports the same issue against the installing package, or the issue at the component is `at_package` at another occurrence | The package's finding is the one counted, however it stands: open, patched, cleared or answered |
| `awaiting_package` | Every other occurrence judged through a package, where no newer version of the package is known | No fix to take. It stands until the distribution's record says the version installed is fixed or unaffected (§ Distribution records), or a newer package is known |
| `fixed`, in the newer package | Every other occurrence judged through a package, where the package's own apt repository lists a version newer than the one installed (§ Newer packages) | The fix to take is that version of the package |

`at_package` and `awaiting_package` carry no fixed version, no date one became
available and no deadline, whatever the component's own ecosystem says: the
version a Python index names is not one a Debian system takes. Both are among
the states with no version to take, so neither is fixable, `awaiting_package` counts toward a
backlog's floor (`at_package` is left out of it with the rest of the burndown),
and neither carries a deadline. The judgment closes or dismisses nothing; the
distribution's record closes a finding at `awaiting_package` as a CVE record's
exclusion does, and the closed row stays in the register with the lines.

## Newer packages

A finding waiting on its package has a fix to take where a newer version of
that package than the one installed exists (REQ-31). The newer version is the
upstream-currency pass's answer for the package, read from the package's own
third-party apt repository (`design-docs/remediation-currency.md` § Apt
repositories); a distribution's own package has none.

| Rule | Reason |
|---|---|
| The distribution's record is asked first; a finding it closes takes no newer package | A record saying the version installed is fixed answers more than a version number does |
| The newest version is compared with the version installed by the Debian ordering, and only one further along is a fix | |
| A version installed stating no epoch is read at the newest's | A producer dropping the epoch, `28.0.1-1` for `5:28.0.1-1`, would make every package of an epoch look behind |
| A pair the ordering refuses is no fix | |
| Only a build whose own node states the package's apt repository takes a newer version | The newest version is held on the component every build shares, and one build's statement of where its copy came from is not another's |
| The finding is `fixed`; its fixed version is the package's, `1.7.28-1`, and it names the package to take, `containerd.io` | A fixed version is a version; every surface showing it puts the package before it: "fixed in containerd.io 1.7.28-1" |
| A row over several occurrences names a fixed version and its package only where every occurrence names the same package, or every one names none; otherwise it names no fix. A finding's own screen names one only where every occurrence names the same version of the same package | As a row whose occurrences disagree on the fix state names none: a version of one package beside another's name, or beside the component's own, is a fix nobody offered |
| The package to take is stored on the finding | The installing package is worked out by walking the build's graph (§ Representation) |
| The fix is dated from the run that first saw a newer package, and keeps that date while a newer package stays known, whichever version is newest | The repository dates nothing; dated from the version, a repository publishing faster than the window keeps the deadline from ever arriving |
| A planned upgrade groups by the component's source package, the package to take and its version, and a component's candidates order a package's versions by the Debian ordering, apart from the component's own | The component's own ordering cannot read a Debian version |
| It then has a deadline, counts as fixable and joins the planned upgrades, as any finding with a fixed version does | |
| Once the package installed is the newest its repository lists, the next run writes `awaiting_package` again | Each run judges again |

## Distribution records

A distribution's record of an issue states, per release and source package,
the version a fix arrived in or that the package is not affected. The scanner's
report carries neither, because neither is a match: urllib3 2.3.0 under Debian
13's `python3-urllib3` 2.3.0-3 is matched by PyPI's advisory for CVE-2025-50181,
and Debian's record says 2.3.0-3 is fixed.

| Rule | Reason |
|---|---|
| The record is read from the scanner's offline database, the one its match was made against | It holds each distribution's record whole, fixed and not affected alike; it works with no network (REQ-12); the run already records its version (REQ-13). OSV's copy would be asked per package, naming what a build ships to a public service, and a scan would wait on the network |
| It is opened read-only at the first question naming a distribution release, which is after the scanner has run, and closed when the scan is applied | The scanner brings its database up to date as it runs and replaces it by renaming; a file held open is the old one. A scan asking no record never reads it |
| The database is the scanner's, in the directory its own variable names, else its default under the home directory | The scanner is handed no other variable a default could come from |
| A database that is missing, unreadable or of another schema fails the run where a record is asked of it | Read as holding no records, every finding a record had closed would open again |
| The image's scanner is held to the schema read: `make check-packaging` fails a scanner keeping a database of another schema | A scanner moved to another schema keeps its database in another directory, and every scan asking a record would fail |
| A finding is asked about only where it is still at `awaiting_package` once every occurrence is judged, so never where the issue at the component is `at_package` elsewhere, and only where no patch the build declares and no CVE record already closes it | A patch and a CVE record are asked first; a supplier's statement after |
| The record is asked under every name the run reported the issue by, an alias included, and every advisory the database states is one of them, compared regardless of capitals | A PyPI copy is reported under a GitHub advisory; Debian keeps its record under the CVE, and AlmaLinux under its own advisory, which names the CVE as an alias |
| The package is the installing package's source package, from its identifier's `upstream` qualifier, else what the producer stated, else its own name; its binary name is asked as well | A distribution keeps its record against the source package |
| The version is the source version where the qualifier states one, else the package's own; an RPM's source file name gives its name, version and release | |
| An RPM's versions carry the package's epoch, from its version or the identifier's `epoch` qualifier, where they state none | A source file name never states one, and Red Hat's record writes it: `1:3.0.7-27.el9` read as `3.0.7-27.el9` is before every fix |
| The release is the identifier's `distro` qualifier, read as the database names it | § Release matching |
| Each run asks again, against the graph and the database it reads | A record that changes, or a package version moving back before the fix, opens the finding again on the next scan, as a new row |

### Release matching

| Identifier says | Read as |
|---|---|
| `debian-13` | Release 13 of `debian` |
| `ubuntu-24.04` | Major 24, minor 4: the database writes minor versions without leading zeros |
| `alpine-3.21.2` | Major 3, minor 21 |
| `rocky-9.4` | Release 9.4 of `rhel`, an exact reproduction (§ Exact reproductions) |
| `alma-9.4`, `amazon-2023`, `oracle-9` | `almalinux`, `amzn` and `ol`: the database's names for the same distributions |
| A minor version the database does not keep apart | The release of that major version |
| A code name, a channel such as extended support, a rolling distribution, or no `distro` qualifier | Nothing: no record is read and the finding stands |

### Exact reproductions

A distribution that reproduces another's build exactly is read under the
record of the distribution it reproduces (REQ-31). The scanner's own table of
aliases is not read: it reads every rebuild of Red Hat Enterprise Linux as
Red Hat's.

| Distribution | Record read | Reason |
|---|---|---|
| Rocky Linux | Red Hat Enterprise Linux | A rebuild matching Red Hat's packages bug for bug |

| Absent | Reason |
|---|---|
| AlmaLinux | Compatible with Red Hat's binary interface only; its own advisories are read under its own name |
| CentOS Stream | Built ahead of Red Hat Enterprise Linux, so a fix reaches it on a schedule of its own |
| Any other rebuild the scanner reads as another distribution | Its build is its own |

### Verdict

| The release's entries for the package, under the issue's names | Verdict |
|---|---|
| None | Stands |
| An entry stating the package affected over a range containing the version installed | Stands |
| An entry stating it affected over a range nothing orders, or one holding for some builds of the package only | Stands |
| A module stream's build installed: a version naming `.module` | Stands, whatever the entries say: no record states which stream an installed build is from |
| An entry stating it not affected for some builds of the package only | Read as saying nothing |
| Otherwise, an entry stating a fix at or before the version installed | Closes: unaffected from the fix on |
| Otherwise, an entry stating it not affected over a range containing the version | Closes: unaffected over that range |
| Otherwise | Stands: a range the version falls outside says nothing of the version |

An entry holds for some builds only where it names a module stream, or names a
module build in its range or fix; AlmaLinux's module advisories name no stream.

A range is comparisons joined by commas, all of which hold, in alternatives
joined by `||`, any of which may; an empty range is every version. Versions are
compared by the package type's ordering (`design-docs/remediation-versions.md`).

| Case | Recorded |
|---|---|
| An open finding the record now excludes | Closed unaffected by the run, with the lines |
| First seen excluded | A closed row; no deadline, in no opened count |
| Rescan, record and version unchanged | Nothing |
| The record stops excluding, or the version moves outside what it excludes | Opens again on the next scan, as a new row |

The lines are kept in a CVE record's shape: the entry names the record read,
as the database names its distribution and release, and the package,
`debian-13 python-urllib3`; a Rocky Linux 9.4 package closed on Red Hat's
record reads `rhel-9.4 python-urllib3`. A fix at 2.3.0-3 is the line
unaffected from 2.3.0-3 to `*`; not affected at every version is from `0` to
`*`. The register shows them as it shows a CVE record's.

## Representation

The judgment is stored as the occurrence's fix state, written by the run that
applies the scan.

| Rule | Reason |
|---|---|
| The fix state is the existing column, with two more words | A fix state holds each finding's state as it stands now and is rewritten by every run, which is when the graph and the reports this rule reads change |
| The package to take is a column of its own beside the fixed version, null unless the fix is a newer version of the installing package | A fixed version names one version; reading a package out of it fails for every ecosystem's ordering |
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
| Newer packages from a third-party apt repository alone | A distribution's own package, an RPM or an Alpine package has no newer version recorded, so a finding under one never has a fix to take; its reason is that it waits on its package |
| A newer package reaches a finding at the build's next scan | The upstream-currency pass records it, off unless turned on, and the run applying a scan reads it |
| A planned upgrade to a newer package is keyed on the component | It reads `golang.org/x/net v0.20.0` to `containerd.io 1.7.28-1`, one row per component the package installed rather than one for the package, and declaring it commits on the component's source package |
| A component's candidates across a product's builds are its own versions alone | A finding whose fix is a newer package reads there as one with no version, so that screen offers no upgrade to it; the findings list, the by-component view and planned upgrades name it |
| The record read is the scanner's | A distribution's record the scanner's database does not carry is not read; a distribution's own feed, or OSV's copy of it, is not asked |
| A database replaced between the scan and the read | On a volume replicas share, another replica's scanner can replace the database after this run's scanner read it; the record is then read from the newer one than the run records |
| The scanner's own configuration file is not read | A cache directory set there, not in the scanner's variable, is not the one read |
| An advisory's aliases are read without an index | The database indexes an advisory's own name and not the names it lists as aliases, so each set of an issue's names reads the whole alias table, once per scan |
| A list of affected versions with no fix stated | An entry naming the versions it affects, the version installed not among them, says nothing of it, so the finding stands |
| History reads the current fix state | A trend and a burndown read each finding's fix state as it stands now, so a past day counts an occurrence the way the latest run judged it |
| Another product's merge of two issues | A merge an issue takes in another product's run reaches this build's judgment at this build's next run |
| The component's own fixed version is not kept on a judged occurrence | Where the installing package stops carrying the issue, the next run writes the state `awaiting_package`; where the occurrence stops being judged through a package, the next run writes the component's own fixed version from the report |
