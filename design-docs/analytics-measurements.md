# Analytics measurements

Benchmark runs behind the analytics rules.

## Contents

- [Early grouping](#early-grouping)
- [Planned upgrades page cost](#planned-upgrades-page-cost)
- [Trend beneath a replaced version](#trend-beneath-a-replaced-version)
- [Daily trend](#daily-trend)
- [Burndown and component groups](#burndown-and-component-groups)
- [Export snapshots](#export-snapshots)
- [Counts by identifying name](#counts-by-identifying-name)
- [Many builds](#many-builds)
- [Many small builds](#many-small-builds)
- [Build date axis](#build-date-axis)
- [No-fix floor](#no-fix-floor)
- [Deadline compliance](#deadline-compliance)
- [A twenty-two build estate](#a-twenty-two-build-estate)
- [Many products](#many-products)
- [Charts against v0.15.0](#charts-against-v0150)
- [Values left out](#values-left-out)
- [Names by their start](#names-by-their-start)
- [Lists behind a count](#lists-behind-a-count)
- [The upload a run read](#the-upload-a-run-read)
- [Disclosure dates and fitted pace](#disclosure-dates-and-fitted-pace)
- [Moments from the group index](#moments-from-the-group-index)
- [Closures before the window](#closures-before-the-window)
- [Levels at period ends](#levels-at-period-ends)
- [Licenses of one build](#licenses-of-one-build)

## Early grouping

The rule is in `design-docs/analytics.md` § Computed on demand. Measured on
367,577 open occurrences, PostgreSQL on one CPU, across 1 ms and 100 Mbit:

| Report | Grouped to | Grouped first, against joined first |
|---|---|---|
| Backlog trend | Issue, component, product, opening run, and the moments it opened and closed | Grouped on issue, product and the moments: 15,053 rows sent against 367,577; 0.25 s against 1.58 s |
| What each release holds | Build, issue and component | 0.17 s against 1.38 s |
| Release readiness, what a build holds | Issue and component | 0.09 s against 0.33 s |
| Release over release | Release, issue and component's identifying name | 24 tags, 453,336 open findings: 0.46 to 0.57 s on PostgreSQL and 0.85 to 0.92 s on MySQL 8.4, against 0.24 to 0.28 s and 0.20 to 0.31 s grouped on release and issue; grouping on the component's identifier first measured no faster |
| Aging buckets | Issue and product, then issue, with a flag per bucket | One statement, 0.9 s, against three per bucket taking 2.1 s together, with 133,000 decision occurrences |

## Planned upgrades page cost

One build, 204,000 open findings, 136,000 naming a fixing version, folding to 700
bumps: a real switch image's two-thirds-fixable ratio at its order of open rows.
Grouped in one level, every open row on the fold directly:

| One level | Planned upgrades | The findings list, same rows |
|---|--:|--:|
| SQLite | 1.28 s | 0.19 s |
| PostgreSQL | 1.29 s | 0.43 s |
| MariaDB | 1.49 s | 0.52 s |
| MySQL | 1.56 s | 0.48 s |

The cost is the sort on the fold, a 64-character key, over every open row. The
planned upgrades group in two levels, by integers first and by the fold over the
partial groups; `design-docs/findings-queries.md` § Two-level grouping holds the
form and `design-docs/findings-measurements.md` § Two-level grouping its
measurement. `make measure` takes it over the form in force on every
engine.

## Trend beneath a replaced version

Justifies `design-docs/data-model-graph.md` § Path traversal. The full-size
switch image, every package carrying one issue and the kernel 4,943, in two
histories. One rescan: ten days after the first scan, the kernel and every
hundredth package at a new version, 32 components replaced. A year: 52 weekly
rescans, each moving two hundredths of the packages and every fourth the
kernel, 3,037 components replaced. A move fixes the issue on every second
package it moves and half of what is left on the kernel. Twelve weekly steps,
each figure the median of five reads after a warm one, each engine run alone.
"Small package" is a package a rescan moved that pulls in nothing, its issue
carried.

### One rescan

| Read, before and after | SQLite | PostgreSQL | MySQL 8.4 | MariaDB |
|---|--:|--:|--:|--:|
| Trend beneath the kernel | 109 ms, 513 ms | 115 ms, 165 ms | 215 ms, 939 ms | 116 ms, 501 ms |
| The same rows asked for by the kernel's name, no walk | 400 ms | 229 ms | 625 ms | 403 ms |
| Trend beneath a parent of 4,867 children | 173 ms, 637 ms | 156 ms, 263 ms | 408 ms, 1,219 ms | 213 ms, 605 ms |
| Trend beneath the root | 190 ms, 660 ms | 152 ms, 263 ms | 407 ms, 1,122 ms | 236 ms, 567 ms |
| Trend beneath a small package | 0.5 ms, 7.8 ms | 108 ms, 118 ms | 0.6 ms, 11 ms | 0.8 ms, 11 ms |
| List beneath the kernel, first page | 105 ms, 111 ms | 109 ms, 124 ms | 383 ms, 455 ms | 254 ms, 288 ms |
| List beneath the parent | 161 ms, 173 ms | 106 ms, 118 ms | 323 ms, 275 ms | 225 ms, 214 ms |
| List beneath the root | 190 ms, 206 ms | 116 ms, 137 ms | 246 ms, 295 ms | 259 ms, 236 ms |
| List beneath a small package | 3.3 ms, 10 ms | 49 ms, 58 ms | 2.7 ms, 12 ms | 3.6 ms, 12 ms |
| The tree's step around the kernel | 162 ms, 168 ms | 93 ms, 103 ms | 191 ms, 221 ms | 83 ms, 89 ms |
| Reading the replaced components and their live namesakes | 7.7 ms | 7.9 ms | 11 ms | 8.9 ms |

### A year of weekly rescans

| Read, before and after | SQLite | PostgreSQL | MySQL 8.4 | MariaDB |
|---|--:|--:|--:|--:|
| Trend beneath the kernel | 0.7 ms, 20 ms | 11 ms, 42 ms | 0.7 ms, 19 ms | 0.6 ms, 15 ms |
| The same rows asked for by the kernel's name, no walk | 77 ms | 42 ms | 37 ms | 32 ms |
| Trend beneath a parent of 4,867 children | 39 ms, 81 ms | 27 ms, 76 ms | 47 ms, 83 ms | 31 ms, 75 ms |
| Trend beneath the root | 53 ms, 107 ms | 34 ms, 131 ms | 55 ms, 77 ms | 41 ms, 84 ms |
| Trend beneath a small package | 0.6 ms, 19 ms | 12 ms, 34 ms | 0.6 ms, 18 ms | 0.6 ms, 15 ms |
| List beneath the kernel, first page | 5.4 ms, 27 ms | 21 ms, 44 ms | 3.4 ms, 21 ms | 4.2 ms, 17 ms |
| List beneath the parent | 52 ms, 81 ms | 53 ms, 88 ms | 70 ms, 95 ms | 48 ms, 75 ms |
| List beneath the root | 73 ms, 109 ms | 62 ms, 96 ms | 82 ms, 119 ms | 63 ms, 103 ms |
| List beneath a small package | 3.8 ms, 24 ms | 21 ms, 42 ms | 2.6 ms, 19 ms | 2.8 ms, 17 ms |
| The tree's step around the kernel | 41 ms, 60 ms | 41 ms, 57 ms | 35 ms, 55 ms | 22 ms, 39 ms |
| Reading the replaced components and their live namesakes, two reads | 14 ms | 11 ms | 14 ms | 12 ms |
| The same joined by name in one statement | 14 ms | 12 ms | 18 ms | 14 ms |

### Forms of the membership test

Findings beneath, counted, with the replaced components beneath named in each
form. The form in force unites them with the walk's answer in a derived table.

| Form, a year of rescans | SQLite | PostgreSQL | MySQL 8.4 | MariaDB |
|---|--:|--:|--:|--:|
| United with the walk, beneath a small package | 0.5 ms | 18 ms | 0.3 ms | 0.2 ms |
| Two membership tests joined by OR, the same | 0.5 ms | 26 ms | 43 ms | 66 ms |
| Named in the walk's last step, the same | 0.1 ms | 17 ms | 1.7 ms | 1.8 ms |
| United with the walk, beneath the root | 57 ms | 50 ms | 68 ms | 75 ms |
| Named as a second start of the walk, the same | 62 ms | 174 ms | 63 ms | 75 ms |
| Two membership tests joined by OR, the same | 89 ms | 46 ms | 64 ms | 87 ms |

| Reading | Detail |
|---|---|
| The before figures are the wrong answer | One rescan: 0 open the week before the bump against 4,943, and none of the 2,472 it fixed resolved. A year: beneath the kernel 0 open eleven weeks back against 5 |
| The added cost beneath a large subtree is the rows | One rescan, the trend reads the replaced kernel's 4,943 issues beside the live one's 2,471; asking for the same rows by name costs 625 ms on MySQL 8.4 |
| The added cost beneath a small package is once per read | Reading the replaced components, walking for which sit beneath, and asking which hold a row the read keeps: 11 ms to 19 ms on every engine, against a statement under 1 ms |
| Two membership tests joined by OR | MySQL and MariaDB never make it a semi-join, and read every finding of the build: 43 ms and 66 ms beneath a small package |
| Replaced components named in the walk's last step | The count beneath a small package took 1.7 ms, the trend beneath it 127 ms on MySQL 8.4 and 118 ms on MariaDB |
| Replaced components named as a second start of the walk | The trend beneath the kernel took 1,161 ms on MySQL 8.4 after one rescan, and the list beneath the root 2,209 ms on PostgreSQL after a year |
| Replaced components named whatever rows they hold | MariaDB read each replaced kernel's findings on the index of the component alone, every closed row with it: the list beneath the kernel took 374 ms after a year, against 17 ms naming only those holding an open row |
| Replaced components joined to the live ones by name in one statement | 18 ms against 14 ms on MySQL 8.4 with one build; the join probes every component of a name in the deployment, so it grows with every build sharing it |

| Caveat | Detail |
|---|---|
| One build | Nothing else in the deployment shares a name |
| Each run settles its own statistics | A plan can differ between runs: MySQL 8.4 read the kernel's name in 469 ms on one run and 37 ms on another |

## Daily trend

Justifies `design-docs/analytics.md` § The period a report covers.
`design-docs/analytics-program.md` § Steps and windows holds the steps. The backlog's cost is the
rows it reads, open at the window's start or moving in it, and the identity
reads beside them: which builds' first scans opened them and which issues were
present before the window. The number of steps is arithmetic over rows already
read. Each figure is the median of five reads after a warm one, each engine run
alone.

### The full-size image

The two histories of § Trend beneath a replaced version, the whole product's
trend.

| Window, one rescan | SQLite | PostgreSQL | MySQL 8.4 | MariaDB |
|---|--:|--:|--:|--:|
| 12 weeks | 629 ms | 288 ms | 660 ms | 377 ms |
| 104 weeks | 650 ms | 286 ms | 620 ms | 380 ms |
| 30 days | 640 ms | 285 ms | 625 ms | 413 ms |
| 365 days | 638 ms | 275 ms | 600 ms | 497 ms |
| 730 days | 640 ms | 291 ms | 715 ms | 469 ms |

| Window, a year of weekly rescans | SQLite | PostgreSQL | MySQL 8.4 | MariaDB |
|---|--:|--:|--:|--:|
| 12 weeks | 61 ms | 35 ms | 74 ms | 64 ms |
| 104 weeks | 1,352 ms | 397 ms | 1,041 ms | 696 ms |
| 30 days | 50 ms | 33 ms | 45 ms | 36 ms |
| 365 days | 1,258 ms | 366 ms | 916 ms | 694 ms |
| 730 days | 1,211 ms | 448 ms | 1,031 ms | 823 ms |

### Identity against the counts it replaced

Twelve weekly steps, the same history read by the trend that counted rows
opening and closing and by the one counting issues at components by identity.

| Read, rows counted, then by identity | SQLite | PostgreSQL | MySQL 8.4 | MariaDB |
|---|--:|--:|--:|--:|
| One rescan, beneath the root | 902 ms, 1,449 ms | 333 ms, 405 ms | 1,733 ms, 1,797 ms | 766 ms, 729 ms |
| One rescan, beneath the kernel | 684 ms, 689 ms | 195 ms, 244 ms | 1,132 ms, 1,214 ms | 879 ms, 642 ms |
| A year, beneath the root | 139 ms, 143 ms | 127 ms, 142 ms | 111 ms, 151 ms | 118 ms, 162 ms |
| A year, the kernel by its name | 93 ms, 151 ms | 28 ms, 45 ms | 60 ms, 722 ms | 67 ms, 471 ms |

### A year of nightly scans

700 components under 34 consumers, 260 issues, 148,614 findings after 365
nights, read by somebody holding public and private reading. Each figure is
one read after a warm one.

| Window | SQLite | PostgreSQL | MySQL 8.4 | MariaDB |
|---|--:|--:|--:|--:|
| 12 weeks | 309 ms | 97 ms | 163 ms | 116 ms |
| 52 weeks | 251 ms | 97 ms | 252 ms | 113 ms |
| 104 weeks | 326 ms | 98 ms | 236 ms | 185 ms |
| 30 days | 290 ms | 95 ms | 163 ms | 117 ms |
| 365 days | 256 ms | 96 ms | 183 ms | 122 ms |
| 730 days | 246 ms | 109 ms | 207 ms | 169 ms |

### Nightly removals

The full-size image, 60, 180 or 365 nightly uploads after the first scan, each
dropping one leaf package in 30 and restoring the previous night's, so every
night both removes and returns. A return is judged against the upload that
removed it.

| Window, 60 nights | SQLite | PostgreSQL | MySQL 8.4 | MariaDB |
|---|--:|--:|--:|--:|
| 7 days | 136 ms | 101 ms | 241 ms | 123 ms |
| 30 days | 299 ms | 249 ms | 379 ms | 249 ms |
| 365 days | 408 ms | 412 ms | 623 ms | 332 ms |

| Nights, then window | SQLite | PostgreSQL | MySQL 8.4 | MariaDB |
|---|--:|--:|--:|--:|
| 60, 30 days | 299 ms | 249 ms | 379 ms | 249 ms |
| 180, 30 days | 432 ms | 236 ms | | |
| 365, 30 days | 627 ms | 325 ms | 582 ms | 730 ms |
| 60, 365 days, 13,129 returns | 408 ms | 412 ms | 623 ms | 332 ms |
| 180, 365 days, 39,833 returns | 1,112 ms | 705 ms | | |
| 365, 365 days, 81,004 returns | 2,152 ms | 1,404 ms | 1,879 ms | 2,001 ms |

| Read on SQLite | 7 days | 30 days | 365 days |
|---|--:|--:|--:|
| Every removing upload the build ever received worked out | 731 ms | 2,473 ms | 2,636 ms |
| Only the uploads deciding a return, each build's in one comparison | 136 ms | 299 ms | 408 ms |
| No upload worked out | 86 ms | 143 ms | 188 ms |

| Reading | Detail |
|---|---|
| A window costs what it reaches, never its steps | 30 days against 12 weeks, and 730 days against 104 weeks, are within the noise on every engine |
| A long window over a moving history is the closed rows | A year of weekly rescans, 30 days read 62 movements in 33 ms on PostgreSQL and 365 days read 6,402 in 366 ms |
| The first scan is a baseline | One rescan, 11,751 issues the first scan brought in, which the row counts drew as 11,673 opened |
| The build grouped on doubles a product's trend on SQLite | 1,230 ms against 629 ms after one rescan, so it is read off the group, which the opening run decides |
| Present before costs most on SQLite | Beneath the root after one rescan, 11,751 issues entering in the window are asked about in batches: 547 ms more on SQLite, 72 ms more on PostgreSQL |
| Present before by a name costs most on MySQL and MariaDB | A year of rescans, the kernel by its name: 722 ms against 60 ms on MySQL 8.4, 471 ms against 67 ms on MariaDB, and 45 ms on PostgreSQL |
| Working out a sharp upload costs the uploads a return reverses | Nightly removals, 30 days: 299 ms on SQLite, against 2,473 ms working out every removing upload and 143 ms working out none |
| A build that removes nightly costs more as it ages | Every past closure of a returning component is read: 30 days on SQLite take 299, 432 and 627 ms after 60, 180 and 365 nights; a 365-day window also holds six times the returns |

| Caveat | Detail |
|---|---|
| One build | Nothing else in the deployment shares a name or a first scan |
| One issue per package | The issue and the issue at a component count alike here, so the counts above hold for either unit |
| Every engine was read keyed by issue and component | The key added a group column and a join to the component; the SQLite and PostgreSQL columns of the first three tables were read before sharp uploads were worked out only for returns, which changes nothing in histories that remove no component |
| Each engine ran alone | Other test runs on the machine were waited out first |
| Nightly removals at 180 nights were read on SQLite and PostgreSQL only | The blank cells were not measured |

## Burndown and component groups

Justifies `design-docs/analytics-program.md` § Burndown and
`design-docs/findings-queries.md` § Component groups. The full-size image with
thirteen weeks of history: a first scan of one issue per package and the
kernel's 4,942, and twelve weekly rescans. Each rescan takes a hundredth of the
packages' issues away, half of them by moving the package to a new version,
which fixes them and replaces the component; the sixth takes a third of the
kernel's, and the last brings a few back. 50 dismissals are agreed four weeks
back. Thirty source repositories are hung in pulled in by nothing, each over
one of the root's 30 children, beside the 15 the image names. Each figure is
the median of five reads after a warm one, each engine run alone.

| Burndown, from the first scan | SQLite | PostgreSQL | MySQL 8.4 | MariaDB |
|---|--:|--:|--:|--:|
| The product | 1,086 ms | 397 ms | 1,031 ms | 511 ms |
| The product, high and worse | 1,064 ms | 282 ms | 764 ms | 397 ms |
| The kernel by its name | 861 ms | 473 ms | 1,799 ms | 1,265 ms |
| `pkg:deb/` as a prefix | 1,240 ms | 414 ms | 930 ms | 516 ms |
| Beneath the root | 1,970 ms | 832 ms | 1,358 ms | 730 ms |
| Beneath the kernel | 863 ms | 530 ms | 1,098 ms | 584 ms |

| Component groups | SQLite | PostgreSQL | MySQL 8.4 | MariaDB |
|---|--:|--:|--:|--:|
| By repository, 45 rows | 647 ms | 361 ms | 651 ms | 473 ms |
| By ecosystem, 9 rows | 542 ms | 275 ms | 490 ms | 401 ms |
| The 758 deb packages | 462 ms | 178 ms | 399 ms | 401 ms |

| Reading | Detail |
|---|---|
| A burndown costs what the trend's identity reads cost, plus the dismissals and the replaced components | 9,227 issues at components left over 92 days, 402 of them fixed, in 397 ms on PostgreSQL |
| A prefix costs a read of the whole selection | It is tested on the rows read, so `pkg:deb/` reads every row: 1,240 ms against 1,086 for the product on SQLite |
| Beneath the root is the dearest read on SQLite and PostgreSQL | The walk added to the product's read: 1,970 ms and 832 ms |
| The kernel by its name is the dearest read on MySQL and MariaDB | 1,799 ms and 1,265 ms: its 3,295 issues at one component are read through the name |
| A repository row costs its walk | 45 repositories reaching the whole image in 361 ms on PostgreSQL |
| Reading a consumer-keyed dismissal against the build's edges costs a tenth more | The product's burndown, its 50 dismissals agreed four weeks back, in 243 ms on PostgreSQL against 219 ms matched on the finding's consumer alone, and beneath the root 644 ms against 588; SQLite unchanged within noise, 438 ms against 416 |

A repository shipped at several commits is read from every one of them. The
widest in the image is `pkg:github/sonic-net/saibcm-modules`, two commits above
the kernel; every fifth hung repository also ships at a second commit. Read in a
second run, both forms side by side:

| Beneath `saibcm-modules` | SQLite | PostgreSQL |
|---|--:|--:|
| Burndown, from both commits | 1,066 ms | 654 ms |
| Burndown, from the first commit | 1,601 ms | 637 ms |
| The list's total, from both commits | 280 ms | 176 ms |
| The list's total, from the first commit | 367 ms | 195 ms |

| Reading | Detail |
|---|---|
| A second start costs nothing measurable | The starts are one walk's seeds, and both commits reach the same 3,295 issues |
| The second run is slower across the board on SQLite | Its product burndown read 1,515 ms against 1,086 in the first; the machine was shared, so the forms are compared within the run |

The findings list's package filter, one page and its total, in a third run:

| The list of | Rows | SQLite | PostgreSQL |
|---|--:|--:|--:|
| The kernel's package | 3,295 | 215 ms | 75 ms |
| `pkg:deb/` | 3,959 | 229 ms | 75 ms |
| `pkg:generic/`, 3,872 components chosen | 3,423 | 70 ms | 82 ms |

| Reading | Detail |
|---|---|
| On SQLite and PostgreSQL a whole type costs about what one package costs | The chosen set is read once and held to by the occurrences' component |
| On MySQL and MariaDB a whole type costs about twice one package | The type is matched on the lowercased identifier, which no index answers: at 52 weekly rescans `pkg:deb/` reads a page in 888 ms against 479 for the kernel's package on MySQL 8.4, and 297 against 165 on MariaDB |

| Caveat | Detail |
|---|---|
| One build | The image's repositories reach every top-level component, the widest walk a repository row takes |
| Thirteen weeks | § Fifty-two weekly rescans has a year's figures on MySQL 8.4 and MariaDB; SQLite and PostgreSQL were not read at a year |
| Seeding took 6 minutes on SQLite and 16 to 39 on the servers | The history is built by applying each scan in turn |

### Fifty-two weekly rescans

The same image at 52 weekly rescans, read on MySQL 8.4 and MariaDB in the
review of this work, each engine run alone.

| Read | MySQL 8.4 | MariaDB |
|---|--:|--:|
| Burndown, the product | 2,691 ms | |
| Burndown, the kernel by its name | 4,439 ms | |
| Burndown, beneath the root | 3,869 ms | |
| The three reads above | 2.7 to 4.4 s | 3.8 to 4.8 s |

| Beneath, on MySQL 8.4 | Seeds of what nothing pulls in | Without them |
|---|--:|--:|
| Burndown beneath a leaf package | 1,034 ms | 22 ms |
| Trend beneath a leaf package | 290 ms | 19 ms |
| List beneath a leaf package | 217 ms | 20 ms |
| Burndown from a repository's two commits | 1,064 ms | 183 ms |

| Reading | Detail |
|---|---|
| A year of history costs the burndown its reads over the closed rows | The product alone takes 2.7 s on MySQL 8.4, so the time is outside the dismissals and the replaced components |
| A day 0 left empty pays the whole history | It is the first scan, so a year-old product reads a year each time the page opens |
| A walk from below the root is written without the seeds of what nothing pulls in | The planner prices them at every node of the build (`design-docs/data-model-graph.md` § Path traversal) |

## Export snapshots

One read-only REPEATABLE READ transaction held ten minutes on MySQL 8 and
MariaDB at CI's versions, beside a writer committing 100 transactions a
second, each updating 10 random rows of 10,000 and inserting 10. Other test
runs shared the servers.

| Elapsed | Writes | MySQL history list | MySQL scan in the snapshot | MariaDB history list | MariaDB scan in the snapshot |
|---|---|---|---|---|---|
| 0 s | 0 | 152 | | 59 | |
| 60 s | 5,963 | 30,226 | 53 ms | 34,113 | 47 ms |
| 180 s | 17,897 | 43,784 | 99 ms | 49,079 | 76 ms |
| 300 s | 29,925 | 55,824 | 193 ms | 61,118 | 141 ms |
| 452 s | 44,947 | 106,056 | 940 ms | 114,566 | 426 ms |
| 607 s | 60,406 | 139,646 | 688 ms | 154,061 | 527 ms |
| 10 s after it ended | | 323 | | 0 | |

| Finding | Detail |
|---|---|
| The history list grows by about one entry per write transaction committed anywhere on the server | The step after 360 s coincides with other test runs on the servers |
| It clears within ten seconds of the snapshot ending | |
| Without a snapshot it stays under 300 | The same writer for three minutes: at most 265 on MySQL and 271 on MariaDB |
| A read inside the snapshot slows as rows it reads gain versions | A scan of the 10,000 updated rows went from 25 ms to about 0.7 to 0.9 s on MySQL, 14 ms to about 0.5 s on MariaDB |
| On PostgreSQL vacuum keeps every row version that died while the snapshot was open, until it ends | Vacuum removes nothing the oldest open snapshot can still see; not measured here |

A product's findings file read as the export reads it, 200 groups a page,
by `TestMeasureAFindingsFileReadInOneSnapshot`: 12,000 issue-at-component
groups over two builds of 34 consumers, above the 7,374 a real switch image
carried. One engine at a time, no writer beside it, each read after an
unmeasured read of every page, so neither measured read meets a cold cache.
PostgreSQL ran on CI's image and settings with a 4 GB data directory, since the
file's seed does not fit beside other tests in the shared server's 1 GB.

| Engine | In one snapshot | One statement a page | Slowest page in the snapshot |
|---|---|---|---|
| SQLite | 14.4 s | 14.6 s | 372 ms |
| PostgreSQL 16 | 13.3 s | 12.7 s | 328 ms |
| MySQL 8.4 | 41.9 s | 42.2 s | 1.00 s |
| MariaDB 11.4 | 37.0 s | 37.0 s | 913 ms |

The slowest engine reads the file in under a tenth of the ten-minute ceiling.

## Counts by identifying name

Justifies the stored identifying name in `design-docs/data-model-components.md`
§ The identifying name. Five reads after a warm one, PostgreSQL 16 and MySQL 8.4
on throwaway servers on the shared development machine, one engine at a time.
Each column times one way of counting: by the folded name in the statement,
with every pair sent to be folded in Go, and by the stored identifying name.
`TestMeasureAPageOfTheDecisionRecord` reads the decision record all three ways.

| Read | Data | Counted by the folded name | Pairs folded in Go | Counted by the stored identifying name |
|---|---|---|---|---|
| Release chart | 24 tags of the full-size image, every package under the root once with one issue and the kernel 4,942, a twenty-fourth of the packages moved each tag and the kernel renamed every fourth: 282,000 open findings, each one pair | 0.32 to 0.38 s on PostgreSQL, 1.23 to 1.26 s on MySQL | 1.25 to 1.30 s and 3.75 to 4.00 s | 0.25 to 0.27 s and 1.28 to 1.45 s |
| Decision record, a page of 200 | 200 promises, each on one package at a new version on each of 24 release lines, three issues under four containers: 57,600 findings, 43,800 decision occurrences | 0.53 to 1.53 s on PostgreSQL, 2.75 to 3.03 s on MySQL, over three runs | 1.25 to 1.30 s and 2.73 to 2.88 s, one run | 0.76 to 0.93 s and 1.60 to 3.24 s, over three runs |

| Reading | Detail |
|---|---|
| Folding in Go scales with every tag's open findings | Each issue at a component is sent to be folded |
| The release chart row times the release trend's own statement, which the chart query replaced | That statement grouped by release, issue and stored identifying name, as the query does |
| The chart query reads the same fixture in 0.34 to 0.40 s on PostgreSQL and 0.78 to 0.82 s on SQLite | `TestMeasureTheReleaseChartOverAReleaseLine` reads it by release and severity, newest first, grouped first by product, issue and stored identifying name (`design-docs/analytics-queries.md` § The catalog) |
| The decision record's spread between runs of the same code exceeds any difference between the three | |

## Many builds

Justifies `design-docs/analytics.md` § Computed on demand, the rule grouping
occurrences in chunks of builds. A deployment of 15 builds of one product, each the
full-size switch image from one of its two vendors, scanned once and then
three nights each moving 40 packages: 3,678,051 findings, 3,594,873 open.
PostgreSQL 16, warm, every read of the trend's moments over a 30-day window.

| Read | Rows grouped | Time |
|---|--:|--:|
| Every build at once, as one grouping | 3,594,873 | 2.8 to 3.1 s |
| Every build at once, with the index | 3,594,873 | 1.36 to 1.40 s |
| Each build on its own, joined once | 3,594,873 | 1.5 s |
| Each build on its own, joined once, with the index | 3,594,873 | 0.40 to 0.46 s; 0.92 s with no parallel workers |

The index is the group index holding the run that opened a finding, last; it
is 66 MB beside a 1,327 MB table.

| Reading | Detail |
|---|---|
| Grouping every build at once sorts on disk | 198,198 moments from 3.6 million rows: a 232 MB external sort, 2.3 s of the 5.0 s a cold read took, after 2.1 s reading the table |
| One build fits in memory | 13,204 moments from 364,493 rows of one build: an in-memory hash of 2.3 MB, 155 ms |
| The index is read alone | Every column grouped on and filtered by is in it, so no table row is fetched |
| A deployment's builds cost in proportion | The moments are one build's each; a read with no selection costs every build's |
| The work nobody holds sorted 573 MB on disk | Every open occurrence grouped by piece of work at once: 5.19 s for the request. In chunks, dependency findings from the index alone: 1.27 s |
| The overview spilled 147 MB | Every open occurrence joined to the decided ones and grouped at once: 2.56 s for the request. In chunks, decided occurrences apart: 1.07 s |
| Each build of a real image is a chunk of its own | One holds about 240,000 open findings, past the 100,000 a chunk takes before the next starts |
| Counting a chunk's builds apart sorts each group | A count of distinct builds per piece of work took the work nobody holds from 1.27 s to 1.96 s; a chunk groups each of its builds apart instead, and the builds are counted across chunks |
| Which builds hold a row costs one count | 3.6 million open findings counted per build from an index in 85 ms |
| What each upload changed read every finding it opened from the table | Telling a check's match apart from a record taken back reads why a finding closed. The page holding a build's first upload, which opened 379,136 findings: 0.43 s, and 0.11 s served with that column in the run indexes |
| A second index leading with the build changes other plans | SQLite reached decided occurrences through an index ordered for the trend's grouping rather than by their identity, so the run is added to the group index |

Each request, served, median of three, warm:

| Request | One grouping over every build | In chunks |
|---|--:|--:|
| Trend, every build | 2.04 s | 1.49 s |
| Trend, one build | 0.46 s | 0.10 s |
| Burndown, every build | 2.60 s | 1.84 s |
| Burndown, one build | 0.46 s | 0.12 s |
| Work nobody holds | 5.19 s | 1.27 s |
| Product overview | 2.56 s | 1.07 s |
| Remediation | 1.41 s | 1.12 s |
| Uploads of one build, page holding its first | 0.43 s | 0.11 s |
| Components of the product, first page | 1.03 s | 0.79 s |
| Planned upgrades | 2.30 s | 1.92 s |

Two reads repeated within a minute differ by up to a tenth.

The deployment it models measured 8 to 10 s for the trend and the burndown over
all 15 builds, 2.3 to 3.5 s over one, and 0.2 s over one component.

## Many small builds

Justifies `design-docs/analytics.md` § Computed on demand, the bound on what a
chunk holds and the builds left out. One product of 200 and of 1,000 builds,
each 24 packages carrying one issue apiece, scanned once: 4,800 and 24,000 open
findings, the findings of one build in ten held by the reader. PostgreSQL 16,
MySQL 8.4 and MariaDB 11.4, median of five reads, main and the chunked reads
measured in one session (`make measure`, `TestMeasureReadsAcrossManySmallBuilds`).

| Read | Engine | 200 builds, one grouping | 200 builds, in chunks | 1,000 builds, one grouping | 1,000 builds, in chunks |
|---|---|--:|--:|--:|--:|
| Trend over 30 days | PostgreSQL | 23 ms | 36 ms | 95 ms | 101 ms |
| Trend over 30 days | MySQL | 18 ms | 29 ms | 91 ms | 114 ms |
| Trend over 30 days | MariaDB | 20 ms | 21 ms | 95 ms | 95 ms |
| Burndown | PostgreSQL | 36 ms | 37 ms | 111 ms | 132 ms |
| Burndown | MySQL | 21 ms | 28 ms | 100 ms | 120 ms |
| Burndown | MariaDB | 22 ms | 27 ms | 94 ms | 96 ms |
| Work nobody holds | PostgreSQL | 16 ms | 17 ms | 62 ms | 50 ms |
| Work nobody holds | MySQL | 18 ms | 20 ms | 63 ms | 74 ms |
| Work nobody holds | MariaDB | 12 ms | 18 ms | 61 ms | 57 ms |
| Work somebody holds | PostgreSQL | 7 ms | 10 ms | 12 ms | 19 ms |
| Work somebody holds | MySQL | 4 ms | 6 ms | 9 ms | 26 ms |
| Work somebody holds | MariaDB | 3 ms | 6 ms | 7 ms | 25 ms |
| Product overview | PostgreSQL | 15 ms | 20 ms | 45 ms | 62 ms |
| Product overview | MySQL | 10 ms | 20 ms | 62 ms | 77 ms |
| Product overview | MariaDB | 12 ms | 12 ms | 54 ms | 58 ms |
| Remediation | PostgreSQL | 14 ms | 23 ms | 29 ms | 44 ms |
| Remediation | MySQL | 8 ms | 15 ms | 41 ms | 65 ms |
| Remediation | MariaDB | 9 ms | 12 ms | 36 ms | 44 ms |

| Reading | Detail |
|---|---|
| Chunked reads cost a small deployment a statement | The count of what each build holds runs before the grouping: at 1,000 builds of 24 findings a read is up to 25 ms slower than one grouping, most on MySQL, and the work nobody holds is as fast or faster |
| A branch per build costs in builds | One branch per build, 24 findings each: the work nobody holds 550 ms against 12 ms at 200 builds, and at 1,000 PostgreSQL refused it for want of shared memory; the trend 1.06 s against 87 ms, 451 ms of it planning |
| Every build is one chunk | 24,000 findings are under the 100,000 a chunk holds, so the read is one grouping, as before chunking |
| The count names at most 200 builds a statement | Past 200 values in a list MySQL 8.4 reads the list value by value rather than as ranges. Counting 1,000 builds' open findings: MySQL 40 ms at 500 a statement, 10 ms at 200, 16 ms at 150; PostgreSQL 5 ms, 6 ms and 7 ms; MariaDB 7 ms, 8 ms and 16 ms |
| The count reads table rows where the condition is not in the index picked | For the work nobody holds, PostgreSQL scanned the table at 500 builds a statement, and at 200 read the index of open findings by build and took each holder from the table |

## Build date axis

Justifies `design-docs/analytics-program.md` § Build date axis, the read from
the earliest moment any build is read at. Median of five reads, one engine at a
time (`make measure`).

One build of the full-size image, 6,843 packages each carrying one issue and
the kernel 3,000, uploaded and scanned nightly for 50 nights, each upload
dropping one leaf package in thirty and restoring the night before's: 453,726
findings, read at its product (`TestMeasureABuildTrendOverNightlyUploads`).

| Engine | 2 points | 12 points | 50 points |
|---|--:|--:|--:|
| SQLite | 243 ms | 435 ms | 748 ms |
| PostgreSQL 16 | 205 ms | 308 ms | 424 ms |
| MySQL 8.4 | 372 ms | 619 ms | 1.03 s |
| MariaDB 11.4 | 148 ms | 323 ms | 469 ms |

200 builds of 24 packages, each uploaded in September and again in November
with half its issues fixed: 4,800 findings, read across every product
(`TestMeasureATrendByBuildDateOverManySmallBuilds`).

| Engine | 2 points |
|---|--:|
| SQLite | 35 ms |
| PostgreSQL 16 | 21 ms |
| MySQL 8.4 | 21 ms |
| MariaDB 11.4 | 24 ms |

| Reading | Detail |
|---|---|
| 453,726 rows are one night's 153,889, each night's drop, and the kernel twice | Each night opens and closes about 600 findings. The kernel is a leaf, so the drop takes it out on nights 10 and 40: its 135,575 findings close as removed and open again as new rows the night after, the shape of a broken upload |
| Cost follows the oldest point plotted | Each point adds the findings opened since the one before; twelve points, the default, read in under two thirds of a second on every engine |
| Many builds cost their findings, not their count | 200 builds read in their two uploads apiece in at most 35 ms; uploads and scans are read in chunks of builds |
| Two full images per build cost what the calendar trend costs | The demo's SQLite, September and November SONiC images per build, served: every product 3.35 s against 3.09 s for the 30-day calendar trend, broadcom alone 2.31 s; September broadcom's scan opened 373,331 findings |

## No-fix floor

Justifies `design-docs/analytics-program.md` § No fix and
`design-docs/analytics.md` § Computed on demand, the burndown's read of the
fix columns. The image and history of § Burndown and component groups, read
once without the fix columns and once with them, in one run. Each figure is the
median of five reads after a warm one.

| Burndown, from the first scan | SQLite without | SQLite with |
|---|--:|--:|
| The product | 610 ms | 785 ms |
| The product, high and worse | 511 ms | 744 ms |
| The kernel by its name | 684 ms | 726 ms |
| `pkg:deb/` as a prefix | 740 ms | 908 ms |
| Beneath the root | 1,971 ms | 1,945 ms |
| Beneath the kernel | 739 ms | 879 ms |

| Reading | Detail |
|---|---|
| The fix columns, read from the table, cost the burndown a read of each finding | 610 ms against 785 for the product; the group index holds both, so the moments are read from it alone (§ A twenty-two build estate) |
| Beneath the root the walk hides the cost | The walk dominates: 1,971 ms against 1,945, within noise |
| Read from the table, beneath a leaf package PostgreSQL loses the index-only plan | The moments statement turns to a sequential scan, 71 ms against 181, and the burndown about 245 ms against 297, on a loaded host |
| The trend keeps the index-only read | It reads no fix column |

| Caveat | Detail |
|---|---|
| SQLite alone, on a loaded shared machine | The PostgreSQL test server's 1 GB data volume filled while seeding the history, and other runs held the machine throughout |
| One build | § Many builds has what a deployment of 15 builds costs without the fix columns |

## Deadline compliance

Justifies `design-docs/analytics-program.md` § Deadline compliance, the
grouping before the rating, the closed rows read and the deferrals counted
apart, and the deadline in the group index (`design-docs/analytics.md`
§ Computed on demand). `make measure` runs `TestMeasureComplianceOverHistory`;
§ Large shape is that test with its constants raised.

### Large shape

PostgreSQL 17 on a disk-backed volume, 1 GB of shared buffers, `work_mem`
4 MB, no JIT. One product of 22 builds; 715 packages of the full-size image,
each with four open issues and 34 generations of two closed issues behind
them, every piece of work at seven occurrences a build. 7,927,920 findings,
440,440 open, 51,480 pieces of work. The table is 1,914 MB; the group index is
212 MB, and 382 MB holding the deadline. Each figure is the median of five
reads after a warm one; before, of three.

| Read | Time | Buffers touched |
|---|--:|--:|
| Before | 17.9 s | 3,553,764, and 1 GB sorted on disk |
| Grouped first, the v0.15.0 group index | 941 ms | 263,188, the whole table |
| Grouped first, the group index holding the deadline | 726 ms | 66,445, the index alone |

Grouped first on the v0.15.0 group index, every row is still read from the
table; holding the deadline, the index alone answers, a quarter of the
buffers. Through the store, with the deadline in the group index, the
lifetime read took 789 ms and the last 90 days 518 ms.

### A long history

`TestMeasureComplianceOverHistory` as written: one product of 22 builds, every
build a variant of one branch holding the same open work: 1,000 packages of
the full-size image, two issues open at each, and fifteen generations of two
issues each closed behind them, a third of those late and one generation in
five with no deadline; 100 open occurrences under a standing deferral. 704,000
findings, 44,000 open. Engines at CI's versions, each on a memory-backed
volume, so no read waits on a disk. Each figure is the median of five reads
after a warm one.

| Engine | Before, lifetime | Before, 90 days | Grouped first, lifetime | Grouped first, 90 days | With the index, lifetime | With the index, 90 days |
|---|--:|--:|--:|--:|--:|--:|
| PostgreSQL 16 | 1,628 ms | 1,598 ms | 348 ms | 253 ms | 324 ms | 305 ms |
| MySQL 8.4 | 4,199 ms | 3,957 ms | 526 ms | 371 ms | 433 ms | 149 ms |
| MariaDB 11.4 | 1,958 ms | 2,115 ms | 437 ms | 287 ms | 419 ms | 146 ms |
| SQLite | 1,783 ms | 1,778 ms | 958 ms | 303 ms | 727 ms | 829 ms |

Every read answered the same figures before and after, on every engine.

| Reading | Detail |
|---|---|
| Grouping first takes out the sort and the lookups | PostgreSQL 1,628 ms against 348 ms, MySQL 4,199 ms against 526 ms, from the table both times |
| A memory-backed volume hides the disk | No read here waits on one, so the index shows little; on a disk it touches a quarter of the buffers (§ Large shape) |
| SQLite reads a period through the issue index | A bound on when a row closed makes it scan `finding_vulnerability_idx` and take each row from the table: 829 ms against 727 ms for the lifetime, and 1,778 ms before |
| The deferrals join the finding in the order the planner picks | SQLite, in one run: 767 ms for the lifetime and 852 ms for 90 days, against 873 ms and 898 ms with the decision occurrence forced outermost |

## A twenty-two build estate

Justifies the register's page chosen before its rows are read
(`design-docs/analytics-controls.md` § The disposition register), the fixes'
occurrences joined to their builds on an expression and the issues still open
left out before grouping (`design-docs/analytics-program.md` § Remediation
metrics), day 0 read from the moments (`design-docs/analytics-program.md`
§ Day 0 and steps), the fix columns in the group index and the burndown's
state worked out at the days it can change (`design-docs/analytics.md`
§ Computed on demand), and the occurrence index holding the visibility and
the component (`design-docs/database-schema.md` § Indexes).
`TestMeasureTheEstate` builds it; its counts are divided by
`OPENPSIRT_TEST_ESTATE_DIVISOR`, ten where unset.

### Shape

One product of 22 variants of one branch, each holding the full-size image
uploaded twice. Three large builds each hold 1,550,000 findings, 190,000 open;
nineteen small builds each hold 180,000, 62,000 open. Each piece of work sits
at seven occurrences. The kernel's identity holds 4,000 open issues in every
build, one triage decision standing at each, and a twenty-fifth of the closed
history. Closed history is thirty generations 20 days apart, closed by
upgrades, removals, revisions, replacements and unexplained disappearances;
every generation but the last two stands at the earlier upload's versions, and
the last two at the versions held now, and fix 2,000 issues everywhere. At
divisor one: 8,069,776 findings, 1,747,896 open, 26,000 issues.

PostgreSQL 17 on a disk-backed volume, 1 GB of shared buffers, `work_mem`
4 MB; MySQL 8.4 and MariaDB 11.4 with a 1 GB buffer pool. Each figure is the
median of five reads; a read whose first run passes a minute is that one run.
Each engine ran alone on a shared host.

### Results

The register and remediation, before and after.
PostgreSQL at divisor one, 8,069,776 findings:

| Read | Before | After |
|---|--:|--:|
| Register, first page and count | 4.16 s | 1.18 s |
| Remediation, 30 days | 6.35 s | 3.44 s |

The servers at divisor four, 2,017,318 findings, and SQLite at divisor ten,
806,874:

| Read | MySQL before | After | MariaDB before | After | SQLite before | After |
|---|--:|--:|--:|--:|--:|--:|
| Register, first page and count | 16.6 s | 5.5 s | 14.0 s | 2.7 s | 548 ms | 259 ms |
| Remediation, 30 days | 161.7 s, one read | 4.3 s | 5.1 s | 3.0 s | 1.23 s | 916 ms |

The moments and the indexes, from separate runs of the estate before and after
the fix columns joined the group index, the occurrence index took the
visibility and the component, and the burndown's state was worked out at the
days it can change:

| Read | PostgreSQL before | After | MySQL before | After | MariaDB before | After | SQLite before | After |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| Effort, 90 days | 1.70 s | 1.56 s | 531 ms | 417 ms | 224 ms | 140 ms | 61 ms | 46 ms |
| Home, open now | 6.76 s | 1.82 s | 1.32 s | 1.28 s | 999 ms | 950 ms | 461 ms | 397 ms |
| Home, backlog by build date | 1.84 s | 1.53 s | 1.03 s | 1.11 s | 855 ms | 859 ms | 372 ms | 350 ms |
| Home, moves by build date | 1.74 s | 1.56 s | 1.00 s | 1.10 s | 864 ms | 882 ms | 332 ms | 348 ms |
| Burndown, backlog by day | 14.4 s | 8.7 s | 22.2 s | 6.2 s | 11.6 s | 3.6 s | 2.33 s | 2.19 s |
| Burndown, moves by day | 14.5 s | 8.9 s | 7.3 s | 6.0 s | 5.6 s | 3.5 s | 2.31 s | 2.18 s |

| PostgreSQL index at divisor one | Before | After |
|---|--:|--:|
| Group | 342 MiB | 357 MiB |
| Occurrence's rows | 1,457 MiB | 1,675 MiB |
| The table | 1,928 MiB | 1,928 MiB |

| Reading | Detail |
|---|---|
| Register | The page was read with every join for every finding of the build, then sorted; the count joined the decisions at every occurrence to count nothing |
| Time to fix on MySQL | InnoDB sampled 20 index pages and estimated 455 findings a build where 91,696 stood; MySQL read every finding of the product through the build index and tested each against the closing issues, 147 s for the statement. Joined on an expression, 5.0 s |
| Time to fix | 11,144 issues closing somewhere in the month held 3,278,900 occurrences, and 424 were fixed. Left out while open, the grouping reads the rest alone |
| Time to fix, still open asked of each row | PostgreSQL hashes a `NOT IN` only where it expects the list to fit in working memory; asked of every open occurrence ungrouped, it searched the list once per row, and the read was stopped past 3 minutes |
| Day 0 | A minimum over every finding of the selection: 1.0 s on PostgreSQL through the group index alone, 26 to 31 s on MySQL |
| Home, open now on PostgreSQL | 1,549,995 moments of the open findings; with the fix columns read from the table, each build's range was read through the component index and every finding fetched |
| Burndown on PostgreSQL | 1,445,008 reduced moments. Read a day at a time, each issue cost 730 steps and a map write for every day it stood open |
| Effort | 4,000 decision occurrences each joined to 85 findings at the occurrence across the builds, 340,880 rows: read from the table before, from the occurrence index alone after |
| Effort beside the open occurrences | The visibility and the component after the closing time in the index on open occurrences took SQLite's effort from 68 ms to 144 ms; after the row in the occurrence index, to 45 ms |
| Build date on MySQL | 1.03 s and 1.00 s against 1.11 s and 1.10 s: the group index is wider by the fix columns, and its reads take the difference |
| Writing | Seeding the estate took 14 min 24 s before and 13 min 10 s after on PostgreSQL: the wider indexes cost no write measurably |
| Day 0 by the clock | Fixture times are relative to the run, so a run either side of midnight draws one day more or fewer |
| MySQL burndown | 7.3 s to 53 s between runs of one statement shape before, with the buffer pool smaller than the indexes it reads |


## Many products

Justifies a scope's builds and the issues closing in it bound as lists in
remediation (`design-docs/analytics-program.md` § Remediation metrics).
`TestMeasureRemediationAcrossManyProducts` builds 200 products of five builds,
each build 40 packages of 10 issues, beside one product of five builds of 40
packages of 200 issues: 440,000 findings over 2,000 issues. Half of each
build's findings closed by an upgrade in the last 30 days, on 1,000 issues
closed everywhere; the other half open on the other 1,000. Each figure is the
median of five reads of 30 days, each engine alone on a shared host, on the
servers of § A twenty-two build estate.

| Read | Engine | Builds joined by index | Builds joined on an expression | Builds and closing issues listed |
|---|---|--:|--:|--:|
| One small product | SQLite | 195 ms | 565 ms | 11 ms |
| | PostgreSQL 17 | 111 ms | 78 ms | 15 ms |
| | MySQL 8.4 | 41 ms | 205 ms | 13 ms |
| | MariaDB 11.4 | 41 ms | 295 ms | 12 ms |
| The large product | SQLite | 258 ms | 635 ms | 109 ms |
| | PostgreSQL 17 | 149 ms | 118 ms | 67 ms |
| | MySQL 8.4 | 900 ms | 682 ms | 108 ms |
| | MariaDB 11.4 | 198 ms | 378 ms | 184 ms |
| Every product | SQLite | 1.27 s | 1.34 s | 1.53 s |
| | PostgreSQL 17 | 445 ms | 625 ms | 480 ms |
| | MySQL 8.4 | 1.08 s | 883 ms | 896 ms |
| | MariaDB 11.4 | 1.12 s | 851 ms | 781 ms |

| Reading | Detail |
|---|---|
| Joined on an expression | No engine reaches a small product's findings build by build; each reads the occurrences of every issue closing anywhere and filters after |
| The scope's builds listed, the closing issues asked as a subquery | MySQL probes the subquery once per occurrence, through every closed occurrence of its issue across the deployment: 176 ms for one small product, and 204 ms with the subquery grouped |
| The scope's builds listed on the occurrences alone | MySQL 38 ms, MariaDB 112 ms against 41 ms, SQLite 208 ms against 195 ms |
| Every product | Nothing is listed; the figures are the expression join and the open issues left out: 1.53 s against 1.27 s on SQLite and 480 ms against 445 ms on PostgreSQL. Joined by index, MySQL read a 22-build product's findings build by build, 147 s against 5.0 s (§ A twenty-two build estate) |
| The estate's product | Its 11,144 issues closing in the month at divisor one pass the bound on a listed set, so they are asked as a subquery |

## Charts against v0.15.0

Justifies the fix columns read only where a query tells fixed from unfixed
and the closures before a window reduced before naming
(`design-docs/analytics.md` § Computed on demand), the decisions outermost
in the code finding queue's decided set (`design-docs/analysis-queue.md`), and
a screen's chart queries asked in one request
(`design-docs/analytics-queries.md` § Queries asked together).

### Shape

The estate of § A twenty-two build estate at divisor ten, with three tags of
the branch, each a small build of one variant released a month apart: 25
builds, 860,856 findings, 193,309 open. `TestMeasureTheChartRequests` seeds it with the
tree's own code and sends each request a screen sends through the handler,
once unmeasured and five times measured, as a reader of the product,
with planner statistics refreshed after seeding. The code
finding charts are measured over the hub of
`TestMeasureTheSecurityTestingFigures` by `TestMeasureTheCodeFindingCharts`. The same two
files, copied into v0.15.0, seed and measure that release with its own code.

Neither test is in `make measure`. Both are built with `-tags measure`. The
estate test runs from `internal/httpapi` with `OPENPSIRT_TEST_CHARTS_URL`
naming a database of its own and `OPENPSIRT_TEST_CHARTS_SEED=1` on the first
run; that URL bypasses `MEASURE_POSTGRES_URL`, so a PostgreSQL URL carries
`jit=on` itself. The code finding test runs from `internal/httpapi/triageapi`
against the engines `OPENPSIRT_TEST_ENGINES` names.

PostgreSQL 16 with 1 GB of shared buffers; MySQL 8.4 and MariaDB 11.4 with a
1 GB buffer pool; each on a disk-backed volume, alone on a shared host. SQLite
holds one connection, so a screen's requests run one after another.

### Results

Each figure is a median in milliseconds. Before is this release without the
change the row justifies.

| Read | Engine | v0.15.0 | Before | After |
|---|---|--:|--:|--:|
| Open now | MariaDB 11.4 | 349 | 447 | 358 |
| Code findings by release, each of two requests, without planner statistics | SQLite | 95 | 524 | 26 |
| The product's backlog, last 90 days | PostgreSQL 16 | 1,494 | 1,271 | 706 |

### Screens against v0.15.0

v0.15.0 runs its own `testdata/chart-requests.json`, one request per chart;
this release runs its own, each screen's chart queries in one
`POST /v1/queries` request. Each test seeds its release's own database. The
two are run interleaved on one engine, v0.15.0 then this release, two rounds,
the four engines at once, so load on the host falls on both alike; each round
is the tests' one unmeasured and five measured requests. Each figure is the
median in milliseconds of a whole screen: its slowest request on a server
engine, the sum of its requests on SQLite. Statistics are taken after seeding,
as a running server takes them. Each cell is v0.15.0, then this release.

| Screen | SQLite | PostgreSQL 16 | MySQL 8.4 | MariaDB 11.4 |
|---|--:|--:|--:|--:|
| Backlog over time, product | 1,004 / 826 | 745 / 539 | 1,111 / 974 | 1,842 / 1,064 |
| Backlog over time, build | 202 / 166 | 142 / 146 | 191 / 146 | 343 / 167 |
| Burndown, product | 2,424 / 2,232 | 1,016 / 918 | 2,192 / 2,161 | 1,600 / 1,535 |
| Burndown, build | 437 / 393 | 269 / 259 | 450 / 441 | 296 / 266 |
| Burndown, estate | 2,310 / 2,187 | 952 / 898 | 2,031 / 2,088 | 1,551 / 1,499 |
| Home, one product | 1,299 / 1,325 | 285 / 313 | 532 / 476 | 391 / 440 |
| Component history | 173 / 166 | 202 / 237 | 94 / 98 | 157 / 161 |
| Open now, the estate | 401 / 380 | 231 / 266 | 395 / 402 | 357 / 385 |

| Reading | Detail |
|---|---|
| A screen drawing several charts | The screen asks its chart queries in one request, and a burndown, a trend by build date or a release line they share is read once |
| Open now, Home and component history | Open now and component history are each a burndown where v0.15.0 drew a trend, and Home holds open now. The statements they share take the same time; the burndown sends more small statements, for first scans, earlier presence and dismissals, and works out each issue's state. Alone on a quiet host, three rounds: component history on PostgreSQL 208 / 223, open now across the estate on MariaDB 360 / 383 |
| Code findings by release on PostgreSQL | The decided set reaches a rule's code findings through the rule alone, once per decision. Read as a distinct set of the scope's open code findings, the request took 41 ms against 62, and v0.15.0 36; MySQL 8.4 and MariaDB 11.4 materialize that set before the decisions, and on 5 builds holding 36,000 open code findings under 200 standing decisions the set took 122 ms against 15 on MariaDB and 150 against 10 on MySQL. The decisions stay outermost |

## Values left out

Justifies a condition leaving values out read as `NOT IN` where its kept form
is `IN`, at the same level (`design-docs/analytics-queries.md` § Values left
out).

The estate of § Charts against v0.15.0 on PostgreSQL 16 alone, one product,
the kernel as the component: 193,309 open findings, 10,000 of them the
kernel's. Each request is sent through the handler once unmeasured and five
times measured, by `TestMeasureTheChartRequests` with a requests file naming
each twin. Each figure is a median in milliseconds, after a warm run.

| Query | No filter | Kept | Left out |
|---|--:|--:|--:|
| Open findings by severity, `component` | 31 | 21 | 34 |
| Open findings by severity, `ecosystem` `deb` | 31 | 40 | 41 |
| `backlog` by severity, 12 weeks, `component` | 657 | 124 | 737 |
| `moves` by move, 12 weeks, `component` | 672 | 125 | 736 |

| Reading | Detail |
|---|---|
| Left out against no filter | Leaving the kernel out reads every other component, so it costs what no filter costs and 10 to 12 percent more over time, for the narrowing's test of each occurrence |
| Kept against left out | Keeping the kernel reads its 10,000 open findings alone; the gap is the rows read |
| No filter and kept, against v0.16.0 | Run interleaved with v0.16.0 on the same database, two rounds: every answer byte for byte the same, and each median within 8 ms of v0.16.0's |
| Sums | Each kept and left-out pair sums to the unfiltered total: 10,000 and 183,309 of 193,309 open now |

## Names by their start

Justifies a `component` start matched by `LIKE` on the stored fold with no
index of its own, and the name subquery read as a derived table
(`design-docs/analytics-queries.md` § Names by their start).

The estate of § Charts against v0.15.0, product `sonic`, seeded on each engine
alone into a disk-backed server of its own: PostgreSQL 16 with 1 GB of shared
buffers, MySQL 8.4 and MariaDB 11.4 with a 1 GB buffer pool, and a SQLite file.
`TestMeasureTheChartRequests` sends each request once unmeasured and five times
measured, with a requests file naming each form. The kernel is one component
name, `linux-image-6.12.41+deb13-sonic-amd64-unsigned`, holding 10,000 open
findings; `lib*` starts 360 of the estate's names. Which findings sit on the
`lib` packages differs by engine, since the seed spreads them by identifier, so
its counts differ by engine; every kernel answer is the same on all four, and a
start's answer the same as its whole name's. Each figure is a median in
milliseconds.

| Query | Engine | None | Kernel kept | `linux-image-*` kept | Kernel left out | `linux-image-*` left out | `lib*` kept | `lib*` left out |
|---|---|--:|--:|--:|--:|--:|--:|--:|
| Open now by severity | SQLite | 157 | 52 | 128 | 176 | 254 | 129 | 264 |
| | PostgreSQL 16 | 35 | 27 | 53 | 38 | 75 | 102 | 104 |
| | MySQL 8.4 | 63 | 47 | 93 | 73 | 119 | 95 | 123 |
| | MariaDB 11.4 | 72 | 54 | 307 | 72 | 325 | 310 | 337 |
| `backlog`, 12 weeks | SQLite | 1,218 | 258 | 335 | 1,292 | 1,295 | 306 | 1,416 |
| | PostgreSQL 16 | 700 | 169 | 178 | 821 | 716 | 321 | 976 |
| | MySQL 8.4 | 1,416 | 468 | 422 | 1,423 | 1,508 | 519 | 1,688 |
| | MariaDB 11.4 | 1,511 | 377 | 645 | 1,538 | 1,845 | 783 | 1,898 |
| `moves`, 12 weeks | SQLite | 1,312 | 258 | 350 | 1,248 | 1,392 | 332 | 1,445 |
| | PostgreSQL 16 | 979 | 200 | 214 | 1,309 | 837 | 373 | 996 |
| | MySQL 8.4 | 1,364 | 467 | 521 | 1,415 | 1,475 | 503 | 1,640 |
| | MariaDB 11.4 | 1,504 | 393 | 668 | 1,636 | 1,838 | 782 | 1,858 |

| `purl` `pkg:deb/debian/lib*` on `backlog` | SQLite | PostgreSQL 16 | MySQL 8.4 | MariaDB 11.4 |
|---|--:|--:|--:|--:|
| Kept | 588 | 350 | 667 | 661 |
| Left out | 1,226 | 1,023 | 1,401 | 1,548 |

| Reading | Detail |
|---|---|
| A start against its whole name | Open now costs tens of milliseconds more, and 250 ms more on MariaDB; over time it costs little more but on MariaDB, where it costs up to 71 percent more kept |
| A start open now against no filter | 1.5 to 4.5 times what no filter costs, kept or left out, and 337 ms at most, MariaDB's `lib*` left out |
| A start left out over time against no filter | 2 to 46 percent more than no filter costs, the most PostgreSQL's `purl` `lib*`; a whole name left out measured up to 34 percent more on the same shared host |
| The shortest start | `lib*` costs what `linux-image-*` costs open now; over time it reads more rows kept and the same left out |
| The name subquery as a derived table | MySQL 8.4 ran the `UNION` directly under `IN` again for each finding: 4,291 ms for the kernel kept open now and 4,328 left out, any start or whole name alike, against 47 and 73 read as a derived table. On PostgreSQL the two forms measured within noise of each other; MariaDB and SQLite were measured in the derived form alone |
| No index | Open now, every start answers within 0.35 s; over time, kept within what no filter costs and left out within one and a half times it |

## Lists behind a count

Justifies a list read by working out again the computation its count was read
by, with nothing kept between the chart's request and the list's
(`design-docs/analytics-counted.md` § Rows of each table).

The estate of § Charts against v0.15.0, seeded by `TestMeasureTheChartRequests`
under the screen `counted` of `testdata/chart-requests.json`, one product, the
last 90 days by day. The code finding tables over the hub of
`TestMeasureTheSecurityTestingFigures`, by `TestMeasureTheCodeFindingCharts`
under the screens `code-counted` and `release-code`, the last 30 days by day.
Engines as in § Charts against v0.15.0, each on a disk-backed volume, one at a
time. Each figure is a median in milliseconds of five requests after one
unmeasured; a page is 50 rows.

| Read | SQLite | PostgreSQL 16 | MySQL 8.4 | MariaDB 11.4 |
|---|--:|--:|--:|--:|
| `moves` by move, the chart | 1,295 | 665 | 1,459 | 1,516 |
| Moves of 60 days, a page | 1,341 | 809 | 1,488 | 1,630 |
| Fixes of one day, a page | 1,218 | 822 | 1,479 | 1,644 |
| `backlog` by severity, the chart | 1,212 | 814 | 1,384 | 1,571 |
| High at one snapshot, a page | 1,322 | 720 | 1,499 | 1,585 |
| High at one snapshot, the file | 1,548 | 911 | 1,766 | 2,012 |
| `moves` by build date, the chart | 389 | 257 | 409 | 366 |
| Moves by build date of 30 days, a page | 404 | 297 | 426 | 403 |
| `backlog` by build date, the chart | 384 | 283 | 422 | 440 |
| High by build date today, a page | 400 | 288 | 435 | 406 |
| `open_findings` by severity, the chart | 155 | 32 | 64 | 68 |
| Open critical, a page | 317 | 74 | 141 | 136 |
| Open critical, the file | 534 | 205 | 530 | 483 |
| `code_findings`, the chart | 10 | 18 | 26 | 23 |
| Not fixed today, a page | 16 | 26 | 31 | 32 |
| Not fixed today, the file | 55 | 93 | 94 | 88 |
| Everything else today, a page | 19 | 23 | 35 | 33 |
| `code_moves` by move, the chart | 11 | 18 | 26 | 23 |
| Opened in the window, a page | 14 | 19 | 28 | 26 |
| `code_releases` by release, the chart | 13 | 59 | 32 | 46 |
| One release, a page | 19 | 70 | 37 | 58 |
| One release's open, a page | 19 | 73 | 37 | 58 |

| Reading | Detail |
|---|---|
| A list over time against its chart | The burndown or trend is worked out again, so a page costs its chart and up to a quarter more for telling each issue; the walk is the cost, never the page. A code finding page costs its chart and at most 15 ms more |
| A file against a page | The file names every row in pages of 500, a quarter more than a page here |
| `open_findings` against its chart | The list ungroups the chart's statement and names its page, so it costs two to three times the chart's tens of milliseconds; the file, naming every row, up to eight times |
| A code finding's version | Read with both values of the root flag named, as its name is, so PostgreSQL answers it through the index led by the build, the flag and the component. Without them the file of 3,600 code findings took 2,045 ms on PostgreSQL, against 93 |

### A window of moves

Justifies reading a list of moves by the day moved from the burndown walked over
its range alone, and reading every issue past one batch
(`design-docs/analytics-counted.md` § Windowed reads). The same estate and
requests, with the change requests added, each engine on a disk-backed volume,
one at a time. Before is the walk over the whole selection; after, the window.
Other agents shared the machine, so a read the change leaves alone, such as a
chart, moved by up to a third between the two runs: each list is read against
its chart in the same run.

| Read, before and after | SQLite | PostgreSQL 16 | MySQL 8.4 | MariaDB 11.4 |
|---|--:|--:|--:|--:|
| `moves` by move, the chart | 1,296 and 1,218 | 1,117 and 733 | 1,626 and 1,524 | 1,618 and 1,583 |
| Fixes of one day, a page | 1,385 and 277 | 890 and 292 | 1,561 and 632 | 1,567 and 796 |
| Moves of 30 days, a page | 1,329 and 1,050 | 798 and 1,019 | 1,567 and 1,340 | 1,641 and 1,575 |
| Change of 7 days, grouped by component | 556 | 480 | 785 | 806 |
| Change of 7 days, narrowed to one band | 599 | 484 | 766 | 767 |
| `backlog` by severity, the chart | 1,299 and 1,291 | 931 and 696 | 1,514 and 1,495 | 1,592 and 1,664 |
| Change of a backlog over 30 days, a page | 1,442 | 897 | 1,611 | 1,787 |

| Reading | Detail |
|---|---|
| One day against its chart | 0.23 on SQLite, 0.40 on PostgreSQL, 0.41 on MySQL and 0.50 on MariaDB: the window reads the 171 issues that moved that day, never the selection's history |
| A week's change | 0.46, 0.65, 0.52 and 0.51 of its chart, summaries and groups included; the week moves 1,046 issues, past one batch, so every issue is read. On SQLite, the same list read in three batches took 546 ms against about 590 whole |
| 30 days | 1,941 issues moved, so every issue is read: 0.86, 1.39, 0.88 and 0.99 of its chart. On SQLite, the same list read in batches took 1,280 ms against 1,130 whole; on PostgreSQL, 1,318 in four batches against 932 whole |
| A backlog change | 1.12, 1.29, 1.08 and 1.07 times its chart, since both snapshots come from the whole walk |

## The upload a run read

Justifies recording, as each scan run starts, the upload it read, and naming
it in the list behind a count with one lookup a page
(`design-docs/ingest.md` § The upload a run read).

The estate of § Charts against v0.15.0, seeded by v0.16.x's code, with three
years of nightly runs added to every build: 28,150 runs. Each engine on a
disk-backed volume with its own durability settings, one at a time. Before is
the branch without the record; after is the same database upgraded by
migration 51. `TestMeasureTheRunStartAndUpload` applies the full-size image
to a build of its own ten times, alternating with the image a version back,
starts a run after each, the first to read its upload, and starts a rescan of
the estate's largest build; each figure is a median in milliseconds. It also
times the three reads the start adds, alone. The lists are the requests of
§ Lists behind a count, whose runs all predate the record, so each page asks
what they read and names none.

| Read | SQLite | PostgreSQL 16 | MySQL 8.4 | MariaDB 11.4 |
|---|--:|--:|--:|--:|
| What the start adds: the upload held, twice, and whether a run read it | 0.1 | 1.6 to 2.5 | 0.5 to 0.7 | 0.9 |
| The components a start reads, before | 1,021 | 687 | 976 | — |
| The same, after | 1,170 | 812 | 1,055 | — |
| A run start, before | 1,030 | 703 | 994 | 853 |
| A run start, after | 1,209 | 829 | 1,126 | 823 |
| An upload applied, before | 802 | 2,688 | 1,215 | 1,648 |
| An upload applied, after | 787 | 2,561 | 1,290 | 1,268 |
| The upgrade, 28,172 runs beside 860,856 findings | 4,871 | 970 | 2,998 | 2,344 |

| List, before and after | SQLite | PostgreSQL 16 | MySQL 8.4 | MariaDB 11.4 |
|---|--:|--:|--:|--:|
| Fixes of one day, a page | 1,234 and 1,292 | 820 and 723 | 1,533 and 1,443 | 1,610 and 1,591 |
| High at one snapshot, the file | 1,374 and 1,425 | 982 and 827 | 1,661 and 1,633 | 1,890 and 1,795 |
| Open critical, a page | 323 and 323 | 94 and 87 | 155 and 162 | 131 and 130 |
| Open critical, the file | 360 and 354 | 144 and 121 | 205 and 204 | 187 and 171 |
| Moves by build date of 30 days, a page | 386 and 405 | 323 and 276 | 451 and 450 | 425 and 387 |

| Reading | Detail |
|---|---|
| The start | Reading the components is the start's cost, and its code is unchanged. It grew with every run of the measurement, before and after alike: on SQLite 1,021, 1,170, 1,290 and 1,426 ms over four runs alternating before and after, on PostgreSQL 687, 812, 920 and 1,033. The reads the start adds take at most 2.5 ms |
| The rescan's question | Whether a run read the upload is answered by the index on the upload. Whether a run stored before the record started after the upload arrived is asked only of the first run after an upload, through the build: 1.6 to 2.5 ms on PostgreSQL over 28,000 runs, which leads no index with the build |
| An upload applied | Unchanged: nothing in the apply reads or writes the run's record |
| The lists | Within the spread of their charts, whose code is unchanged: the MySQL figures are the second of two passes, the first having read 1,457 and 1,595 for the page of fixes and 1,404 and 1,553 for its unchanged chart |
| The upgrade | Seconds, once. SQLite checks every reference in the database before it commits |

## Disclosure dates and fitted pace

Justifies reading each issue's publication date with the findings at every
query by build date, and fitting the burndown pace over every day drawn
(`design-docs/analytics-program.md` § Build date axis;
`design-docs/analytics-program.md` § The projection).

The estate of § Charts against v0.15.0, seeded once per engine on a
disk-backed volume, one engine at a time. Before is the branch without either
change; after is the same database read by the change. `TestMeasureTheChartRequests`
runs each request of the chart set five times a round; each figure is the
median of two rounds in milliseconds. The MariaDB rounds ran in both orders,
before then after and after then before, because the first order alone read
every request, changed or not, about a tenth slower after.

| Request | PostgreSQL 16, before | PostgreSQL 16, after | MariaDB 11.4, before | MariaDB 11.4, after |
|---|--:|--:|--:|--:|
| The estate's open count by build date | 384 | 303 | 471 | 442 |
| The estate's moves by build date | 398 | 309 | 445 | 454 |
| A product's open count by build date | 394 | 308 | 448 | 473 |
| A branch's open count by build date | 328 | 292 | 421 | 420 |
| A build's open count by build date | 77 | 63 | 33 | 31 |
| The list behind a count of moves by build date | 400 | 357 | 483 | 480 |
| The list behind an open count by build date | 375 | 340 | 463 | 474 |
| A product's burndown | 1,131 | 1,052 | 1,743 | 2,020 |
| The estate's burndown | 1,199 | 1,000 | 1,700 | 1,775 |
| A build's backlog screen by scan date, which neither change reads | 205 | 170 | 177 | 214 |

The answers by build date are the same before and after: the seed's issues are
all published before their builds. The burndown answers differ, by the pace.
Differences in both directions are within the host's run-to-run spread: a
build's backlog screen by scan date, which neither change reads, moves by a
sixth on PostgreSQL and a fifth on MariaDB, in opposite directions.

## Moments from the group index

Justifies the moments grouped with the opening time first and put in the order
of their issue at a component after (`design-docs/analytics.md` § Computed on
demand).

### Shape

| Engine | Data | Each figure |
|---|---|---|
| SQLite | A copy of the demo `make demo` builds: two builds of the SONiC image, each holding three uploads, 1,198,372 findings, 295,473 open, 10,546 issues | Median of three requests |
| PostgreSQL 16, MariaDB 11.4 | The estate of § Charts against v0.15.0, each server on a disk-backed volume with 1 GB of buffers | Median of five requests |

Every request went through the handler as one reader, the screen's chart
queries in one request where a screen sends them so. Two rounds, each running
the code before this change, after it and after § Levels at period ends in
turn, each engine alone on a shared host; each cell is the first round, then
the second, in milliseconds. The burndown fits its pace and the trend by build
date dates an issue by its disclosure in every run. Every answer was the same
before and after.

### Results

| Read | Engine | Before | After |
|---|---|--:|--:|
| `backlog` by `as_of`, a week, the last 12 weeks | SQLite | 5,225 and 5,119 | 2,422 and 2,343 |
| | PostgreSQL 16 | 861 and 872 | 594 and 710 |
| | MariaDB 11.4 | 2,108 and 2,128 | 1,399 and 1,158 |
| `backlog` by `as_of`, a day, the last 90 days | SQLite | 5,035 and 5,089 | 2,510 and 2,439 |
| | PostgreSQL 16 | 806 and 1,090 | 632 and 690 |
| | MariaDB 11.4 | 1,949 and 1,838 | 1,268 and 1,233 |
| Home, its three charts | SQLite | 5,706 and 5,515 | 2,956 and 3,060 |
| | PostgreSQL 16 | 329 and 401 | 344 and 367 |
| | MariaDB 11.4 | 520 and 457 | 553 and 476 |
| Burndown, its two charts | SQLite | 5,426 and 5,571 | 2,880 and 2,992 |
| | PostgreSQL 16 | 1,030 and 1,103 | 989 and 976 |
| | MariaDB 11.4 | 1,908 and 1,935 | 1,767 and 1,689 |
| The moments of the 12-week backlog, alone | SQLite | 4,910 and 4,761 | 2,126 and 2,024 |

On the servers, the 12-week and 90-day backlogs after also read the closures
before the window as § Closures before the window describes.

| Reading | Detail |
|---|---|
| Grouped with the issue first | SQLite reads each build through the index on the run that opened a finding, `SEARCH f USING INDEX finding_opened_run_idx (build_id=?)`, and fetches all 1,198,372 findings from the table, which took half the statement's time |
| Grouped with the closing time first | SQLite reads the group index alone, and so does PostgreSQL, which then sorts further on the index's order rather than grouping in memory: the burndown's moments took 510 to 531 ms against 505 to 513 grouped with the issue first and 491 to 500 with the opening time first, three runs each |
| Grouped with the opening time first | No index follows the build with it, so neither engine reads one for its order. SQLite reads the group index alone: one build's moments, read alone, in 1.18 s against 1.02 with the closing time first and 2.99 with the issue first. MariaDB took 1.25 to 1.32 s for the burndown's moments against 1.19 to 1.27, three runs each |
| The order of the moments | The walks over the moments sort them by issue at a component. Sorting the wide rows took 0.11 s of a burndown on PostgreSQL grouped with the issue first, and 0.21 s of 1.14 s grouped with the opening time first. Sorting the keys and moving each row once, the burndown took 1.04 and 1.07 s against 1.00 and 1.03 before |
| The demo's windows | Its three uploads a build were applied on one day, so every closure fell on that day and every window holds the whole history: a one-day window reads what twelve weeks read. On the estate, whose history spreads over 600 days, `as_of` over the last day took 0.32 s on PostgreSQL against 1.06 s over the whole history |
| SQLite's settings | A page cache of 128 MB took the moments' requests about a fifth faster, and temporary storage in memory an eighth; neither is set, because SQLite runs development and the demo |

## Closures before the window

Justifies whether an issue was present before the window read for up to 10,000
issues a statement (`design-docs/analytics.md` § Computed on demand). The
shape and runs are those of § Moments from the group index; each cell is the
first round, then the second, in milliseconds.

| Read | Engine | 500 issues a statement | 10,000 issues a statement |
|---|---|--:|--:|
| The closures before a 12-week window | PostgreSQL 16 | 495 and 492, four statements | 256 and 306, one |
| | MariaDB 11.4 | 1,342 and 1,482, four statements | 703 and 581, one |
| The closures before a 90-day window | PostgreSQL 16 | 454 and 599, four statements | 257 and 319, one |
| | MariaDB 11.4 | 1,348 and 1,249, four statements | 660 and 654, one |
| The backlog by `as_of` over the last 12 weeks, whole | PostgreSQL 16 | 861 and 872 | 594 and 710 |
| | MariaDB 11.4 | 2,108 and 2,128 | 1,399 and 1,158 |

| Reading | Detail |
|---|---|
| Each statement reads the same history | PostgreSQL reads each build's findings closed before the window through the group index and keeps the issues named: 22,500 a build read for 5,092 kept, once per statement |
| The demo | Its history before any window is empty, so the closures took 30 ms in two statements against 29 ms in 21 |
| One statement reading every issue | 266 ms on PostgreSQL for the 12-week window, returning 83,808 rows against 18,644 for one statement of 500; naming the issues keeps the answer to the issues asked about |
| The statement's size | 10,000 identifiers are about 100 KB of statement, inside the smallest statement cap `database.BatchSize` describes |

## Levels at period ends

Justifies a backlog with no projection reading the burndown for its levels
alone (`design-docs/analytics-queries.md` § Computation). The shape and runs
are those of § Moments from the group index; before is that section's after.
Each cell is the first round, then the second, in milliseconds.

| Read | Engine | Before | After |
|---|---|--:|--:|
| `backlog` by `as_of`, a week, the last 12 weeks | SQLite | 2,422 and 2,343 | 2,453 and 2,649 |
| | PostgreSQL 16 | 594 and 710 | 363 and 372 |
| | MariaDB 11.4 | 1,399 and 1,158 | 633 and 719 |
| `backlog` by `as_of`, a day, the last 90 days | SQLite | 2,510 and 2,439 | 2,537 and 2,493 |
| | PostgreSQL 16 | 632 and 690 | 389 and 342 |
| | MariaDB 11.4 | 1,268 and 1,233 | 639 and 652 |
| Home, its three charts | SQLite | 2,956 and 3,060 | 2,538 and 2,628 |
| | PostgreSQL 16 | 344 and 367 | 341 and 354 |
| | MariaDB 11.4 | 553 and 476 | 578 and 511 |
| Burndown, its two charts, which read the whole burndown | SQLite | 2,880 and 2,992 | 2,646 and 2,940 |
| | PostgreSQL 16 | 989 and 976 | 916 and 962 |
| | MariaDB 11.4 | 1,767 and 1,689 | 1,728 and 1,867 |
| Home's backlog over the last day, its moments alone | SQLite | 2,592 and 2,614 | 564 and 522 |

| Reading | Detail |
|---|---|
| The reads a level never needs | On the servers the gain is the closures before the window, the first scans and the removals no longer read: the 12-week backlog sent 21 statements against 26, and its moments took the same time |
| The moments closed in the first period | The estate's history spreads over 600 days, so a week's closures are a small part of what any window reads |
| The demo's one day | Every closure fell on the day its uploads were applied. Read whole, the last day's backlog reads them all; read for its level, only what is open at the day's end |
| The demo's longer windows | Every closure is after the first period's end of any window longer than a day, so a 12-week backlog reads what it read whole |

## Licenses of one build

The rule is in `design-docs/analytics-licenses.md` § The component list.
`make measure` over the full-size image, 6,866 components under 283 stated
licenses, alone and beside 30 tags holding the same image. Medians of nine, in
milliseconds:

| Read of the build | SQLite | PostgreSQL | MySQL | MariaDB |
|---|---:|---:|---:|---:|
| One build, just loaded | 32 | 31 | 143 | 36 |
| One build, analyzed | 34 | 31 | 40 | 42 |
| 31 builds, just loaded | 65 | 46 | 44 | 348 |
| 31 builds, analyzed | 36 | 29 | 47 | 47 |

Naming every license by the SPDX License List is in these figures, and takes
2 to 3 ms over the 283 of them. Narrowing, listing and grouping the components
read takes 14 to 17 ms on top, and is the same work on every engine. Recording
the vendors and licenses of a build whose nodes hold none takes an unchanged
inventory from 160 to 190 ms on SQLite, 173 to 355 on PostgreSQL, 158 to 291 on
MySQL and 183 to 245 on MariaDB.

The same image through the API, one build just loaded, in milliseconds:

| Request | SQLite | PostgreSQL | MySQL | MariaDB |
|---|---:|---:|---:|---:|
| The first 200 components | 31 | 32 | 144 | 39 |
| Those with GPL-3.0 inside their license | 20 | 21 | 127 | 19 |
| Groups by SPDX license | 19 | 22 | 129 | 20 |
| Groups by SBOM license | 19 | 20 | 131 | 21 |
| Every component as Excel | 51 | 54 | 168 | 54 |
| As CSV | 35 | 35 | 140 | 36 |
| As JSON | 56 | 59 | 173 | 63 |
