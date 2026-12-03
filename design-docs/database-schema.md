# Database schema

Rules about what the schema holds: which indexes exist and what each serves,
how planner statistics are kept fresh, how wide text columns are, and why each
column nobody queries is kept.

Satisfies REQ-71.

## Contents

- [Indexes](#indexes)
- [Planner statistics](#planner-statistics)
- [Column widths](#column-widths)
- [Columns no query reads](#columns-no-query-reads)
- [Limits](#limits)

## Indexes

| Rule | Reason |
|---|---|
| No index repeats the front of another | A B-tree on `(a, b)` answers a lookup on `a` as well as one on `(a)`, and the narrower one costs every write. A unique constraint declares an index unseen, which is where repeats arise |
| A test reads the schema from the database, on SQLite alone | What an operator ends up with is what matters. The engines agree on an index's columns, and reading index metadata is spelled four ways |
| Dropping a repeating index never costs a foreign key its index on MySQL and MariaDB | The constraint that made the wider index leads with the same column |

| Pair | Reported |
|---|---|
| A narrower index leading a wider one | Yes |
| A narrower unique index leading a wider one | No: uniqueness of `(a, b)` admits two rows sharing `a`, so dropping it loses the rule it enforces |
| A unique index on the same columns as another unique one | Yes |
| Either index partial | No: it holds only the rows a condition admits |
| A column that is an expression | Read as a column no other index's column equals |

The indexes serving the hottest reads, on the finding, decision occurrence and
notification tables. Timings are PostgreSQL 16 on one processor unless an
engine is named; `design-docs/database-measurements.md` § Index reads has the
rest.

| Index | Columns | Serves |
|---|---|---|
| What is open in a build | Build, closed, deadline | One build's deadline report, as a range at the end of the prefix: 205 ms a page against 256 ms through the deployment-wide index, for 183,788 open findings |
| Deadlines running out | Closed, the build's claim, deadline | The deadline report across the deployment: 248 ms against 343 to 392 ms without it |
| Grouping | Build, closed, visibility, kind, issue, component, the three urgency columns, opened, closing reason, holder, the run that opened it, deadline, fix state, fix date | The findings list and its total, the backlog trend's reduction, the burndown's and the open count's moments, the aging buckets and the dependency findings of the work lists, from the index alone. The fix columns take Home's open count from 6.76 s to 1.82 s on PostgreSQL over 8,069,776 findings, for 357 MiB of index against 342 (`design-docs/analytics-measurements.md` § A twenty-two build estate). Closing reason and holder take the trend's reduction from 16,500 pages to 578 and 172 ms to 88 ms over 375,843 findings, for 0.4 MB more index; the opening run takes it over 15 builds of a real image from 1.5 s to 0.46 s, 66 MB beside a 1,327 MB table (`design-docs/analytics-measurements.md` § Many builds) |
| An occurrence's rows | Occurrence, issue, build, kind, row, visibility, component | A decision's occurrences in every build, by the first two; the effort report reads the findings at each from the index alone, 140 ms against 224 ms on MariaDB over 2,017,318 findings, for 1,675 MiB of index against 1,457 at 8,069,776 on PostgreSQL (`design-docs/analytics-measurements.md` § A twenty-two build estate). The rows of one build after a given row at an occurrence, as one range: the latest row check of a VEX document's suppliers' statements, 161 ms against 923 ms on MariaDB as loaded with eleven builds holding the occurrences, 156 ms against 416 ms analyzed (`design-docs/remediation-measurements.md` § Closed reads over history) |
| An occurrence's open rows | Occurrence, issue, closed | PostgreSQL and SQLite reach the open findings at each of a decision's occurrences by the three together; MariaDB reaches them through the issue's open rows. Through the occurrence's rows each open finding is read beside every closed one at its occurrence and issue, which at a kernel's occurrence identity is every build's history: 2.28 s against 0.78 s for the builds a decision of 4,500 occurrences covers (`design-docs/findings-measurements.md` § A kernel's history). Beside the occurrence's rows rather than widening them, which would put the closing time between the issue and the build of the VEX document's terms |
| A flaw recorded here | Kind, issue | Whether an issue has a flaw recorded here, which every reader of an issue's other names asks (`design-docs/findings-flaws.md` § Recorded words on a shared issue), from the few rows of that kind: 2.5 ms against 1.3 s on MySQL analyzed with 50 rows at each closed occurrence, and 9 to 14 ms against 1.0 to 1.7 s on SQLite as loaded, where the issue index reads every finding of each issue for its kind (`design-docs/remediation-measurements.md` § Closed reads over history) |
| Occurrences waiting, by decision | State, decision | The review queue's page and count: 22 ms each, against 81 ms and 40 ms, with 33,150 waiting among 133,549 |
| What a run changed | Build, the run that opened a finding, issue, component, visibility, kind, the run that closed it, the closing reason; and the same with the two runs swapped | A receipts page's opened and closed counts, from the index alone; the closing reason tells a check's match from a record taken back. A run's own screen reads ratings and exploitation from the table. Led by the run instead, MySQL and MariaDB counted 1.04 s and 599 ms against 231 ms and 237 ms; MySQL a year in is the one case the other order wins, 134 ms against 467 ms (`design-docs/ingest-receipts.md` § Receipt cost) |
| Who is being told | Kind, cleared, person | The notify sweep's read of who holds an open condition of each kind. Kind and an open row are the prefix on all four engines, the null included, and MySQL and MariaDB group people from the index unsorted. 0.33 ms a read against 46 ms on PostgreSQL, and all 28 kinds in 18 ms against 2.9 s on MySQL (`design-docs/notifications-delivery.md` § Delivery) |

| Rule | Reason |
|---|---|
| The widest key is the notification index's, about 780 bytes on MySQL and MariaDB | Their row format allows 3,072 |
| The grouping index has thirteen columns | MySQL allows sixteen |
| The deadline and grouping indexes' last columns cost a write nothing measurable | Copying 375,843 findings took 6.5 to 8.6 s against 6.1 to 7.9 s without them |
| On PostgreSQL the finding table is vacuumed after a fiftieth of it changes and analyzed after a hundredth | An index-only scan reads the table for every page changed since the last vacuum, and the default fifth is more than a nightly scan rewrites. With 46,980 of 375,843 rewritten, the package-kind count read the table 413,331 times in 246 ms at the default, and not at all in 64 ms at a fiftieth |
| The vacuum settings are written once, by the baseline | Values an operator sets on the table afterwards stay. The other engines have no such setting |

## Planner statistics

| Rule | Reason |
|---|---|
| Every table is analyzed at start, on every engine | A server refreshes estimates after about a tenth of a table changes, so a database loaded before that, restored, or on a stalled server arrives with estimates that describe nothing |
| An upgrade analyzes every table as it finishes, under its lock and with no deadline | MySQL and MariaDB analyze only tables an upgrade rebuilds. A v0.7.0 demo upgraded on MySQL 8.4 held 7,746 issues and 2 products under estimates of none, beside an accurate 2,202 decision occurrences, and a decision audit page ran over four hours; analyzed, 5 ms |
| The start's own refresh is no substitute | It has a quarter of the startup deadline, and a start that misses it serves on what the upgrade left |
| On SQLite an index without statistics beside indexes with them is the worst case | SQLite prefers the index it knows nothing about. A v0.9.0 demo of 414,681 findings upgraded to v0.11.0 kept statistics for five of the finding table's ten indexes and none for a renamed table; the audit export, the findings export and the upstream offers each read through the index on a finding's kind and ran past five minutes (`design-docs/database-measurements.md` § Statistics after an upgrade) |
| An upgrade of an empty database analyzes nothing | No row is there to describe |
| A server is not asked again after a scan | Its own background refresh follows the writes. SQLite is asked after every scan (`design-docs/database.md` § SQLite settings) |
| A failed refresh is logged, and the start or the upgrade goes on | Stale estimates make a statement slow, never wrong |
| The refresh has a quarter of the startup deadline | The rest of the start keeps its time |
| A table something else holds is stepped over, reported as not analyzed, and named in the log | An analysis needs a shared lock, so waits only behind a schema change, a vacuum or a background analysis, never another replica's start. MySQL and MariaDB wait a second for the metadata lock, where the server default is a year |
| On PostgreSQL the table's lock is taken without waiting, then the table analyzed, in one transaction | `ANALYZE (SKIP_LOCKED)` steps over a held table with a warning alone and succeeds, and the cumulative statistics a skip could be read from are written asynchronously below release 15. Autovacuum's analysis of a table a bulk load just filled holds the lock |
| A running server is not asked again for a table it stepped over | Its background analysis holds the table and is refreshing it |
| A test or measurement reading a plan or a layout asks again until no table is stepped over, for up to two minutes | A plan or layout read from a table never analyzed describes an empty table, and the result depends on when autovacuum ran |
| The startup deadline starts again once an automatic migration finishes | A migration is unbounded |

Analyzing every table at start took 140 ms on MySQL 8.4 over 381,337 findings
and 683 ms on PostgreSQL 16 over 381,305, and does not grow with the table:
InnoDB samples a fixed number of pages per index and PostgreSQL a fixed number
of rows. On MySQL 8.4 and MariaDB 11.4 an analysis beside a 15 s read of the
same table took about 60 ms, and a query after it waited for nothing.

## Column widths

| Rule | Reason |
|---|---|
| Text a producer supplies has no width unless an index carries it: a component's name and version, what it was forked from, a fix's version list | No format bounds them, and a width would fail the scan carrying an unusual value, which reads as a product that stopped having problems |
| Text an index carries has the name width, 191 characters | Index key length is tightest on MySQL |
| Text a producer or a document supplies past the width is cut in characters: an issue's identifier, a claim's justification and versions | Two values agreeing that far are one value, and a refusal would fail the scan |
| A name a person types past the width is refused, naming the width | A series, a response window, a notice outside, an assignment rule, a key's name. The typist can shorten it |
| A value too long to index whole is keyed on its SHA-256 digest | A reference's address as given, an upstream document's address, a component's fold |

Against the reference producer's real output, 6,845 components: longest
version 49 characters, name 120, package identifier 140, nothing over 191.

## Columns no query reads

A column is a claim like code: one written, never read, and wanted by nobody
is a defect.

| Column | Read by |
|---|---|
| Which parser read a scan | A person. The document is deleted for a branch, so after a parser changes nothing else says which records need re-uploading |
| Whether this deployment ran the scan | Nothing. Always true; a producer sending its own findings is not built, and a schema assuming otherwise could not take it |
| How large a stored document is | A person asking whether retention is affordable. Derivable only by reading the blobs |
| When an identity was bound to a person | The audit trail for the one decision editing a role cannot undo |
| What sent a refused upload | A person finding which pipeline is broken |
| What a refused document said it was built from | A person, for an out-of-order refusal: what it said the time was |
| What a refused upload hashed to | A person comparing against what the producer sent, and telling one broken document retried from a differently broken one each night |
| Who took an agreement to an advisory back | A person asking who stopped a document. An edit takes agreements back as a side effect, so this is often not who meant to withdraw |
| When an edition of an advisory was written | A person reconstructing what an advisory covered when agreed to; which flaws it named is read from when each was added and removed |

## Limits

| Limit | Detail |
|---|---|
| A value cut to the width is stored cut | The name width is 191 characters, so two identifiers agreeing that far are one issue |
