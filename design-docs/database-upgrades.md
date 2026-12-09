# Database upgrades

What each release's upgrade migration does to the schema and the rows, and
the checks each runs on the four engines. `design-docs/database-migrations.md`
holds the chain they sit in.

Satisfies REQ-72.

## Contents

- [Release upgrades](#release-upgrades)
- [The v0.16.0 upgrade](#the-v0160-upgrade)
- [The v0.17.0 upgrade](#the-v0170-upgrade)
- [The v0.18.0 upgrade](#the-v0180-upgrade)
- [Limits](#limits)

## Release upgrades

Each release after v0.15.0 that changes the schema carries one migration that
changes the previous release's schema into its own and moves the rows with it,
forward only (REQ-72). A database applies the ones after its own release; a
fresh install makes the baseline and applies every one. They are shaped as
every migration after 1.0 will be.

| Rule | Reason |
|---|---|
| Every table and index is made by the release's own statement | The release's declaration of each table it creates or changes sits beside its migration, with its reasoning. A column it adds is declared as that statement declares it. The migration writes the order, the rows, and how an existing table changes on each engine |
| One transaction of its own, outside the migration library's | SQLite's foreign keys are switched off before a transaction begins, and moved rows are read back by name |
| Not retried in place | It opens its transaction directly, not through the retrying helper. On PostgreSQL and SQLite a lost race fails it and the next start runs it whole; on MySQL and MariaDB it leaves the schema part changed |
| PostgreSQL, MySQL and MariaDB alter a table where it stands | A column every row fills is added with a default and the default dropped: declared as the release declares it, with no row rewrite |
| SQLite rebuilds a table it cannot alter | It cannot drop a default or change nullability. A replacement is made by the release's statement, rows copied by column name with their identifiers, the original dropped, the replacement renamed. Indexes from other migrations are read from the catalog first and made again |
| SQLite's foreign keys are off while it rebuilds | Dropping a referenced table is refused otherwise. The setting is ignored inside a transaction, so it is made before one, and every reference is checked before commit |
| Rows written with their own identifiers keep them, and PostgreSQL's identity is moved past them | References still land. The other three move on the insert |
| A column added is last in its table on the three servers | A rebuilt SQLite table has it where declared. No query reads a column by position |
| Changing a table is spelled per engine | PostgreSQL drops a uniqueness rule or a foreign key as a constraint; MySQL and MariaDB drop the index or the foreign key, name the table an index is dropped from, and refuse to drop a column a foreign key names |
| On MySQL and MariaDB a failure part way is recovered from a backup | Each statement commits as it runs and no version is recorded. The operator page says to take one first |

## The v0.16.0 upgrade

Migration 50. Two indexes are made again, holding more columns, one index
is made, and one column's rows change.

| Table | Change |
|---|---|
| `finding` | A fix state that is absent or empty is written as `unknown`, except on a code finding, where what upstream did does not apply. A flaw recorded here stored none, which no fix state filter matched (`design-docs/findings-flaws.md` § Builds and occurrences) |
| `finding` | The group index holds the deadline, the fix state and the fix date, last, so it holds every column deadline compliance groups a build's findings by, and every column the burndown's moments read (`design-docs/analytics.md` § Computed on demand) |
| `finding` | The occurrence index holds the visibility and the component after the row, so the effort report reads the findings at each decided occurrence from it alone (`design-docs/database-schema.md` § Indexes) |
| `finding` | An index on the occurrence identity, the issue and the closing time (`design-docs/database-schema.md` § Indexes) |

Each index is dropped and made again, so an upgrade stopped between the two
makes it, and a fix state already written is left as it is.

| Check, on each engine | What it holds |
|---|---|
| A v0.15.0 database holding findings with no fix state, an empty one and `fixed`, and a code finding with none | The first two read `unknown`, the third `fixed`, and the code finding still none |
| A v0.15.0 database | Upgraded, the table built as declared |
| The same, upgraded and run again with its version unrecorded | Upgraded the same |
| A v0.15.0 database whose upgrade fails at its last step, on PostgreSQL and SQLite | The schema, the fix states and the version applied left as v0.15.0 left them |

## The v0.17.0 upgrade

Migration 51. One table gains two columns, a reference and an
index.

| Table | Gains |
|---|---|
| `scan_run` | The upload the run was the first of its build to read, null where none, referencing the upload with no cascade, as the replaced inventory a check read does (`design-docs/ingest.md` § The upload a run read) |
| `scan_run` | Whether the run recorded which upload it read, false for every run stored before. A default, never a fill: what such a run read is not known, and arrival times are never read as an answer |
| `scan_run` | An index on the upload, for the question each run's start asks and for the reference's check as a failed upload is removed |

Each column is added where the table lacks it, and the index and the
reference made where missing, so a start that stopped part way finishes. MySQL
and MariaDB refuse to drop an index a foreign key leans on, so the index is
never made again over itself. SQLite adds the reference with the column, since
it adds no constraint to a table that stands.

| Check, on each engine | What it holds |
|---|---|
| A v0.16.x database | Upgraded, the table built as declared |
| The same, upgraded and run again with its version unrecorded | Upgraded the same |
| A v0.16.x database holding a run | The run names no upload and reads as having recorded none |
| A v0.16.x database whose upgrade fails at its index, on PostgreSQL and SQLite | The schema and the version applied left as v0.16.x left them |

## The v0.18.0 upgrade

Migration 52, untagged. Three tables gain columns.

| Table | Gains |
|---|---|
| `product` | The package identifier prefixes naming the product's own operating system packages, one to a line: empty where it names none, null where unset (`design-docs/findings-installed.md` § Packages built elsewhere) |
| `graph_node` | The apt repository the build stated a Debian package was installed from, and its suite and component, both null where none was stated (`design-docs/remediation-currency.md` § Apt repositories) |
| `finding` | The package whose newer version is the fix to take, null where the fixed version is the component's own (`design-docs/findings-installed.md` § Newer packages) |

Each column is added where its table lacks it, so a start that stopped before
recording its version, or between two columns on MySQL and MariaDB, finishes.
Each is nullable with no default, so SQLite adds it in place. Every product it
reaches is left unset, so the upgrade judges no finding differently: nothing is
judged through a package until an administrator sets a product's own packages.
Every node states no apt repository until its build is scanned again, and no
finding names a package to take until a run judges it.

| Check, on each engine | What it holds |
|---|---|
| A v0.17.x database | Upgraded, the table built as declared |
| The same, upgraded and run again with its version unrecorded | Upgraded the same |
| A v0.17.x database holding a product | The product's own packages are unset |
| The same, stopped between the graph node's two columns | Upgraded, the table built as declared |
| A v0.17.x database holding a node | The node states no apt repository |
| A v0.17.x database holding a finding | The finding names no package to take |

## Limits

| Limit | Detail |
|---|---|
| A database a release before v0.15.0 built is not upgraded | The baseline makes v0.15.0's schema and no migration here reads an earlier one. v0.16.1 upgrades one v0.14.0 built first, v0.15.1 one v0.13.0 built, v0.14.0 then v0.16.1 one v0.12.0 built, v0.13.0 then v0.15.1 one v0.10.x or v0.11.0 built, v0.12.0, v0.14.0 then v0.16.1 one v0.9.0 built, and v0.10.2, v0.13.0 then v0.15.1 an earlier one, after v0.8.0 and v0.6.0 where its version needs them (`design-docs/database-migrations.md` § The baseline) |
