# Database

The four supported engines, where engine-specific code may live, how a
connection is opened and kept, and the test harness that runs on all four.

Satisfies REQ-03, REQ-71, REQ-73.

## Contents

- [Supported engines](#supported-engines)
- [Engine-specific code](#engine-specific-code)
- [Engine detection](#engine-detection)
- [Connection encryption](#connection-encryption)
- [Connection pool](#connection-pool)
- [Statement preparation](#statement-preparation)
- [PostgreSQL session settings](#postgresql-session-settings)
- [Query builder dialects](#query-builder-dialects)
- [SQLite settings](#sqlite-settings)
- [Test harness](#test-harness)
- [Not built](#not-built)
- [Limits](#limits)

The rest of the area:

| Document | Covers |
|---|---|
| `design-docs/database-migrations.md` | Applying migrations, the baseline, release records, rehearsal, the migration lease, serving during an upgrade |
| `design-docs/database-upgrades.md` | What each release's upgrade migration does |
| `design-docs/database-queries.md` | Query rules the engines impose: quoting, patterns, counts, recursion, collation, text, bulk inserts |
| `design-docs/database-transactions.md` | Replicas, retryable transactions, reads a write depends on, absence and failure |
| `design-docs/database-schema.md` | Indexes, planner statistics, column widths, columns no query reads |
| `design-docs/database-measurements.md` | Benchmark runs behind these rules |
| `design-docs/queue.md` | Background work as rows |

## Supported engines

Four engines are supported and tested (REQ-71).

| Engine | Role | Version floor |
|---|---|---|
| PostgreSQL | Production | 14 |
| MySQL | Production | 8.0 |
| MariaDB | Production | 10.6 |
| SQLite | Development and testing only | 3.35 |

| Rule | Reason |
|---|---|
| A floor is the oldest release series the queries and schema are written against | Raising one refuses deployments, so it is a decision: MySQL 8.0 and MariaDB 10.6 are past upstream end of life and admitted |
| A floor admits every patch release in its series | Patching the server is the operator's responsibility |
| The version compared carries a patch level | PostgreSQL since 10 numbers series and patch, so one comparison orders every engine |
| SQLite serves one replica | It is one file, so a scaled deployment (REQ-03) runs on a server engine |
| MySQL and MariaDB are separate targets | They share a protocol and driver and differ in JSON, sequences, partitioning and collation defaults |

Supporting all four rules out PostgreSQL JSON operators and GIN indexes on
JSON, `RETURNING` (absent from MySQL 8), PostgreSQL full-text search, arrays,
partial indexes and `DISTINCT ON`. `WITH RECURSIVE` works on all four, so a
graph walk has no engine-specific path.

## Engine-specific code

Queries above the database package are written once and run unchanged on
every engine. Engine-specific code lives in these places and no others.

| Location | Reason |
|---|---|
| Schema migrations | Data-definition language differs |
| Connection setup | Driver-specific settings, including how PostgreSQL's statements are sent (§ Statement preparation) and the settings its sessions start with (§ PostgreSQL session settings) |
| Recognizing what an engine reports | Each driver has its own error type. Three questions, each silent when wrong: a lost race worth retrying (REQ-71), a unique constraint refusing a duplicate, a failure from the engine rather than an impossible request |
| Cutting a package identifier's type | No portable function cuts text at a character: PostgreSQL splits it, MySQL and MariaDB take the text before a delimiter, SQLite finds the character's position and cuts there. A chart query groups by the result (`design-docs/analytics-queries.md` § The statement) |
| Cutting a moment to its day | No portable expression yields a day as a number: PostgreSQL casts to a date and subtracts another, MySQL and MariaDB count days from the year zero, SQLite reads its text through the Julian day. A chart query groups open findings by the day or week they opened on it, and the week a day falls in is worked out beside it (`design-docs/analytics-queries.md` § Opened over time) |
| Finding the calendar month a day falls in | No portable expression turns a number of days into a month: PostgreSQL adds the days to a date and cuts it to its month, MySQL and MariaDB take the month's last day from a day counted from the year zero, SQLite moves a Julian day to the start of its month. A chart query groups open findings by the last day of the month they opened in (`design-docs/analytics-queries.md` § Opened over time) |
| Subtracting two moments | No portable expression yields seconds: one engine returns an interval, one a number of days |
| Reading the server's clock | A timestamp follows the session's time zone and each engine's text form; seconds since the epoch are spelled differently on each. The migration lease reads it inside its transactions (`design-docs/database-migrations.md` § Migration lease) |
| Inserting a row another writer may already have written | `ON CONFLICT DO NOTHING` on two engines, `ON DUPLICATE KEY UPDATE` setting the key to itself on two. Never `INSERT IGNORE`, which also stores a value cut to fit, a dangling reference or a missing value as a warning. Only for a table of facts, where two writers agree |
| The job queue's locking | The one application file outside the database package, because the queue owns the statement |
| The migration runner: its lease, the catalog it asks, the record of a change and its pool | Each engine's catalog is its own (`design-docs/database-migrations.md` § Migrations). A SQLite holder renews on the migration's one connection, so it stops on no time, and a look there asks whether a writer holds the file. MySQL and MariaDB commit each schema change alone, so only they keep a record of a change before its first statement. SQLite migrates on a pool of one; the three servers refuse a pool of one (`design-docs/database-migrations.md` § Migration lease) |
| Typing a composed expression as a moment | A `CASE` over bound values is untyped and PostgreSQL refuses it in a timestamp column. PostgreSQL casts to a zoned timestamp, MySQL and MariaDB to a six-digit datetime, SQLite to nothing |
| The test harness | It names each engine to choose a connection and report which ran, never to write a query |
| Seeing a seam's rival wait on a lock | No portable statement reports another session's lock wait. PostgreSQL's activity view names the wait; InnoDB lists a transaction waiting, joined to its session for the database, since other binaries hold databases on the same server |
| Bounding a lock wait, reading that the bound passed, and naming the sessions with a transaction open | Each engine names the bound and reports its passing differently, and lists open transactions in a catalog of its own. MySQL and MariaDB's bound belongs to the session, so it is put back |
| Leasing the harness's slots | A named lock on MySQL and MariaDB, a numbered advisory lock on PostgreSQL, each held for the connection |
| Numbering the rows of one insert on MySQL | MySQL reports only the first identifier; the rest are counted in the server's step, read from the inserting session. The branch asks which statements the dialect can write |
| Writing a batch whose identifiers nobody reads | PostgreSQL takes one array a column; the others take a list of rows (`design-docs/database-queries.md` § Bulk inserts) |
| Counting the statements a server holds prepared | A test of connection setup. PostgreSQL lists them in its catalog; MySQL and MariaDB count them in session status, in two different schemas |
| Listing the harness's own databases | PostgreSQL's information schema describes only the connected database |
| Listing the tables of the harness's SQLite schema | SQLite keeps its schema in its own catalog |
| Commit durability on the harness servers | A global setting on MySQL and MariaDB. PostgreSQL takes it per session in the connection string |
| Refreshing planner statistics before a measurement | A measurement queries seconds after a bulk load, before a server's own refresh. It asks as a start does |
| Emptying a database for a measurement | PostgreSQL truncates every table in one statement; MySQL and MariaDB one table a statement, with foreign key checks suspended. SQLite copies a migrated file. `design-docs/build-tests.md` § Measurement databases has the measurement |
| Stopping a measured statement past its cap | A driver giving up leaves MySQL and MariaDB running it on the server; each engine names its sessions' running statements in its own view |
| Reading a table's layout beside a measurement | PostgreSQL keeps pages and column correlation in its catalogs; MySQL and MariaDB report size through the information schema, in bytes of a page size each server sets |
| Lifting the time bounds on a snapshot | PostgreSQL ends a session idle inside a transaction, and from version 17 a transaction past a length, each by a server setting; a snapshot sits idle while its file is written and lasts as long as the file. The settings are read from the server's own list, which holds only the ones it knows. MySQL and MariaDB end any session idle past `wait_timeout`, in a transaction or not; its default of eight hours is far past the export ceiling, it is left as the server sets it, and a server set below the two-minute stall bound cuts a file. MariaDB also ends a transaction idle past `idle_transaction_timeout` or `idle_readonly_transaction_timeout`, both off by default; it has no setting scoped to one transaction, so they are left as the server sets them, and either set below the stall bound cuts a file |
| Refreshing planner statistics in a deployment | `ANALYZE` on PostgreSQL after taking the table's lock with `NOWAIT` in the same transaction, `ANALYZE TABLE` under a bound on lock waits on MySQL and MariaDB, each table named from the catalog. SQLite is asked at start, after an upgrade and after every scan (`design-docs/database-schema.md` § Planner statistics) |
| Reading the planner's estimate of a table in a test | PostgreSQL's catalog, InnoDB's statistics tables, SQLite's own table |
| Reading the schema as written in a schema test | SQLite alone hands back each statement as typed, and lists a table's indexes with their columns, through its own catalog |
| Reading a session's SQL mode in a test of connection setup | MySQL and MariaDB hold it in a session variable |
| A test choosing which engine it runs on | Allowed anywhere: it selects an engine and branches no query |
| A release's upgrade | Changing an existing table is spelled per engine (`design-docs/database-upgrades.md` § Release upgrades). The catalog is asked which indexes, columns and foreign keys a table holds |
| When PostgreSQL vacuums the finding table | A storage setting of PostgreSQL's alone (`design-docs/database-schema.md` § Indexes) |
| Asking each engine what words it reserves | Each publishes them somewhere of its own. It regenerates the quoting gate's word list and is not a query the application runs |
| Rehearsing an upgrade | The rehearsal makes its database as a file on SQLite, and on a server engine on a server it starts with that engine's settings, or beside one somebody named. It is a tool and runs no application query |

| Rule | Reason |
|---|---|
| `make confined` refuses a dialect named outside the allowed paths | A hand-kept list grows silently |
| The allowed paths are `internal/database/`, `internal/queue/claim_locking.go`, `internal/dbtest/`, `internal/tools/confined/`, `internal/tools/reserved/` and `internal/tools/rehearsal/` | A directory passes any branch inside it, so the row naming that branch here is kept by review |
| It reads tests | A branch in a test is a branch. An engine named to choose which engine runs is let past, and so is what runs inside a test's closure for one engine |
| A function of the package every reference to which runs on one engine runs there too | A closure handed to that call by name, or a helper called only from inside one, is the same code moved out of line. References match by name across the package's files, so a shadowing name keeps the function read |
| It looks for the branch: engine constants under any name the database package is imported as, an engine compared as a value or by its name, driver error types, the query builder's upsert spellings, written as SQL or as its conflict clause, a handle asked which engine it is, and SQL only some engines accept | |
| It looks for each engine's own catalog, statistics, functions and settings | PostgreSQL's `pg_` names and casts, MySQL's and MariaDB's two schemas, InnoDB's tables and `@@` session variables, SQLite's `sqlite_` tables and pragmas, with or without a schema before them |
| An engine's role, asked through the database package's own question, is not a branch | Whether an engine serves production is an answer that package gives; the dialect stays inside it |
| It refuses a path it allows and the allowed-paths row does not name, and one the row names that it does not allow | The gate holds the paths and this table the reasons |

## Engine detection

| Rule | Reason |
|---|---|
| The server is asked what it is, whatever the URL says | A MySQL-protocol connection may be MySQL or MariaDB. Believing the URL applies the wrong floor. MariaDB names itself in its version string |
| PostgreSQL's version is read from its version number setting, never its version sentence | A pre-release names its version with no dot, and the first dotted number in the sentence is the compiler's |
| A server below the floor stops the process at start, naming the version found and the version required | Otherwise it fails later, in whichever query first needs what the server lacks |
| The connection is asked what encryption it negotiated | It stops a start only where the deployment requires encryption (§ Connection encryption) |

## Connection encryption

Neither driver reports what it negotiated. One negotiates where the server
offers; the other connects in cleartext unless asked.

| Rule | Reason |
|---|---|
| By default a connection is encrypted where the server offers it, cleartext where it does not, with no certificate checked | The same on every engine |
| What a URL says about the transport is left as written | The default is a floor, never an override |
| The negotiated outcome is logged beside the engine and version | A production engine in cleartext is warned about by name, with the setting that fixes it |
| A deployment may require encryption, and a start whose connection lacks it is refused | Taking what the server offers remains the other choice |
| Required is asked of the connection, never read from the URL | A server may ignore what was asked |
| Required is imposed on every connection the pool opens | A transport that can fall back (`sslmode` `prefer` or `allow`, `tls=preferred`, or none named) is replaced by one that cannot. One asking for cleartext, or `allowFallbackToPlaintext` true, is refused. A MySQL value is read as the driver reads it: any case, 0 and 1 as false and true |
| A PostgreSQL URL naming no mode is judged by `PGSSLMODE` | The driver takes the environment's mode there. A mode is appended only where that one is weak, so `verify-full` is never replaced |
| A PostgreSQL key is read as the driver reads it | Decoded, last value of a repeat wins, every repeat judged. A pair the URL parser cannot read is refused, naming the setting |
| A MySQL connection string's settings are found where the driver finds them | After the first `?` following the last `/`. Its password is not escaped and may hold both |
| The driver's parsed configuration is the last word on PostgreSQL | It merges a service file above the environment and under the URL, which can supply a mode the URL does not show. Every attempt it makes, first and each fallback, must be encrypted |
| A server that will not say is refused under required | |
| Required against SQLite is refused | A file opened directly has no connection to encrypt |

## Connection pool

A far end gone without a FIN or an RST (a firewall dropping an idle flow, a
load balancer timeout, a failover) leaves a socket the pool hands out and a read
blocked about fifteen minutes, silently. Go's pool never validates a connection
before handing it out, so no connection stays idle long enough to be killed.

| Setting | Default | Reason |
|---|---|---|
| Idle timeout | 1 minute | Shorter than the shortest idle timeout in the path: firewall, load balancer or server |
| Lifetime | 30 minutes | Connections redistribute after a failover |
| Max open | 25 | Unbounded, a burst opens more than the server permits, and PostgreSQL is expensive per connection |
| Max idle | 25 | Go's default of 2 churns connections under moderate load |

Go's cleaner runs at most once a second, so an idle timeout below a second
reaps no faster.

## Statement preparation

| Rule | Reason |
|---|---|
| A PostgreSQL statement is parsed as the unnamed statement, described, and run | Nothing is kept on either side. Prepared and kept, 512 statements held 2,957 MB a connection in the server and 16 held 88 MB; this holds 3 MB |
| Results come back in the binary encoding | A moment read as text carries the session's zone and date style: a session fourteen hours east dates a late-evening moment a day late, and a month-first date style is not read at all |
| MySQL and MariaDB are sent the text alone | Their driver prepares only a statement with parameters, and the builder sends none |

The query builder writes every value into the statement text, so no two
statements share a text and a statement cache never hits. Describing costs one
round trip a statement, 20 ms on the findings list
(`design-docs/database-measurements.md` § Statement preparation modes).

A test asks each server how many statements it holds prepared for one
connection before and after a query and an insert. Another stores a moment and
reads it back on sessions set fourteen hours east and to a month-first date
style.

## PostgreSQL session settings

| Setting | Value | Reason |
|---|---|---|
| `enable_memoize` | `off`, set as each connection opens, unless the database URL names it | The planner sizes its per-key lookup cache from the average rows a key holds. A kernel's occurrence identity holds thousands of issues where the average is six: with an upgrade planned over a kernel's 6,000 issues, the findings list under any decision filter gave no answer in two minutes, and answers in under a second without the cache. A burndown costs about a sixth more without it (`design-docs/findings-measurements.md` § A planned kernel) |

| Rule | Reason |
|---|---|
| Set by a statement after the connection opens, never as a startup parameter | A server without the setting refuses a startup parameter naming it before the version floor is read, and so does a pooler passing only parameters it knows |
| Skipped on a server below release 14 | The setting does not exist there; the floor then refuses the server by its version |
| Under transaction or statement pooling, the database carries it | The statement lands on whichever server connection ran it |

A test reads the setting back on a fresh session and on one whose URL turns it
on.

## Query builder dialects

The query builder speaks to each engine through a dialect, which caches every
model's reflected table.

| Engine | Dialect | Reason |
|---|---|---|
| PostgreSQL, SQLite | One for the process, shared by every handle the database package opens or wraps | Its cache is built under its own lock and never changed after, and it reads nothing from the connection. One per handle reflects every model again for each handle, and a SQLite test opens a handle of its own: under the race detector the finding package takes 57 to 59 s of processor time with one per handle against 42 to 45 s shared |
| MySQL, MariaDB | One per handle | Its initialization asks the server its version and turns on what MariaDB and each MySQL release accept, in that dialect alone |

## SQLite settings

| Setting | Reason |
|---|---|
| The configured pool, as on the servers | In WAL mode readers block neither each other nor the writer. On one connection eight requests from one home page took 12.5 s together, and 4.4 s for the slowest alone |
| One connection to an in-memory database | Each connection to one opens a database of its own |
| Every transaction takes the write lock as it begins | A deferred one that reads then writes fails at once behind a later commit, ignoring the busy timeout |
| A busy timeout of a minute | Writers take turns on one write lock. The longest writer, a scan's apply, took 26.1 s for 321,067 findings |
| One connection while migrating | A migration's connection settings must reach its transaction (`design-docs/database-migrations.md` § Migration lease) |
| One connection in the test harness | A read through the root handle inside a transaction then waits on the held connection and the test's deadline reports it. On a wider pool it answers from outside the transaction, silently |
| Write-ahead log, synchronous NORMAL | A scan applies hundreds of thousands of rows. A process crash loses nothing; a power loss can lose the last commits, never consistency |
| Planner statistics refreshed at start, after an upgrade and after every scan | SQLite gathers none unless asked. On 361,429 findings the review queue took 4.1 s and the list of what is running out 2.5 s without them, 0.08 s and 0.13 s with them, and a whole analysis 0.66 s. After every scan, because a scan changes how rows divide: analyzed only on growth, the findings list took 2.1 s instead of 0.57 s. Sampling the first rows of each index took 71 ms and misjudged which findings were assigned |
| A connection lives a minute, and a refresh closes the idle ones | A connection reads statistics when it opens and never again. Across a refresh the review queue took 4.1 s on every connection but the one that analyzed |

The pragmas are set on the connection string, and a URL's own pragma replaces
the one of its name. The driver runs the list sorted, `busy_timeout` first and
the rest by their text, so two entries for one name run in an order neither
chose. The test harness sets `synchronous(OFF)`.

## Test harness

The harness runs a test against every database available to it. SQLite always
runs; a server runs when the environment points at it and is skipped with the
reason otherwise. CI provides all four and checks that all four ran.

The schema is built once per test binary. On SQLite a file is migrated on first
use and copied per test; on a server the binary leases a slot of the schema and
its database for as long as it runs, and the database is kept for the next
binary (`design-docs/build-tests.md` § Test databases).

| Rule | Reason |
|---|---|
| The SQLite template is kept in the user's cache directory, readable by nobody else | Its name derives from readable files, so in a shared temporary directory another user could plant it first |
| A harness call that cannot run beside the others says why | The testing package otherwise panics on a second call in one test function, or one after setting the environment |
| An engine left out is skipped with the reason, and a test holds the harness to it | |

| A test pins | Runs on |
|---|---|
| What a query returns, hides, conflicts on or spells | Every engine |
| Routing, authorization mapping, or a response's shape | SQLite and PostgreSQL |

The line is drawn at SQL, not at the package: a handler test that pins a query
runs on all four. A handler test on two engines leaves its store's query shapes
(an escaped `LIKE`, a case-folded `IN`, a conditional update) to store tests on
every engine.

The harness offers a handle whose `COMMIT` can be made to fail.

| Rule | Reason |
|---|---|
| It refuses a stated number of commits in the words the lost-race check matches, rolling the work back | Nothing else produces a cluster's refusal at commit |
| A hook runs between the refusal and the retry | Where a test puts what another worker did meanwhile |
| A test asserts both directions | A value from the rolled-back attempt does not survive, the work still happens, and the path committed something the handle could refuse. A write outside a transaction passes every other assertion |
| It is SQLite underneath, with the usual pragmas | The retry is driven by a synthesized error, which does not vary by engine. Foreign keys are enforced |

The harness owns the seams that put a writer or a failure at one point.

| Seam | What it does |
|---|---|
| A rival after a read | Arms once a statement reads one table and starts another writer before the next statement writing a second, waiting a bounded time. A rival blocked on a held lock lands at commit, and the wait ends once the server reports a session of the test's database waiting on a lock. A rival that never ran fails the test. Skipped on SQLite |
| A rival after a select | Arms once a select reads one table and starts another writer before the next statement, reaching the gap between two reads a write depends on. The wait ends as a rival after a read's does. A rival that never ran fails the test. Skipped on SQLite |
| A failing statement | The armed statement runs on an ended context, so its failure carries a cancellation a test can tell apart |
| A hidden table | Renamed away and put back when the test ends, however it ends |
| A closed database | Opened and closed, so every call fails. A missing database is refused by a different arm |

The suite pins:

- Every engine is identified and its version parsed
- MariaDB is told from MySQL by asking the server
- A server below the floor is refused, against a real old server
- Migrations apply and are idempotent on every engine, and a database ahead of the binary is refused
- One claimant holds the migration lease at a time on every engine, raced from two pools, and a waiter names the holder and when its lease lapses
- A holder whose lease another instance takes stops before its next statement, and its migration fails
- Reading the schema version changes no schema

## Not built

Nothing is purged and nothing is partitioned. REQ-73 has high-volume history
aged out by dropping partitions, exported to a compressed file first. No table
is partitioned, no retention pass runs, and nothing exports rows. The only
deletion of old data is expired sessions, a plain conditional delete. The column
to partition on and the granularity are open; nothing else in the design rests
on partitions.

## Limits

| Limit | Detail |
|---|---|
| Queries are not bounded | No statement timeout and no driver read timeout. A bound kills legitimate slow work, a large report or an ingest over tens of thousands of components, and would cut a migration part way |
| Connections are not validated on checkout | There is no hook. A validation helper with a short deadline serves callers that would block on a dead connection, readiness among them; it costs a round trip and says only that a connection was alive a moment ago |
| A SQLite write waiting on the write lock ignores its request's context | A write given 300 ms waited out 55 s, holding its goroutine and connection. The driver offers no busy handler, and queuing writes in the process would miss every write outside a transaction |
| PostgreSQL compiles a plan priced past its default `jit_above_cost` of 100,000 | Server settings are left at their defaults but for § PostgreSQL session settings, so a 30 ms statement can spend 150 ms compiling. A group condition in `HAVING` is the known case, asked over the grouped statement instead (`design-docs/triage-decisions.md` § Act placement) |
| Timestamp semantics differ between engines | Moments are stored in UTC with explicit types |
