// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package currency

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/background"
	"github.com/nexthop-ai/openpsirt/internal/bound"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/markdown"
	"github.com/nexthop-ai/openpsirt/internal/outward"
	"github.com/nexthop-ai/openpsirt/internal/queue"
	"github.com/nexthop-ai/openpsirt/internal/setting"
	"github.com/nexthop-ai/openpsirt/internal/vercmp"
)

// StaleAfter is how long an answer stands before it is asked again.
//
// A day. The question is whether upstream has released since a flaw was
// disclosed, which is a thing that changes on the order of days, and asking
// every hour would put a deployment's whole component list through the public
// indexes for an answer that had not moved.
const StaleAfter = 24 * time.Hour

// UnknownAfter is how long we leave alone a package the index has never heard
// of.
//
// Much longer, because the answer almost never changes. A component an index
// does not know is a private module, an internal fork, or something vendored
// from a git URL, and none of those becomes published next week. Asking daily
// would put thousands of permanently unanswerable questions at free services
// run by other people, which is how a caller ends up rate-limited and deserves
// to be. A month still notices the rare package that does get published, and
// still recovers from an index that was having a bad day in a way that looked
// like "never heard of it".
const UnknownAfter = 30 * 24 * time.Hour

// mostPerPass bounds one cycle.
//
// A first run against a real image has thousands of components in these
// ecosystems and no answer for any of them. Asking all of them at once is a
// burst at somebody else's index that looks exactly like abuse, so a pass takes
// a slice and the next pass takes the next — a backlog drains over hours, and
// nothing here needs it sooner.
const MostPerPass = 200

// betweenAsks is the pause between one index request and the next.
//
// Deliberate politeness rather than a rate limit we were given: these are free
// public services, and a tool that walks them as fast as it can is the reason
// they end up needing one.
const betweenAsks = 250 * time.Millisecond

// Refresher fills in what upstream has released, for components we build
// ourselves.
type Refresher struct {
	db bun.IDB
	// Index returns the asker for an ecosystem, or nil where there is none.
	// A field rather than a call so a test can answer without a network, which
	// is the only way to test this at all: the real ones are somebody else's
	// service and their answers change.
	Index  func(ecosystem string) Asker
	logger *slog.Logger
	// Pause is how long to wait between one request and the next. A field so a
	// test does not spend a real second being polite to a fake.
	Pause time.Duration
	// Now is the clock, so a test can ask what happens a month from now
	// without waiting a month.
	Now func() time.Time
	// Ours is what this deployment calls its own, from its publisher
	// namespace and whatever else it stated. The roots a scan was about are
	// added per pass rather than held here, because a product declared this
	// morning is one whose name should not leave this afternoon.
	//
	// The zero value holds nothing back, which is a deployment that has
	// configured no publisher and scanned nothing published under a namespace.
	Ours Ours
	// Apt reads a third-party apt repository's index, or nil where none is
	// read, which leaves every Debian package out of the pass.
	Apt *AptIndexes
	// leases is how the replicas decide which of them asks. replica names this
	// one in the lease it takes, and interval is how long it is taken for —
	// remembered by Run so the pass can take it again as it goes rather than
	// guessing at its own length.
	leases   *queue.Leases
	replica  string
	interval time.Duration
}

// NewRefresher returns a refresher over db, asking the real public indexes as
// whichever replica this is.
//
// The name identifies this replica in the lease. Every replica runs this pass,
// and only the one holding the lease asks anything.
//
// A Debian package's own apt repository is reached anywhere outside this
// network and outside what excluded names, because an inventory chose it
// (REQ-69).
func NewRefresher(db *bun.DB, logger *slog.Logger, replica string, ours Ours,
	excluded outward.Excluded) *Refresher {
	client := New()
	return &Refresher{
		db: db, Index: client.For, Apt: NewAptIndexes(excluded), logger: logger,
		leases: queue.NewLeases(db), replica: replica,
		Pause: betweenAsks, Now: time.Now, Ours: ours,
	}
}

// betweenCycles is how often the pass looks where the caller says nothing.
//
// Not the pause between one request and the next, which is betweenAsks: this
// is the gap between one slice of components and the following one.
const betweenCycles = time.Minute

// Run asks, forever, until the context ends.
//
// The setting is read each cycle rather than at startup, so turning this on
// takes effect without a restart — and, more to the point, so does turning it
// off. This asks a public index rather than an address somebody configured,
// and an operator who decides that was a mistake should not have to redeploy
// to stop it.
func (r *Refresher) Run(ctx context.Context, interval time.Duration) {
	// Handed back once the last cycle has ended, so the next replica asks
	// without waiting out the lease.
	r.leases.RunLeased(ctx, queue.Leased{
		Name: AskingLease, Holder: r.replica, Interval: interval, Fallback: betweenCycles,
		Failing: "asking what upstream has released", Logger: r.logger,
	}, func(ctx context.Context) error {
		on, err := r.enabled(ctx)
		switch {
		case err != nil:
			return fmt.Errorf("read whether to ask upstream: %w", err)
		case !on:
			return nil
		}
		// One replica asks. These are free public services run
		// by other people, and the politeness this pass is
		// built around — 200 at a time, a quarter-second apart
		// — is a rate per deployment, not a rate per replica.
		// Three replicas each keeping to it would be three
		// times the traffic at somebody else's expense, and
		// would spend two thirds of it asking questions
		// another replica had already answered.
		//
		// A cycle that does not get the lease does nothing and
		// tries again next time, which is the right answer for
		// a pass whose work is never urgent: whoever holds it
		// is doing it.
		r.interval = interval
		mine, err := r.asking(ctx, interval)
		if err != nil {
			return fmt.Errorf("decide which replica asks upstream: %w", err)
		}
		if !mine {
			return nil
		}
		// A failure is logged and carried on. An index having a bad day is
		// not a reason to stop asking about everything else, and this
		// answer is an extra rather than something the rest depends on.
		asked, err := r.Once(ctx)
		if err == nil && asked > 0 {
			r.logger.Info("asked upstream what it has released", "components", asked)
		}
		return err
	})
}

// asking reports whether this replica is the one that asks this cycle.
//
// The lease covers several cycles rather than one, and is taken again inside
// the pass as well as at the top of it. A pass is 200 components of one or
// more requests each, with a timeout on every request, which can run far past
// five intervals. A lease that lapsed mid-pass would hand the pass to a
// second replica while the first still asks — which is the thing a lease
// exists to prevent, and the asking is at somebody else's expense.
//
// Taken again rather than sized larger, because how long a pass takes is not
// a number anybody can name: it depends on an index this deployment does not
// run.
func (r *Refresher) asking(ctx context.Context, interval time.Duration) (bool, error) {
	if r.leases == nil {
		// Nothing to coordinate with. A refresher built without leases is one
		// a test drives directly, where there is one of it by construction.
		return true, nil
	}
	return r.leases.Take(ctx, AskingLease, r.replica, queue.LeaseFor(interval))
}

// AskingLease names the work of asking the public indexes what has been
// released, so that one replica does it.
const AskingLease = "upstream.currency"

// enabled reports whether this deployment has turned asking on.
func (r *Refresher) enabled(ctx context.Context) (bool, error) {
	return setting.NewStore(r.db).Switch(ctx, setting.UpstreamCurrency, false)
}

// stale is one component due a question.
type stale struct {
	ID   int64  `bun:"id"`
	Purl string `bun:"purl"`
	// apt is where a Debian package says it was installed from: the newest
	// open node's identifier, apt repository and suite. Empty for every
	// other component.
	apt aptStated
}

// aptStated is what one node states of where a Debian package came from.
type aptStated struct {
	ComponentID int64  `bun:"component_id"`
	Purl        string `bun:"purl"`
	Repository  string `bun:"apt_repository"`
	Suite       string `bun:"apt_suite"`
}

// Once asks about one slice of components and records what came back.
//
// Returns how many were asked about, which is how the caller knows whether a
// backlog is still draining.
func (r *Refresher) Once(ctx context.Context) (int, error) {
	// The ecosystems whose index had a bad day this pass. Their components
	// stay due and are left out of the window for the rest of it: a failing
	// index is asked once a pass rather than once per component, and a
	// window full of never-asked components from an index this deployment
	// cannot reach does not hold back every other ecosystem behind it.
	failing := map[string]bool{}
	if r.Apt == nil {
		failing[aptEcosystem] = true
	}
	// The apt repositories and suites with an index that had a bad day this
	// pass, as an ecosystem's index failing is: every repository is its own
	// host, so one failing leaves the others asked.
	failingApt := map[aptSource]bool{}
	due, err := r.due(ctx, failing, failingApt)
	if err != nil {
		return 0, err
	}
	// Read once for the pass rather than once per component. It is one
	// statement over the roots, and the answer cannot change part way through
	// a pass in any way that matters: a product declared during it is held
	// back from the next one, a few minutes later.
	roots, err := RootOwners(ctx, r.db)
	if err != nil {
		return 0, fmt.Errorf("read who publishes what was scanned: %w", err)
	}
	ours := r.Ours.With(roots...)
	// What an index said, by the name asked. A component row is one version,
	// and the question is about the package, so every version in the window
	// takes the one answer rather than asking the same name again.
	answered := map[string]Latest{}
	// What each apt index answered, read once a pass however many of its
	// packages are due: the newest version of each package it lists, or the
	// refusal that stands for all of them. A suite's Release file is held
	// under the suite with no component, which no index has.
	indexes := map[AptIndex]aptAnswer{}
	asked, at := 0, 0
	renewal := queue.NewRenewal(func(ctx context.Context) (bool, error) {
		return r.asking(ctx, r.interval)
	}, queue.LeaseFor(r.interval), r.Now)
	for len(due) > 0 {
		component := due[0]
		due = due[1:]
		if ctx.Err() != nil {
			return asked, nil
		}
		// The lease is asked for again as the pass runs, rather than sized
		// from a guess at how long the pass will take. It also stops a pass
		// that has already lost the lease from going on asking: two replicas
		// asking is the thing the lease exists to prevent, and the asking is
		// at somebody else's expense.
		switch mine, err := renewal.Keep(ctx); {
		case err != nil:
			return asked, fmt.Errorf("keep the lease on asking upstream: %w", err)
		case !mine:
			return asked, nil
		}
		at++
		// Read every time round rather than once per cycle. A pass is up to
		// 200 components of one or more requests each, so reading it only at
		// the top leaves an operator who has just turned this off waiting the better
		// part of an hour while it keeps talking to the network — which is the
		// one thing the setting exists to stop.
		on, err := r.enabled(ctx)
		if err != nil {
			// Reported rather than read as "turned off", so a pass that
			// stops because it cannot read the setting is told apart from
			// one an operator turned off.
			return asked, fmt.Errorf("read whether asking upstream is on: %w", err)
		}
		if !on {
			return asked, nil
		}

		// A name of ours never leaves, and is still answered. Recorded
		// exactly as an unanswerable one below is, and for the same reason:
		// left unrecorded it would stay due for ever, and the window takes
		// the never-asked first, so it would hold the head of every pass
		// afterwards with the components behind it never reached. What tells
		// the two apart afterwards is the same list applied again, which is
		// what the report of what was held back is.
		//
		// Anything an index said is dropped. It was obtained by sending
		// this name, which is the thing that stops here. Kept, the version
		// stays on the screen with nothing that will ever refresh it, the
		// component never reaches the report of what was held back, and the
		// row goes stale in a day rather than in thirty — so it takes one of
		// the two hundred slots every day for ever and sends nothing.
		if ours.HeldBack(component.Purl) {
			if err := r.forget(ctx, component.ID); err != nil {
				return asked, err
			}
			continue
		}

		if component.apt.Repository != "" {
			latest, err := r.aptLatest(ctx, component.apt, indexes)
			if err != nil && !errors.Is(err, ErrUnknown) && !errors.Is(err, ErrUnaskable) {
				if ctx.Err() != nil {
					return asked, nil
				}
				// A bad day at a repository leaves its packages due for the
				// next pass, as a failing index does its ecosystem, and the
				// window is read again without them.
				r.logger.Warn("an apt repository did not answer",
					"package", component.Purl, "error", err)
				failingApt[aptSource{component.apt.Repository, component.apt.Suite}] = true
				if left := MostPerPass - at; left > 0 {
					if due, err = r.due(ctx, failing, failingApt); err != nil {
						return asked, err
					}
					if len(due) > left {
						due = due[:left]
					}
				}
				continue
			}
			if errors.Is(err, ErrUnaskable) {
				r.logger.Warn("an apt repository will not answer about this package",
					"package", component.Purl, "error", err)
			}
			if err := r.record(ctx, component.ID, latest); err != nil {
				return asked, err
			}
			asked++
			continue
		}

		// A question with nowhere to send it is still answered. Unrecorded, a
		// component whose ecosystem has no index stays due for ever, and `due`
		// takes the oldest 200 with never-asked first, so on an image where
		// such components outnumber the askable ones the window fills with rows
		// nothing writes and the pass asks upstream about nothing at all.
		ecosystem, name, ok := Asked(component.Purl)
		if !ok || r.Index(ecosystem) == nil {
			if err := r.record(ctx, component.ID, Latest{}); err != nil {
				return asked, err
			}
			continue
		}

		if latest, known := answered[ecosystem+"/"+name]; known {
			if err := r.record(ctx, component.ID, latest); err != nil {
				return asked, err
			}
			continue
		}
		latest, err := r.Index(ecosystem).Latest(ctx, name)
		switch {
		case err == nil:
		case errors.Is(err, ErrUnknown):
			// The index has never heard of it, which a private module and a
			// vendored fork both look like. Recorded as asked so it is not
			// asked again tomorrow and every day after: an answer we will
			// never get is still an answer about this component.
			latest = Latest{}
		case errors.Is(err, ErrUnaskable):
			// A refusal the index will repeat every time: a name that cannot
			// be turned into a request at all, a package withdrawn, a region
			// blocked, a document nothing can read. That is a fact about this
			// component rather than a bad day, so it is recorded — left
			// unrecorded it starves the window exactly as below, and one
			// uploaded document full of them stops the worker.
			r.logger.Warn("an index will not answer about this component",
				"ecosystem", ecosystem, "package", name, "error", err)
			latest = Latest{}
		case ctx.Err() != nil:
			return asked, nil
		default:
			// A bad day at the index, and the only class worth coming back
			// to. One index failing is not the pass failing: nothing is
			// written, so it stays due and the next pass tries again.
			//
			// Everything else reaches the arm above rather than this one. A
			// refusal the index repeats every time, left unrecorded, would
			// hold the head of every pass afterwards, because the window takes
			// the never-asked first.
			//
			// The rest of that ecosystem waits for the next pass, and the
			// window is read again without it, bounded by what is left of
			// the pass.
			r.logger.Warn("an index did not answer",
				"ecosystem", ecosystem, "package", name, "error", err)
			failing[ecosystem] = true
			if left := MostPerPass - at; left > 0 {
				if due, err = r.due(ctx, failing, failingApt); err != nil {
					return asked, err
				}
				if len(due) > left {
					due = due[:left]
				}
			}
			background.Pause(ctx, r.Pause)
			continue
		}

		answered[ecosystem+"/"+name] = latest
		if err := r.record(ctx, component.ID, latest); err != nil {
			return asked, err
		}
		asked++
		background.Pause(ctx, r.Pause)
	}
	return asked, nil
}

// due reads the components whose answer is missing or old.
//
// Ordered oldest first, with never-asked before everything, so a first run
// works through the list rather than circling the same slice of it.
//
// An ecosystem whose index failed earlier in the pass is left out, as is a
// Debian package an open node states a failing apt repository and suite for,
// and a component no build carries any longer: its last answer stays as it
// was.
func (r *Refresher) due(ctx context.Context, failing map[string]bool,
	failingApt map[aptSource]bool) ([]stale, error) {
	var rows []stale
	err := r.db.NewSelect().
		TableExpr(`"component" AS "c"`).
		ColumnExpr(`"c"."id" AS "id"`).
		ColumnExpr(`"c"."purl" AS "purl"`).
		Where(`"c"."purl" <> ''`).
		Where(carried).
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			return askableExcept(q, failing)
		}).
		Apply(func(q *bun.SelectQuery) *bun.SelectQuery {
			if len(failingApt) == 0 {
				return q
			}
			// Sorted, so one set of sources is one statement.
			sources := slices.SortedFunc(maps.Keys(failingApt), func(a, b aptSource) int {
				return cmp.Or(cmp.Compare(a.repository, b.repository), cmp.Compare(a.suite, b.suite))
			})
			pairs := make([]string, 0, len(sources))
			args := make([]any, 0, 2*len(sources))
			for _, source := range sources {
				pairs = append(pairs, `("fn"."apt_repository" = ? AND "fn"."apt_suite" = ?)`)
				args = append(args, source.repository, source.suite)
			}
			return q.Where(`NOT EXISTS (SELECT 1 FROM "graph_node" AS "fn" WHERE "fn"."component_id" = "c"."id"`+
				` AND "fn"."closed_scan_id" IS NULL AND (`+strings.Join(pairs, " OR ")+`))`, args...)
		}).
		// Never asked, or asked long enough ago — where "long enough" depends
		// on whether we got an answer. A version we have goes stale in a day;
		// a package the index has never heard of is left for a month.
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			return q.WhereOr(`"c"."latest_checked_at" IS NULL`).
				WhereOr(`"c"."latest_version" IS NOT NULL AND "c"."latest_checked_at" < ?`,
					r.Now().Add(-StaleAfter).UTC()).
				WhereOr(`"c"."latest_version" IS NULL AND "c"."latest_checked_at" < ?`,
					r.Now().Add(-UnknownAfter).UTC())
		}).
		OrderExpr(`"c"."latest_checked_at" IS NULL DESC`).
		OrderExpr(`"c"."latest_checked_at" ASC`).
		Limit(MostPerPass).
		Scan(ctx, &rows)
	if err != nil {
		return nil, fmt.Errorf("read what has not been asked about lately: %w", err)
	}
	if failing[aptEcosystem] {
		return rows, nil
	}
	var debs []int64
	for _, row := range rows {
		if strings.HasPrefix(strings.ToLower(row.Purl), "pkg:"+aptEcosystem+"/") {
			debs = append(debs, row.ID)
		}
	}
	stated, err := aptStatedOf(ctx, r.db, debs)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		rows[i].apt = stated[rows[i].ID]
	}
	return rows, nil
}

// aptSource is an apt repository and the suite and component in it, as a node
// states them.
type aptSource struct{ repository, suite string }

// aptEcosystem is the package type whose packages are asked about through
// the apt repository they state, rather than through an index of the
// ecosystem's own.
const aptEcosystem = "deb"

// aptStatedOf is, for each component, where its newest open node says it was
// installed from. A component no open node states a repository for is absent.
func aptStatedOf(ctx context.Context, db bun.IDB, ids []int64) (map[int64]aptStated, error) {
	out := map[int64]aptStated{}
	err := database.IDsInBatches(ctx, ids, func(ctx context.Context, batch []int64) error {
		var rows []aptStated
		if err := db.NewSelect().
			TableExpr(`"graph_node" AS "n"`).
			ColumnExpr(`"n"."component_id" AS "component_id"`).
			ColumnExpr(`COALESCE("n"."purl", '') AS "purl"`).
			ColumnExpr(`"n"."apt_repository" AS "apt_repository"`).
			ColumnExpr(`COALESCE("n"."apt_suite", '') AS "apt_suite"`).
			Where(`"n"."component_id" IN (?)`, bun.List(batch)).
			Where(`"n"."closed_scan_id" IS NULL`).
			Where(`"n"."apt_repository" IS NOT NULL`).
			// Oldest first, so the newest node is the one left.
			OrderExpr(`"n"."id" ASC`).
			Scan(ctx, &rows); err != nil {
			return err
		}
		for _, row := range rows {
			out[row.ComponentID] = row
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read which apt repository each package came from: %w", err)
	}
	return out, nil
}

// aptAnswer is what one apt index, or one suite's Release file, said in a
// pass.
type aptAnswer struct {
	newest map[string]string
	arches []string
	err    error
}

// aptLatest is the newest version of one Debian package its own apt
// repository lists, reading each of the repository's files at most once a
// pass.
//
// A package stating its architecture is read from that architecture's index,
// else from `binary-all`, which holds what is the same on every architecture
// and which some repositories list nowhere else. A package stating none is
// read from every architecture its suite's Release file lists and from
// `binary-all`, and takes the lowest of their newest versions: every
// architecture has that version or a later one, wherever the image runs. A
// package of architecture `all` is read the same way, since a repository may
// list one under each architecture and serve no `binary-all`, and from
// `binary-all` alone where its suite has no Release file.
func (r *Refresher) aptLatest(ctx context.Context, stated aptStated,
	indexes map[AptIndex]aptAnswer) (Latest, error) {

	index, name, err := AptSourceOf(stated.Purl, stated.Repository, stated.Suite)
	if err != nil {
		return Latest{}, err
	}
	var arches []string
	if index.Arch == "" || index.Arch == "all" {
		suite := AptIndex{Repository: index.Repository, Suite: index.Suite}
		release, read := indexes[suite]
		if !read {
			release.arches, release.err = r.Apt.Architectures(ctx, suite)
			indexes[suite] = release
			background.Pause(ctx, r.Pause)
		}
		switch {
		case errors.Is(release.err, ErrUnknown) && index.Arch == "":
			return Latest{}, fmt.Errorf("%w: %s states no architecture, and its suite lists none",
				ErrUnaskable, stated.Purl)
		case errors.Is(release.err, ErrUnknown):
		case release.err != nil:
			return Latest{}, release.err
		}
		arches = release.arches
	} else {
		arches = []string{index.Arch}
	}

	var lowest string
	for _, arch := range slices.Concat(arches, []string{"all"}) {
		one := index
		one.Arch = arch
		answer, read := indexes[one]
		if !read {
			answer.newest, answer.err = r.Apt.Newest(ctx, one)
			indexes[one] = answer
			background.Pause(ctx, r.Pause)
		}
		// `binary-all` is asked for on the chance it exists, so its absence
		// leaves what the architectures answered standing.
		if errors.Is(answer.err, ErrUnknown) || (arch == "all" && absent(answer.err)) {
			continue
		}
		if answer.err != nil {
			return Latest{}, answer.err
		}
		version, listed := answer.newest[name]
		if !listed {
			continue
		}
		if n, ok := vercmp.Order(vercmp.Debian, version, lowest); lowest == "" || (ok && n < 0) {
			lowest = version
		}
		if index.Arch != "" && index.Arch != "all" {
			break
		}
	}
	if lowest == "" {
		return Latest{}, ErrUnknown
	}
	return Latest{Version: lowest}, nil
}

// carried is the condition that some build still carries a component: an open
// node of the graph points at it. The pass asks about these and no others,
// which is the candidate set of the report of unanswered names.
const carried = `EXISTS (SELECT 1 FROM "graph_node" AS "n" ` +
	`WHERE "n"."component_id" = "c"."id" AND "n"."closed_scan_id" IS NULL)`

// askableOnly narrows to the ecosystems there is an index for.
//
// One spelling, because the pass that asks and the report that says what went
// unanswered have to describe the same set of candidates.
//
// Built from the list of those ecosystems rather than from its complement, so
// every ecosystem with no index is left out, a distribution package among them:
// for one of those the distribution is the maintainer, and the date it released
// says nothing about the age of the software inside it.
//
// Lowercased, because Asked lowercases the ecosystem and the two have to
// agree, and SQLite's LIKE folds case where PostgreSQL's does not.
func askableOnly(q *bun.SelectQuery) *bun.SelectQuery {
	return askableExcept(q, nil)
}

// askableExcept is askableOnly less the ecosystems named. With every one of
// them named it matches nothing, rather than the condition being left empty
// and matching everything.
func askableExcept(q *bun.SelectQuery, except map[string]bool) *bun.SelectQuery {
	some := false
	for _, each := range Askable() {
		if except[each] {
			continue
		}
		q = q.WhereOr(`LOWER("c"."purl") LIKE ?`+database.LikeClause,
			"pkg:"+database.LikeEscaped(each)+"/%")
		some = true
	}
	// A Debian package is asked about only where a build carrying it states
	// the apt repository it came from: the distribution's own packages state
	// none, and are left out.
	if !except[aptEcosystem] {
		q = q.WhereOr(`(LOWER("c"."purl") LIKE ?`+database.LikeClause+
			` AND EXISTS (SELECT 1 FROM "graph_node" AS "an" WHERE "an"."component_id" = "c"."id"`+
			` AND "an"."closed_scan_id" IS NULL AND "an"."apt_repository" IS NOT NULL))`,
			"pkg:"+aptEcosystem+"/%")
		some = true
	}
	if !some {
		q = q.Where("1 = 0")
	}
	return q
}

// record writes what an index said.
//
// The time of asking is written whatever came back, because "we asked and
// there is nothing" and "we have not asked" are different states and only one
// of them should be retried tomorrow. A version we did not get is stored as
// nothing rather than as an empty string standing in for an answer, and a date
// we did not get is left null — the beginning of time is not a release date.
func (r *Refresher) record(ctx context.Context, id int64, latest Latest) error {
	q := r.db.NewUpdate().
		Table("component").
		Set(`"latest_checked_at" = ?`, r.Now().UTC()).
		Where(`"id" = ?`, id)
	if latest.Version == "" {
		// An empty answer records that we asked and leaves any previous answer
		// alone. Overwriting it would let one 404 — which npm and crates.io
		// return for a renamed package and for some transient conditions —
		// destroy a version we had, and then sit on the hole for a month.
		// Keeping it also means the row goes stale in a day rather than in
		// thirty, so a package that has stopped answering is looked at again
		// soon rather than written off.
		if _, err := q.Exec(ctx); err != nil {
			return fmt.Errorf("record that we asked: %w", err)
		}
		return nil
	}
	// The index's description of the package, and where it is developed. Both
	// are somebody else's text arriving over the network and rendered to staff
	// who hold the most access, so both are bounded and the address is judged
	// before it is stored rather than only before it is drawn.
	//
	// Absent is normal and overwrites nothing: the module proxy serves no
	// summary at all, so a package with a version and no summary is the
	// ordinary case rather than a half-written row.
	if summary := bound.Line(latest.Summary); summary != "" {
		q = q.Set(`"summary" = ?`, summary)
	}
	if project := addressable(latest.Project); project != "" {
		q = q.Set(`"project_url" = ?`, project)
	}
	if latest.Released.IsZero() {
		// A version with no date keeps the date it had while the version has
		// not moved: npm's fallback and a Maven project document that did not
		// come back both answer the version alone, and the date already held
		// is still the release date of that version. Placed before the version
		// is assigned, because two engines apply assignments in order and
		// would otherwise compare against the new version.
		q = q.Set(`"latest_released_at" = CASE WHEN "latest_version" = ? `+
			`THEN "latest_released_at" ELSE NULL END`, latest.Version)
	} else {
		q = q.Set(`"latest_released_at" = ?`, latest.Released.UTC())
	}
	q = q.Set(`"latest_version" = ?`, latest.Version)
	if _, err := q.Exec(ctx); err != nil {
		return fmt.Errorf("record what upstream has released: %w", err)
	}
	return nil
}

// forget records that a component was held back, and drops what an index had
// said about it.
//
// The opposite of record's rule that an empty answer overwrites nothing. That
// rule is about an index having a bad day, where a previous answer is still
// the best thing known; this is a name that is not asked about at all any
// more, and everything stored against it came from asking.
//
// The time of asking is written, because "held back" and "not looked at yet"
// are different states and only one of them belongs at the head of the next
// pass.
func (r *Refresher) forget(ctx context.Context, id int64) error {
	_, err := r.db.NewUpdate().
		Table("component").
		Set(`"latest_checked_at" = ?`, r.Now().UTC()).
		Set(`"latest_version" = NULL`).
		Set(`"latest_released_at" = NULL`).
		Set(`"summary" = NULL`).
		Set(`"project_url" = NULL`).
		Where(`"id" = ?`, id).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("drop what an index said about a name of ours: %w", err)
	}
	return nil
}

// MostAddress bounds an address an index hands over.
//
// Refused rather than shortened, unlike the summary beside it: a cut address
// is a different address, and this one becomes somewhere to click. In bytes
// rather than characters, because an address is carried as bytes and this is a
// bound on what travels rather than on what is read.
//
// Generous — no index here serves one a tenth this long — because what it is
// for is a document nobody meant rather than a long address.
const MostAddress = 2048

// addressable is an address from an index, bounded and judged before it is
// stored.
//
// An absolute address on one of the two web schemes, and nothing else typed
// into this deployment may link to: no relative reference, no mail address,
// and none of the schemes that name something inside this deployment. An
// index is a third party, and what it hands over goes into an `href`: a scheme
// a browser acts on is not encoded output. Judged here as well as where it is
// drawn, because a value that never should have been stored is one somebody
// later reads out of the database by another route.
func addressable(address string) string {
	at := strings.TrimSpace(address)
	if at == "" || len(at) > MostAddress {
		return ""
	}
	parsed, err := url.Parse(at)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return ""
	}
	if err := markdown.Addressable(at); err != nil {
		return ""
	}
	return at
}

// firstAddress is the first of the addresses an index states that may be
// stored, so a refused home page falls through to the repository.
func firstAddress(said ...string) string {
	for _, each := range said {
		if at := addressable(each); at != "" {
			return at
		}
	}
	return ""
}
