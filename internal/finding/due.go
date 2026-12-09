// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/rating"
	"github.com/nexthop-ai/openpsirt/internal/setting"
)

// Windows is how long a finding may stay open before it is late, by how urgent
// it is.
//
// Exploited is separate and shortest. Severity says how bad the flaw is; being
// exploited says somebody is using it, and that is the one that should decide
// how long there is.
type Windows struct {
	Exploited time.Duration
	Critical  time.Duration
	High      time.Duration
	Medium    time.Duration
	Low       time.Duration
}

// DefaultWindows are the shipped numbers, a starting point rather than a
// recommendation: what a deployment can hold to is a question about that
// deployment, and a deadline nobody agreed to produces an estate that is
// permanently late and a signal everybody ignores.
func DefaultWindows() Windows {
	const day = 24 * time.Hour
	return Windows{
		Exploited: 3 * day, Critical: 7 * day, High: 30 * day,
		Medium: 90 * day, Low: 180 * day,
	}
}

// DefaultOwnWindows are the shipped numbers for a flaw in our own product. Longer
// at every step than DefaultWindows, because the fix has to be developed rather
// than taken from upstream.
func DefaultOwnWindows() Windows {
	const day = 24 * time.Hour
	return Windows{
		Exploited: 7 * day, Critical: 30 * day, High: 90 * day,
		Medium: 180 * day, Low: 365 * day,
	}
}

// LoadOwnWindows reads how long a flaw recorded in our own product may stay
// open, by how urgent it is.
func LoadOwnWindows(ctx context.Context, db bun.IDB) (Windows, error) {
	return loadWindows(ctx, db, DefaultOwnWindows(), [5]string{
		setting.OwnDueExploited, setting.OwnDueCritical, setting.OwnDueHigh,
		setting.OwnDueMedium, setting.OwnDueLow,
	})
}

// LoadWindows reads how long a finding may stay open, by how urgent it is.
//
// Read here rather than by the caller because ingest needs the same answer as
// the screen does: a deadline is computed once, when a finding is first seen ,
// so the two have to agree about what the policy says or a finding would be
// stored with one deadline and read against another.
func LoadWindows(ctx context.Context, db bun.IDB) (Windows, error) {
	return loadWindows(ctx, db, DefaultWindows(), [5]string{
		setting.DueExploited, setting.DueCritical, setting.DueHigh,
		setting.DueMedium, setting.DueLow,
	})
}

// loadWindows reads one set of windows, named exploited to low, over its
// shipped numbers.
func loadWindows(ctx context.Context, db bun.IDB, windows Windows,
	names [5]string) (Windows, error) {

	settings := setting.NewStore(db)
	for i, at := range []*time.Duration{
		&windows.Exploited, &windows.Critical, &windows.High,
		&windows.Medium, &windows.Low,
	} {
		held, err := settings.Duration(ctx, names[i], *at)
		if err != nil {
			return Windows{}, err
		}
		*at = held
	}
	return windows, nil
}

// For returns how long something of this urgency may stay open.
//
// Being exploited sets its own clock whatever the severity says, because
// severity is how bad the flaw is and being exploited is a fact about the
// world — and it is the one that decides how long you have. Anything rated in
// a word nobody recognizes falls to the middle band rather than the longest:
// an unrated issue is unknown, not harmless.
func (w Windows) For(exploited bool, severity string) time.Duration {
	if exploited {
		return w.Exploited
	}
	switch Band(severity) {
	case "critical":
		return w.Critical
	case "high":
		return w.High
	case "low":
		return w.Low
	default:
		return w.Medium
	}
}

// noVersionToTake is each state in which upstream offers no version to take.
// A list asks it of every occurrence in SQL, so the two read one set. A
// component a package built elsewhere installed has none of its own: the
// package carries the issue, or a newer package is the fix and none is known.
var noVersionToTake = []FixState{NoFix, Unscheduled, FixAtPackage, FixAwaitingPackage}

// unclocked is the condition, over a finding's own columns, under which it
// carries no deadline: Clocked as the statements that set and clear deadlines
// ask it, from the one set of states.
func unclocked() (string, []any) {
	return `("fix_state" IN (?) AND NOT ("fix_state" = ? AND ("urgency_exploited" = ? OR "urgency_incident" = ?)))`,
		[]any{bun.List(noVersionToTake), Unscheduled, true, true}
}

// Closable reports whether anything upstream would close a finding in this
// state, which is what makes a deadline on it meetable.
//
// A deadline nobody can meet is not a deadline. Where upstream has released
// nothing, and where upstream has scheduled no fix, there is no version to take: the
// clock runs and the only thing that can stop it is a person recording a
// decision, which is the one act the deadline exists to ask for and cannot be
// the answer to. It is the statement three other rules here already make from
// other directions — a tag that cannot change, a build past its end of life,
// and an issue below the minimum severity all carry no deadline for the same reason.
//
// A scanner that did not answer is not upstream saying no. Reading silence
// as "no fix exists" is a claim about the world made out of a gap in a report,
// and it is the direction that loses a deadline somebody could have met. So an
// unstated state stays on the clock.
func Closable(state FixState) bool {
	return !slices.Contains(noVersionToTake, state)
}

// Clocked is whether a finding in this state carries a deadline at all.
//
// No fix scheduled is the one answer exploitation overrides. A fix that has
// not arrived may arrive tomorrow, and a deadline set against it could only be
// met by waiting; no fix scheduled means none is on its way, and on an issue
// somebody is using that leaves work only this deployment can do — patching
// the package itself, replacing it, or recording what stands in the way. No
// fix scheduled on an issue nobody is using stays off the clock, since
// otherwise it is red for ever for a reason nothing here can act on.
//
// Exploited is either signal: the world's, or a record that this product was
// attacked.
func Clocked(state FixState, exploited bool) bool {
	return Closable(state) || (state == Unscheduled && exploited)
}

// Deadline is when a finding in this state has to be answered by, or nothing
// where it carries no clock (Clocked).
//
// Counted from the latest of the three moments that start the clock, never
// from the earliest and never from now:
//
//   - When we first saw it. A fix that already existed when the finding opened
//     leaves this the only answer, which is the ordinary case.
//   - When exploitation was learned. An issue that becomes exploited after six
//     months would otherwise land three days before anybody knew.
//   - When the fix became available. Seeing a flaw before upstream has released
//     anything and counting from the sighting sets a deadline against a version
//     that did not exist, which is the common case for a distribution-heavy
//     inventory and the one this was wrong about. Bounded by observedAt, the
//     moment the caller is reasoning at, because that one is a feed's and the
//     other two are ours.
//
// All three are facts about moments that have passed, so recounting this
// answers the same thing every time — which is what keeps a deadline from
// restarting nightly and never arriving.
func Deadline(state FixState, exploited bool, openedAt, observedAt time.Time,
	exploitedLearnedAt, fixedAt *time.Time, window time.Duration) *time.Time {

	if !Clocked(state, exploited) {
		return nil
	}
	from := openedAt
	// A fix cannot have arrived after the moment we saw that it had, and a
	// date saying otherwise is a feed's, parsed and never checked. One entry
	// dated two centuries out would carry the deadline with it, and the
	// finding would leave the overdue list and the compliance rate for as long
	// as it stayed open — which is the silent disappearance this rule exists
	// to stop, arriving through the field that implements it.
	//
	// Taken as an argument rather than read from a clock, so that this answers
	// the same thing every time it is asked about the same finding.
	if fixedAt != nil && fixedAt.After(observedAt) {
		fixedAt = nil
	}
	for _, later := range []*time.Time{exploitedLearnedAt, fixedAt} {
		if later != nil && later.After(from) {
			from = *later
		}
	}
	due := from.Add(window)
	return &due
}

// Late is a finding whose time is running out with nobody having decided about
// it.
type Late struct {
	Vulnerability string `bun:"vulnerability"`
	Component     string `bun:"component"`
	// Version is which one, because a build ships a name at more than one
	// version often enough that a link without it cannot be resolved — and a
	// screen offering a link that dead-ends is worse than one offering none.
	Version         string `bun:"version"`
	Purl            string `bun:"purl"`
	Severity        string `bun:"severity"`
	Exploited       bool   `bun:"exploited"`
	Product         string `bun:"product"`
	ProductName     string `bun:"product_name"`
	BranchOrTag     string `bun:"branch_or_tag"`
	BranchOrTagName string `bun:"branch_or_tag_name"`
	Variant         string `bun:"variant"`
	VariantName     string `bun:"variant_name"`
	AssignedTo      *int64 `bun:"assigned_to"`
	// Due is the earliest deadline among the occurrences this row covers — the
	// one that makes the whole group late.
	Due time.Time `bun:"due"`
	// Occurrences is how many occurrences this issue has in this component. One
	// row covers all of them, because they are one thing to answer.
	Occurrences int `bun:"places"`
	// Total is how many rows the question has in all, counted after the
	// grouping and before the limit. It rides on the page rather than being
	// asked for separately, and it is read off the first row and discarded.
	Total int `bun:"total"`
}

// OffTheClock is the condition under which a decision standing at a finding
// takes it off the clock, as SQL, with the values it binds.
//
// Every reader asking whether a finding is late uses this one predicate, so
// what is running out of time and what each person is holding agree on it: a
// proposal waiting for a second person does not take a finding off one list
// while it still counts as overdue on the other. Two screens answering "is
// this late" differently is the kind of disagreement that gets one of them
// ignored.
//
// It says what the triage package says when it asks whether a decision applies
// to an occurrence, and nothing else: this product's decision about this issue
// at this occurrence, keyed on the versions the occurrence holds now, approved
// or proposed by somebody whose decision needs no agreement — and a deferral
// only until its date, after which the finding is back on the clock.
//
// The finding is `f`, its component `c` and its consumer `uc`, all joined by
// the caller; product is the SQL naming the finding's product, which a list
// across products reads from the branch or tag and a list within one binds.
func OffTheClock(product string, now time.Time) (string, []any) {
	holds, args := takesOffTheClock(now, "")
	return `EXISTS (SELECT 1 FROM ` + DecisionOccurrences + `
		JOIN "decision" AS "cl" ON "cl"."id" = "de"."decision_id"
		WHERE ` + DecisionOccurrenceAt(product) + `
		  AND ` + holds + `)`, args
}

// standingDeferral is the half of OffTheClock asked of a decision occurrence
// already joined to a finding, narrowed to a deferral: the decision taking the
// finding off the clock is one that moved its date. The decision occurrence is
// `de`, its decision `cl`, and the finding's component `c` and consumer `uc`,
// all joined by the caller with the product and the occurrence matched.
func standingDeferral(now time.Time) (string, []any) {
	return takesOffTheClock(now, OutcomeDeferred)
}

// takesOffTheClock is the one spelling of what a decision occurrence must be
// to take a finding off the clock, narrowed to one outcome where one is named.
func takesOffTheClock(now time.Time, outcome string) (string, []any) {
	standing, held := InForce()
	args := append(held, now.UTC())
	narrowed := ""
	if outcome != "" {
		narrowed = `
		  AND "cl"."outcome" = ?`
		args = append(args, outcome)
	}
	return KeyMatches + `
		  AND ` + standing + `
		  AND ("cl"."deferred_until" IS NULL OR "cl"."deferred_until" > ?)` + narrowed, args
}

// InForce is the test for a decision that is in force: agreed, or made by
// somebody whose decision needed no agreement. The decision occurrence is
// `de`, joined by the caller, and the values it binds come back with it.
//
// A decision waiting for a second person is not standing. It suppresses
// nothing, answers for nothing and covers nothing in the meantime — otherwise
// the review queue is decorative and one person dismisses a finding on their
// own, which is the whole thing a second pair of eyes exists to prevent.
//
// And not one that was sent back. Only a decision needing nobody can be both
// sent back and standing. Its author is told it applies to nothing until it
// is revised, so it suppresses nothing until then. Sending back
// is not a state of its own, but it is a statement that nobody is relying on
// this yet.
//
// Said in one place, because every reader asking whether a decision answers a
// finding asks this: a proposal nobody has agreed to answers nothing, in the
// overdue figure, in a notice about a deferral ending, and everywhere else.
// Pair it with whatever says the decision still applies — `live_key IS NOT NULL`
// where any version will do, KeyMatches where the versions matter.
func InForce() (string, []any) {
	return InForceOn("de"), nil
}

// InForceOn is InForce asked of the decision occurrence under alias, as a
// fragment binding nothing, so a statement assembled from fragments can say it
// where a placeholder has no argument list to join. The words are this
// package's named states, never anything a caller supplies. The alias is
// written at the call site, never supplied by a request (REQ-66).
func InForceOn(alias string) string {
	a := `"` + alias + `".`
	return `(` + a + `"state" = '` + StateApproved + `' OR (` + a + `"state" = '` + StateProposed + `' AND ` +
		a + `"needs_approval" = FALSE AND ` + a + `"sent_back_at" IS NULL))`
}

// StandsInForce is InForce asked of a decision occurrence already read: its
// state, whether it waits for a second person, and whether it was sent back.
// A test holds the two to one answer over every combination.
func StandsInForce(state string, needsApproval, sentBack bool) bool {
	return state == StateApproved || (state == StateProposed && !needsApproval && !sentBack)
}

// The states a decision occurrence is stored in. Named here, where the
// statements reading them are, and taken by the triage package for its own.
const (
	// StateProposed is made and, where it needs one, waiting for a second person.
	StateProposed = "proposed"
	// StateApproved is agreed to by a second person.
	StateApproved = "approved"
	// StateWithdrawn is taken back by somebody who may argue it.
	StateWithdrawn = "withdrawn"
	// StateLapsed is stopped applying because the code or its rating moved.
	StateLapsed = "lapsed"
)

// RunningOutPage reports findings whose deadline is within this many days and
// which nobody has decided about, most pressing first, from a position in the
// list.
//
// Undecided only. A deadline that has been answered is not a deadline
// running out: a dismissal takes a finding off the clock, because the decision is
// that it will not be fixed, and a deferral replaces the deadline with its own
// date. What is left is time passing with nothing said, which is the only part
// worth interrupting somebody about.
//
// One row per issue at a component, not per occurrence. A kernel flaw sitting
// at sixty occurrences is one thing somebody has to answer, and sixty rows of
// it is a list with one entry in it.
//
// The deadline is read rather than derived. Worked out per request it is a
// pass over every open finding per urgency band — each band allows a different
// number of days, and the window has to narrow the rows before they are read
// rather than after — measured at about eight seconds over 441,108 findings.
// Stored at ingest, this is one range over an index.
//
// A finding with no deadline is left out: nobody has rated a flaw recorded
// here, it is below the line, it is in a release out of support or built once,
// or it has nothing upstream to take, and NoDeadline says which. None of those
// is something to interrupt anybody about.
//
// Paged because a screen reads the first page and a file reads all of them,
// and the file is the reason the offset exists: an export
// that stopped at the screen's page would be the screen with extra steps, and
// what somebody exports a deadline report for is precisely the part they have
// not read.
func (s *Store) RunningOutPage(ctx context.Context, subject access.Subject, scope Scope,
	within time.Duration, limit, offset int) ([]Late, int, error) {

	// Not merely empty: "here is nothing" and "you cannot ask" are
	// different statements, and this is the second. A person holding
	// nothing is the first, and is answered below.
	if subject.Kind != access.Person {
		return nil, 0, access.Denied("read what is running out of time")
	}
	products, all := subject.Products()
	if !all && len(products) == 0 {
		return nil, 0, nil
	}
	limit = database.AList.Of(limit)

	standing, args := OffTheClock(`"st"."product_id"`, s.now())
	kinds, kindArgs := kind.Triage.Where(`"f"."kind"`)
	// The narrowing, on its own, so the page and the count ask the same
	// question of the same joins. Two spellings of one predicate is how a
	// total stops describing the list it sits under.
	narrow := func(q *bun.SelectQuery) *bun.SelectQuery {
		q = q.TableExpr(`"finding" AS "f"`).
			Where(kinds, kindArgs...).
			Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
			Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
			Join(`JOIN "variant" AS "va" ON "va"."id" = "b"."variant_id"`).
			Join(`JOIN "product" AS "p" ON "p"."id" = "st"."product_id"`).
			Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`).
			// Each row's own product rates its own findings. The list spans
			// products, so the join reads the branch or tag's product per row rather
			// than binding one.
			Join(rating.For(rating.OnBranchOrTag)).
			// The name and version the build stated, which the grouping holds.
			Join(graph.StatedJoin("sn", `"f"."build_id"`, `"f"."component_id"`)).
			Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
			// The consumer, for the versions a decision is keyed on.
			Join(`LEFT JOIN "component" AS "uc" ON "uc"."id" = "f"."consumer_id"`).
			Where(`"f"."closed_at" IS NULL`).
			Where(`"f"."due_at" IS NOT NULL`).
			Where(`"f"."due_at" <= ?`, s.now().UTC().Add(within)).
			// Nothing the build or a supplier already argued away, and nothing
			// a decision takes off the clock. Not merely any decision: a
			// proposal waiting for a second person suppresses nothing, so a
			// finding stays on this list while it sits in the queue, as it
			// still counts as overdue against whoever holds it.
			Where(NotArguedAway).
			Where("NOT "+standing, args...)
		if !all {
			q = q.Where(`"st"."product_id" IN (?)`, bun.List(products))
		}
		return scope.Narrow(onlyVisible(q, subject, products, all))
	}
	// The grouping, which decides what one row is: an issue at a component in
	// one build, however many occurrences it has there.
	const grouping = `"v"."identifier", "c"."name", "c"."version", "sn"."name", "sn"."version", "c"."purl", "f"."urgency_exploited", "p"."name", "p"."display_name", ` +
		`"st"."name", "st"."display_name", "va"."name", "va"."display_name", "f"."build_id", "f"."vulnerability_id", "f"."component_id"`

	query := narrow(s.db.NewSelect()).
		ColumnExpr(`"v"."identifier" AS "vulnerability"`).
		ColumnExpr(graph.NodeName("sn", "c") + ` AS "component"`).
		ColumnExpr(graph.NodeVersion("sn", "c") + ` AS "version"`).
		ColumnExpr(`"c"."purl" AS "purl"`).
		ColumnExpr(`MIN(` + rating.EffectiveExpr + `) AS "severity"`).
		ColumnExpr(`"f"."urgency_exploited" AS "exploited"`).
		Apply(catalog.BuildNames("p", "st", "va")).
		// The earliest of the occurrences this row covers, because that is the
		// one that makes the whole group late.
		ColumnExpr(`MIN("f"."due_at") AS "due"`).
		ColumnExpr(`COUNT(*) AS "places"`).
		// Named only where every occurrence has the same person. Reporting one of
		// several would tell somebody a finding is being dealt with when most
		// of it is not.
		ColumnExpr(soleHolderExpr + ` AS "assigned_to"`).
		// The number of groups the question has, counted over the grouped
		// result and before the limit, because a page's own length is not the
		// size of the list.
		ColumnExpr(`COUNT(*) OVER () AS "total"`).
		GroupExpr(grouping).
		// Total over the grouping, so every row has one place and a paged
		// read visits each once. The build, then the component's version and
		// the component itself: one name ships at several versions in one
		// build, and an order that stops at the name leaves those rows to the
		// plan. Then the exploited flag, exploited first, because it is in the
		// grouping: a merge refiles the gone issue's findings with their flag
		// as it was, so one component in one build can hold a group of each.
		OrderExpr(`"due", "v"."identifier", "component", "f"."build_id", "version", "f"."component_id", "f"."urgency_exploited" DESC`).
		Limit(int64(limit)).Offset(int64(offset))

	var late []Late
	if err := query.Scan(ctx, &late); err != nil {
		return nil, 0, fmt.Errorf("read what is running out of time: %w", err)
	}
	// A page past the end of the answer carries no row to read the count off.
	// The groups are counted on their own in that case, which is the one call
	// that costs a second statement.
	total := 0
	if len(late) > 0 {
		total = late[0].Total
	} else if offset > 0 {
		// The derived table is named "grouped" and quoted: GROUPS names a
		// window frame type on MySQL 8, so the obvious alias is a syntax
		// error on one engine and fine on the other three.
		count, err := s.db.NewSelect().
			TableExpr(`(?) AS "grouped"`, narrow(s.db.NewSelect()).
				ColumnExpr(`"f"."vulnerability_id"`).
				GroupExpr(grouping)).
			Count(ctx)
		if err != nil {
			return nil, 0, fmt.Errorf("count what is running out of time: %w", err)
		}
		total = int(count)
	}
	return late, total, nil
}

// whenOpened is the deadline each of these moments produces, as one
// expression, so that a statement can carry a set of them rather than one.
//
// The arithmetic stays in Go, which is what keeps it portable — no engine
// agrees on how to add days to a timestamp — and the statement writes
// constants, which is what it did when it carried one moment.
//
// The caller types the result. A bound value arrives untyped, so a CASE
// choosing between several of them is a string as far as the engine can tell,
// and one of the four refuses to write a string into a timestamp column.
func whenOpened(column string, moments []time.Time, window time.Duration) (string, []any) {
	said := "CASE " + column
	args := make([]any, 0, len(moments)*2)
	for _, at := range moments {
		said += " WHEN ? THEN ?"
		args = append(args, at, at.Add(window))
	}
	return said + " END", args
}

// clockStart is one of the three moments a deadline is counted from, with the
// condition under which it is the latest of the three for a row — the one
// Deadline counts from.
type clockStart struct {
	column string
	// from is the condition, over columns under the prefix given.
	from func(prefix string) string
	args []any
}

// clockStarts is Deadline's rule as three disjoint conditions, one per moment:
// the opening, when exploitation was learned, and when the fix became
// available, where that is no later than now. A tie goes to the earlier in
// that order, so every row is written by exactly one pass.
func clockStarts(now time.Time) []clockStart {
	return []clockStart{
		{column: "opened_at", args: []any{now}, from: func(p string) string {
			return "NOT (" + p + `"exploited_learned_at"` + " IS NOT NULL AND " +
				p + `"exploited_learned_at"` + " > " + p + `"opened_at"` + ")" +
				" AND NOT (" + p + `"fixed_at"` + " IS NOT NULL AND " + p + `"fixed_at"` + " <= ? AND " +
				p + `"fixed_at"` + " > " + p + `"opened_at"` + ")"
		}},
		{column: "exploited_learned_at", args: []any{now}, from: func(p string) string {
			return p + `"exploited_learned_at"` + " IS NOT NULL AND " +
				p + `"exploited_learned_at"` + " > " + p + `"opened_at"` +
				" AND NOT (" + p + `"fixed_at"` + " IS NOT NULL AND " + p + `"fixed_at"` + " <= ? AND " +
				p + `"fixed_at"` + " > " + p + `"exploited_learned_at"` + ")"
		}},
		{column: "fixed_at", args: []any{now}, from: func(p string) string {
			return p + `"fixed_at"` + " IS NOT NULL AND " + p + `"fixed_at"` + " <= ? AND " +
				p + `"fixed_at"` + " > " + p + `"opened_at"` +
				" AND (" + p + `"exploited_learned_at"` + " IS NULL OR " +
				p + `"fixed_at"` + " > " + p + `"exploited_learned_at"` + ")"
		}},
	}
}

// Recompute rewrites the deadline on every open finding.
//
// The windows are the ones a scanned finding is held to. A flaw recorded in our
// own product is recounted against its own, read from the settings.
//
// The one event that makes a stored deadline wrong is somebody changing the
// policy that sets it. Urgency has the same shape and is left stale until the
// next scan, which is tolerable because nobody edits the ranking — but people
// will edit deadlines, and a deadline that ignores the number you just typed
// is worse than a slow query.
//
// Written as one statement per moment and band rather than one per finding. A
// deadline is the moment its clock started plus a fixed number of days — the
// latest of the opening, the learning of exploitation and the fix's arrival,
// as Deadline counts it — so every finding whose clock started at one moment
// and rated the same way lands on the same instant: the
// arithmetic happens here, in Go, and the statement writes a constant. That
// keeps it portable — no engine agrees on how to add days to a timestamp — and
// it is a handful of statements rather than hundreds of thousands: the
// identifier range is walked once and the moments ride inside the statement.
func (s *Store) Recompute(ctx context.Context, windows Windows) (int, error) {
	// A product at a time, because severity sets the deadline and a rating
	// belongs to a product: the same issue rated critical in one product and
	// left at the published low in another is two deadlines, and one statement
	// spanning both would write whichever the join happened to reach.
	//
	// The product is also what the moments below are read for. A scan run
	// belongs to one build and a build to one product, so the moments a
	// product's findings opened at are its own — the loop costs one pass over
	// the same rows rather than a pass per product over all of them.
	products, err := s.everyProduct(ctx)
	if err != nil {
		return 0, err
	}
	unclockedWhere, unclockedArgs := unclocked()

	// Written in slices of the identifier range rather than as one statement
	// per band. SQLite has one writer, so a statement rewriting four hundred
	// thousand rows holds the write lock until it finishes, and every other
	// write waits behind it. Measured at nineteen seconds. A slice at a time
	// takes the same total and gives the lock back between them.
	var highest int64
	if err := s.db.NewSelect().Model((*Finding)(nil)).
		ColumnExpr(`COALESCE(MAX("id"), 0)`).Scan(ctx, &highest); err != nil {
		return 0, fmt.Errorf("read how far the findings run: %w", err)
	}

	// The moment a fix date is weighed against, as Deadline weighs it against
	// the moment a scan observed it: a fix dated later than now has not
	// arrived, whatever the feed says.
	now := s.now().UTC()
	changed := 0
	for _, productID := range products {
		// The flaws recorded here, on their own windows and counted from
		// their first rating.
		own, err := recountOwn(ctx, s.db, productID, nil, s.now())
		changed += own
		if err != nil {
			return changed, err
		}

		// Bands as predicates on the rating, in the same order For() decides
		// them, so a finding lands in exactly one. The rating compared is
		// this product's where it has made one, which is what the bound
		// identifier in the join carries.
		type band struct {
			window time.Duration
			where  func(*bun.UpdateQuery) *bun.UpdateQuery
		}
		rated := func(words ...string) func(*bun.UpdateQuery) *bun.UpdateQuery {
			return func(q *bun.UpdateQuery) *bun.UpdateQuery {
				return q.Where(`"urgency_exploited" = ?`, false).
					Where(`"vulnerability_id" IN (SELECT "v"."id" FROM "vulnerability" AS "v" `+
						rating.Here+` WHERE `+rating.BandExpr+` IN (?))`,
						productID, bun.List(words))
			}
		}
		// A band the product's line does not admit is written only where the
		// product was attacked through the issue, which no line sets aside, so
		// the pass never writes a deadline the line would take away.
		floor, err := MinimumSeverityFor(ctx, s.db, productID)
		if err != nil {
			return changed, err
		}
		admitted := func(word string, where func(*bun.UpdateQuery) *bun.UpdateQuery) func(*bun.UpdateQuery) *bun.UpdateQuery {
			if floor.Admits(false, word) {
				return where
			}
			return func(q *bun.UpdateQuery) *bun.UpdateQuery {
				return where(q).Where(`"urgency_incident" = ?`, true)
			}
		}
		bands := []band{
			{windows.Exploited, func(q *bun.UpdateQuery) *bun.UpdateQuery {
				return q.Where(`"urgency_exploited" = ?`, true)
			}},
			{windows.Critical, admitted("critical", rated("critical"))},
			{windows.High, admitted("high", rated("high"))},
			{windows.Low, admitted("low", rated("low"))},
			// Everything else: medium, and anything nobody rated — folded the
			// same way by Band, because unknown is not harmless.
			{windows.Medium, admitted("medium", rated("medium"))},
		}
		// Only what is on the clock: a release that moves and is in support,
		// with a fix to take. Written into every statement rather than
		// cleared afterwards, so a rewrite stopped part way leaves no
		// deadline on what carries none.
		onClock, onClockArgs := clockedIn(productID, now, true)
		kinds, kindArgs := kind.Ranking.Where(`"f"."kind"`)

		for _, start := range clockStarts(now) {
			// The distinct moments the clock starts at in this product, off
			// the findings themselves: a finding a person opened has no run,
			// and its deadline is rewritten when the policy changes too.
			var moments []time.Time
			err = s.db.NewSelect().
				TableExpr(`"finding" AS "f"`).
				Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
				Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
				ColumnExpr(string(database.Column(s.db, "f."+start.column))).
				Where(kinds, kindArgs...).
				Where(`"f"."closed_at" IS NULL`).
				Where(`"st"."product_id" = ?`, productID).
				Where(start.from(`"f".`), start.args...).
				GroupExpr(string(database.Column(s.db, "f."+start.column))).
				Scan(ctx, &moments)
			if err != nil {
				return changed, fmt.Errorf("read when the clock started on what is open: %w", err)
			}
			if len(moments) == 0 {
				continue
			}

			// The slice is the outer loop, and the moments are carried into
			// the statement rather than looped over, so the statement count
			// is slices × bands × chunks of moments. One moment lives in one
			// slice far more often than not: a product scanned nightly for a
			// year holds about 1,800 distinct moments, and a statement per
			// moment and slice came to 189,000 statements for five builds.
			for from := int64(0); from <= highest; from += recomputeSlice {
				for _, each := range bands {
					for first := 0; first < len(moments); first += database.BatchSize {
						chunk := moments[first:min(first+database.BatchSize, len(moments))]
						said, args := whenOpened(string(database.Column(s.db, start.column)), chunk, each.window)
						query := s.db.NewUpdate().
							Model((*Finding)(nil)).
							Set(`"due_at" = `+database.AsTimestamp(s.db, said), args...).
							Where(`"id" > ?`, from).
							Where(`"id" <= ?`, from+recomputeSlice).
							Where(string(database.Column(s.db, start.column))+` IN (?)`, bun.List(chunk)).
							Where(start.from(""), start.args...).
							Where(`"closed_at" IS NULL`).
							// What a scan opened. A recorded flaw is
							// recounted on its own windows, above.
							Where(`"kind" = ?`, Vulnerable).
							// An occurrence a supplier answers on some routes
							// carries no deadline.
							Where(`"stated_by" IS NULL`).
							Where(onClock, onClockArgs...).
							Where(`NOT `+unclockedWhere, unclockedArgs...)
						result, err := each.where(query).Exec(ctx)
						if err != nil {
							return changed, fmt.Errorf("rewrite deadlines: %w", err)
						}
						n, err := database.Affected(result)
						if err != nil {
							return changed, fmt.Errorf("rewrite deadlines: %w", err)
						}
						changed += int(n)
						// Cancellation is honored between slices rather than
						// only at the end, so shutting down during a rewrite
						// stops promptly and leaves the rest for the next scan
						// or the next edit. Every row written so far carries
						// the deadline the whole pass would give it.
						if err := ctx.Err(); err != nil {
							return changed, err
						}
					}
				}
			}
		}
	}

	// And then take the deadline away from everything below the line.
	//
	// The bands above write no deadline any of these four passes removes.
	// The passes sweep what was written before a release went out of support,
	// a line moved, or upstream answered, and each reports what it took off
	// under its own rule.
	cleared, err := s.clearBelowMinimumSeverity(ctx)
	if err != nil {
		return changed, err
	}

	// And from everything on a release that has gone out of support.
	//
	// A second pass for the same reason as the first: the bands say how
	// long something has, the line says some things are not work, and this
	// says some *releases* are not work. Folding any of the three into the
	// others is how one quietly becomes a condition of another.
	retired, err := s.clearPastEndOfLife(ctx)
	if err != nil {
		return changed + cleared, err
	}

	// And from everything in a release that was built once.
	//
	// A third pass for the same reason as the second, and it says the most
	// fundamental of the three: a tag is what somebody received, so no work
	// will land there whatever the date says. A supported tag is as unfixable
	// as a retired one, and real deployments accumulate tags while branches do
	// not — so a deadline on every one of them fills every overdue figure with
	// work nobody could ever have done.
	fixed, err := s.clearOnTags(ctx)
	if err != nil {
		return changed + cleared + retired, err
	}

	// And from everything upstream has released no fix for, or has scheduled
	// none for.
	//
	// A fourth pass, for the reason there are three already: each says some
	// things are not on a clock, and each says it about something different —
	// the rating, the release's support, the release's nature, and this one
	// about what there is to take. Without it, an administrator saving a
	// remediation window hands back every deadline the scan path took off,
	// and the recount that exists to keep the policy and the rows agreeing is
	// what puts them back out of step.
	nothing, err := s.clearNothingToTake(ctx)
	if err != nil {
		return changed + cleared + retired + fixed, err
	}
	return changed + cleared + retired + fixed + nothing, nil
}

// clockedIn is the condition on a finding's build under which it is in this
// product and, as asked, on the clock or off it at a moment (catalog.OnTheClock).
//
// Written as a condition on the build rather than as a join, because the
// statements that need it are updates and no engine here spells a joined update
// the same way.
func clockedIn(productID int64, at time.Time, on bool) (string, []any) {
	clocked, args := catalog.OnTheClock("st", "p", at)
	if !on {
		clocked = "NOT " + clocked
	}
	return `"build_id" IN (SELECT "b"."id" FROM "build" AS "b"
		JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"
		JOIN "product" AS "p" ON "p"."id" = "st"."product_id"
		WHERE "st"."product_id" = ? AND ` + clocked + `)`, append([]any{productID}, args...)
}

// clearNothingToTake removes the deadline from open findings that carry no
// clock: upstream has released no fix, or has scheduled none on an issue
// nobody is exploiting (Clocked).
//
// Like a tag and unlike the line, a missing fix reaches a known-exploited
// finding too. Being exploited says how long there is; it says nothing about
// there being a version to take, and a deadline that no upgrade could meet is
// not made meetable by the flaw being urgent. No fix scheduled is the
// exception, because on an exploited issue it leaves work only this
// deployment can do.
func (s *Store) clearNothingToTake(ctx context.Context) (int, error) {
	kinds, kindArgs := kind.Ranking.Where(`"kind"`)
	unclockedWhere, unclockedArgs := unclocked()
	result, err := s.db.NewUpdate().
		Model((*Finding)(nil)).
		Set(`"due_at" = NULL`).
		Where(kinds, kindArgs...).
		Where(`"closed_at" IS NULL`).
		Where(`"due_at" IS NOT NULL`).
		Where(unclockedWhere, unclockedArgs...).
		Exec(ctx)
	if err != nil {
		return 0, fmt.Errorf("take the deadline off what has nothing to take: %w", err)
	}
	gone, err := database.Affected(result)
	if err != nil {
		return 0, fmt.Errorf("take the deadline off what has nothing to take: %w", err)
	}
	return int(gone), nil
}

// clearOnTags removes the deadline from open findings in releases that were
// built once.
//
// Like end-of-life and unlike the line, this takes the deadline away from a
// known-exploited finding too. A line is a claim about how bad something has to
// be before it is worth an afternoon, and exploitation answers that; a tag not
// moving is not an opinion about the finding at all. The finding is still
// recorded, still counted and still reportable — what ends is the clock.
func (s *Store) clearOnTags(ctx context.Context) (int, error) {
	tags, err := catalog.NewStore(s.db).TagBranchesAndTags(ctx)
	if err != nil {
		return 0, err
	}
	return s.clearClockOn(ctx, tags, "what cannot change")
}

// clearPastEndOfLife removes the deadline from open findings on releases that
// have gone out of support.
//
// Unlike the line, this one takes the deadline away from a known-exploited
// finding too. A line is a claim about how bad something has to be before it
// is worth an afternoon, and exploitation answers that; end-of-life is a
// statement that nothing on this release will be fixed at all, which no
// property of a finding argues with. The finding is still recorded, still
// counted and still reportable — what ends is the clock.
func (s *Store) clearPastEndOfLife(ctx context.Context) (int, error) {
	past, err := catalog.NewStore(s.db).BranchesAndTagsPastEndOfLife(ctx, s.now().UTC())
	if err != nil {
		return 0, err
	}
	return s.clearClockOn(ctx, past, "what is out of support")
}

// clearClockOn takes the deadline off every open finding in these releases.
//
// The two passes above differ in which releases they are about and in what a
// failure says; the write is this one statement. They are two passes because
// Recompute argues for that explicitly: a release can
// be both a tag and out of support, and one pass merging the lists would
// report one number where the receipt says which rule ended the clock.
//
// The count is what the database says it matched, and a failure to read it is
// a failure: a number quietly short is a receipt saying less work was done
// than was done, which is the shape somebody investigates for an afternoon.
func (s *Store) clearClockOn(ctx context.Context, branchesAndTags []int64, why string) (int, error) {
	if len(branchesAndTags) == 0 {
		return 0, nil
	}
	cleared := 0
	kinds, kindArgs := kind.Ranking.Where(`"kind"`)
	err := database.IDsInBatches(ctx, branchesAndTags, func(ctx context.Context, batch []int64) error {
		result, err := s.db.NewUpdate().
			Model((*Finding)(nil)).
			Set(`"due_at" = NULL`).
			Where(kinds, kindArgs...).
			Where(`"closed_at" IS NULL`).
			Where(`"due_at" IS NOT NULL`).
			Where(`"build_id" IN (SELECT "b"."id" FROM "build" AS "b"
				WHERE "b"."branch_or_tag_id" IN (?))`, bun.List(batch)).
			Exec(ctx)
		if err != nil {
			return fmt.Errorf("take the deadline off %s: %w", why, err)
		}
		n, err := database.Affected(result)
		if err != nil {
			return fmt.Errorf("take the deadline off %s: %w", why, err)
		}
		cleared += int(n)
		return nil
	})
	return cleared, err
}

// clearBelowMinimumSeverity removes the deadline from open findings their product does
// not consider worth triaging.
func (s *Store) clearBelowMinimumSeverity(ctx context.Context) (int, error) {
	products, err := s.everyProduct(ctx)
	if err != nil {
		return 0, err
	}

	cleared := 0
	kinds, kindArgs := kind.Ranking.Where(`"kind"`)
	for _, productID := range products {
		floor, err := MinimumSeverityFor(ctx, s.db, productID)
		if err != nil {
			return cleared, err
		}
		words := floor.admits()
		if len(words) == 0 {
			continue
		}
		// Everything this product holds that the line does not admit, and is
		// not exploited — being exploited is a fact rather than a rating, and
		// no line sets it aside, whether the world reported it or this
		// product recorded being attacked.
		result, err := s.db.NewUpdate().
			Model((*Finding)(nil)).
			Set(`"due_at" = NULL`).
			Where(kinds, kindArgs...).
			Where(`"closed_at" IS NULL`).
			Where(`"due_at" IS NOT NULL`).
			Where(`"urgency_exploited" = ?`, false).
			Where(`"urgency_incident" = ?`, false).
			Where(inThisProduct, productID).
			Where(`"vulnerability_id" NOT IN (SELECT "v"."id" FROM "vulnerability" AS "v" `+
				rating.Here+` WHERE `+rating.BandExpr+` IN (?))`, productID, bun.List(words)).
			Exec(ctx)
		if err != nil {
			return cleared, fmt.Errorf("take the deadline off what is below the line: %w", err)
		}
		n, err := database.Affected(result)
		if err != nil {
			return cleared, fmt.Errorf("take the deadline off what is below the line: %w", err)
		}
		cleared += int(n)
	}
	return cleared, nil
}

// recomputeSlice is how many identifiers one rewriting statement covers.
//
// Large enough that the statement count stays small, small enough that no one
// of them holds the connection long. Twenty thousand rows is well under a
// second on every engine here.
const recomputeSlice = 20_000

// everyProduct is the identifiers of every product, in a stable order.
//
// Both passes that rewrite deadlines walk products, because both compare a
// rating and a rating belongs to one. Read through one place so the two cannot
// come to disagree about what the set is.
func (s *Store) everyProduct(ctx context.Context) ([]int64, error) {
	var products []int64
	if err := s.db.NewSelect().
		TableExpr(`"product" AS "p"`).
		ColumnExpr(`"p"."id"`).
		OrderExpr(`"p"."id"`).
		Scan(ctx, &products); err != nil {
		return nil, fmt.Errorf("read which products there are: %w", err)
	}
	return products, nil
}

// soleHolderExpr is the party holding every occurrence a grouped row over
// findings under "f" covers, and NULL where any is unheld or two hold them.
const soleHolderExpr = `CASE WHEN COUNT("f"."assigned_to") = COUNT(*)
	AND MIN("f"."assigned_to") = MAX("f"."assigned_to")
	THEN MIN("f"."assigned_to") END`
