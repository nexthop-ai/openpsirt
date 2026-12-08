// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/rating"
)

// Disposed is one known vulnerability in one build, and what was decided about
// it — including nothing.
//
// The complement of the audit list rather than a variant of it. The audit list
// says what was decided; an auditor's first question is what was *known*,
// decided or not. Assembling that from the findings list means running it four
// times with different state filters and joining by hand, and the rows carry
// none of the who or the when.
type Disposed struct {
	Vulnerability string
	Severity      string
	Component     string
	Version       string
	// Purl is the component's package identifier, which tells two components
	// of one name and one version apart.
	Purl       string
	Occurrence string
	// Consumer is what pulls the component in, empty where the build holds it
	// directly. The occurrence identity is derived from content and is a hash, so
	// it correlates two rows and tells nobody where anything is; this is the
	// name an auditor reads.
	Consumer string
	// State is where this stands, in the four words the state filter uses.
	// "undecided" is the row an auditor is looking for and the one every other
	// report leaves out.
	State DecisionStanding
	// Outcome and Justification are what was proposed, where anything was.
	Outcome       string
	Justification string
	// ProposedBy and ProposedAt are who proposed it and when; ApprovedBy and
	// ApprovedAt are who agreed. Two different people is the whole of the
	// separation-of-duties control, so both are carried rather than a count.
	ProposedBy string
	ProposedAt *time.Time
	ApprovedBy string
	ApprovedAt *time.Time
	// AgreementCarried says the agreement was given for an earlier decision and
	// carried onto this one, which is what a re-affirmation stands on. The
	// person named read those words rather than these, and a register that
	// did not say so reported them as having agreed to reasoning they have
	// never seen.
	AgreementCarried bool
	// OpenedAt is when this was first seen here and ClosedAt when it stopped
	// being present. DueAt is the deadline it carried, and Met says whether
	// it was closed by then — answerable only for something that closed.
	OpenedAt time.Time
	ClosedAt *time.Time
	DueAt    *time.Time
	Met      *bool
	// ClosedBecause is the category the closure was recorded under and
	// ClosedNote the sentence the person who closed it typed. Both, because
	// the category says a fix happened and the note says what the fix was:
	// "fixed" and "because the patch was backported in 2.4.1-3" answer
	// different questions, and the second is the one somebody has years
	// later. A closure a scan performed carries a category and no note —
	// nobody typed one — which is why the note is not required to be there.
	ClosedBecause Closure
	ClosedNote    string
	// UnaffectedBy is the record lines that closed this as unaffected, as
	// JSON: the issue's CVE record's, or those of the distribution whose
	// package installed the component, in the same shape. Empty on every
	// other row.
	UnaffectedBy string
	// Stated is the supplier's statement answering this occurrence: on a row
	// closed as disclaimed, the one that closed it, and on an open row, one
	// answering it on the routes through the supplier's product. Nil where
	// none does.
	Stated *SupplierSaid
}

// SupplierSaid is a supplier's statement as the register states it beside the
// occurrence it answers.
type SupplierSaid struct {
	Publisher     string
	Product       string
	Justification string
	Statement     string
	// Notes is the status notes the supplier gave, empty where it gave none.
	Notes    string
	Document string
}

// Register is every known vulnerability in one build with its disposition .
//
// Current state, and no `as_of`. The view is not reconstructed as of a past
// date: each row already carries the dates that evidence
// what is being checked, and a reconstruction would be a second answer about
// the past that has to be kept honest against the first.
//
// Closed rows are in it. What was known and dealt with is exactly what an
// auditor is asking about, and a register of only what is still open answers a
// different question.
func (s *Store) Register(ctx context.Context, subject access.Subject, buildID int64,
	only Registering, limit, offset int) ([]Disposed, int, error) {

	rows, err := s.RegisterPage(ctx, subject, buildID, only, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	total, err := s.registerSize(ctx, subject, buildID, only)
	if err != nil {
		return nil, 0, err
	}
	return rows, total, nil
}

// registerSize counts what a build holds, for the page that says so.
//
// Its own statement because it is its own cost: a scan of every finding in
// the build, which is a quarter of a million rows on a real image.
//
// Counted over the build's findings with only the joins a narrowing reads.
// Every other join is to one row or none, so it changes no count: the issue
// and the component a finding names, its consumer, the rating and the one
// decision on the record at the occurrence. Joined anyway, every finding of
// the build is matched to the decisions at its occurrence to count nothing.
func (s *Store) registerSize(ctx context.Context, subject access.Subject,
	buildID int64, only Registering) (int, error) {

	productID, narrow, err := s.registerNarrowing(ctx, subject, buildID)
	if err != nil {
		return 0, err
	}
	// Counted over the same narrowing the page reads: counted over the build
	// instead, a filtered page said how many rows the build holds and every
	// later offset was a page of a different list.
	total, err := only.narrow(s.registerKeys(productID, narrow, only, false)).ColumnExpr(`"f"."id"`).Count(ctx)
	if err != nil {
		return 0, fmt.Errorf("count what this build holds: %w", err)
	}
	return int(total), nil
}

// registerNarrowing is the one place that says which of a build's findings a
// subject may read, so the page and the count cannot come to differ about it.
func (s *Store) registerNarrowing(ctx context.Context, subject access.Subject,
	buildID int64) (int64, func(*bun.SelectQuery) *bun.SelectQuery, error) {

	productID, visible, err := readableIn(ctx, s.db, subject, buildID)
	if err != nil {
		return 0, nil, err
	}
	return productID, func(q *bun.SelectQuery) *bun.SelectQuery {
		kinds, args := kind.Register.Where(`"f"."kind"`)
		return q.TableExpr(`"finding" AS "f"`).
			Where(`"f"."build_id" = ?`, buildID).
			Where(`"f"."visibility" IN (?)`, bun.List(visible)).
			Where(kinds, args...)
	}, nil
}

// MayReadRegister answers whether this subject may read a build's register at
// all, without reading any of it.
//
// For the export, which streams: once the first byte is written the status is
// gone, so a refusal that arrives mid-stream can only be said in the file. A
// caller asks this first and refuses with a status, the way every other route
// refuses.
func (s *Store) MayReadRegister(ctx context.Context, subject access.Subject, buildID int64) error {
	_, _, err := s.registerNarrowing(ctx, subject, buildID)
	return err
}

// RegisterPage is a page of the register and nothing else.
//
// The count is not free and an export does not carry it. Counting is a
// scan of every finding in the build, and a file is written by asking for a
// page a thousand times — so counting each page would answer "how many are
// there altogether" a thousand times to fill in a number the file has no
// column for. The screen asks, once, through Register.
func (s *Store) RegisterPage(ctx context.Context, subject access.Subject, buildID int64,
	only Registering, limit, offset int) ([]Disposed, error) {

	productID, narrow, err := s.registerNarrowing(ctx, subject, buildID)
	if err != nil {
		return nil, err
	}
	limit = database.AWholeBuild.Of(limit)

	// The page's findings are chosen first, ordered and cut on the columns
	// the order reads, and everything else a row states is read for them
	// alone: joined before the cut, the decision at every occurrence, the
	// statement and the agreements were read for every finding of the build
	// to keep a page of them.
	keys := only.narrow(s.registerKeys(productID, narrow, only, true)).
		ColumnExpr(`"f"."id" AS "id"`).
		OrderExpr(registerOrder).
		Limit(int64(limit)).Offset(int64(offset))
	var rows []registerRow
	err = s.registerQuery(productID, func(q *bun.SelectQuery) *bun.SelectQuery {
		return q.TableExpr(`(?) AS "pg"`, keys).
			Join(`JOIN "finding" AS "f" ON "f"."id" = "pg"."id"`)
	}).Scan(ctx, &rows)
	if err != nil {
		return nil, fmt.Errorf("read what was decided about this build: %w", err)
	}

	out := make([]Disposed, 0, len(rows))
	for _, row := range rows {
		out = append(out, disposedFrom(row))
	}
	return out, nil
}

// RegisterEach walks the whole register, handing over one row at a time.
//
// An export does not page, because paging is what makes it cost. Written by
// asking for a page a thousand times, every page re-sorts the build's quarter
// of a million rows and then skips past the ones already written, so the
// deeper the file gets the more each page costs. Measured on a real build: 52
// minutes, and 0.69s for the first page against 3.41s for the last.
//
// One statement and one cursor instead. The sort happens once; nothing is
// skipped; 1.9 seconds for the same 249,288 rows, in the same order. The
// reason the export paged in the first place — that no complete list ever
// exists in memory — is what a cursor already gives: this holds one row.
//
// The screen still pages, because a screen is a page.
func (s *Store) RegisterEach(ctx context.Context, subject access.Subject, buildID int64,
	only Registering, each func(Disposed) error) error {

	productID, narrow, err := s.registerNarrowing(ctx, subject, buildID)
	if err != nil {
		return err
	}
	if s.pool == nil {
		return fmt.Errorf("the register is read over a database handle rather than inside a transaction")
	}
	rows, err := only.narrow(s.registerQuery(productID, narrow)).Rows(ctx)
	if err != nil {
		return fmt.Errorf("read what was decided about this build: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var row registerRow
		if err := s.pool.ScanRow(ctx, rows, &row); err != nil {
			return fmt.Errorf("read what was decided about this build: %w", err)
		}
		if err := each(disposedFrom(row)); err != nil {
			return err
		}
	}
	// Asked separately, because a statement that fails partway through
	// leaves Next reporting only that there are no more rows — which is what
	// a complete answer looks like.
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read what was decided about this build: %w", err)
	}
	return nil
}

// registerRow is one row of the register as the statement returns it.
//
// Named rather than declared inside the reader, because two readers return
// it: the screen's page, and the walk the export makes.
type registerRow struct {
	Vulnerability           string     `bun:"vulnerability"`
	Severity                string     `bun:"severity"`
	Component               string     `bun:"component"`
	Version                 string     `bun:"version"`
	Purl                    string     `bun:"purl"`
	Occurrence              string     `bun:"occurrence_identity"`
	Consumer                string     `bun:"consumer"`
	Outcome                 string     `bun:"outcome"`
	Justification           string     `bun:"justification"`
	DecisionOccurrenceState string     `bun:"decision_state"`
	ProposedBy              string     `bun:"proposed_by"`
	ProposedAt              *time.Time `bun:"proposed_at"`
	ApprovedBy              string     `bun:"approved_by"`
	ApprovedAt              *time.Time `bun:"approved_at"`
	Carried                 bool       `bun:"agreement_carried"`
	OpenedAt                time.Time  `bun:"opened_at"`
	ClosedAt                *time.Time `bun:"closed_at"`
	DueAt                   *time.Time `bun:"due_at"`
	ClosedBecause           string     `bun:"closed_because"`
	ClosedNote              string     `bun:"closed_note"`
	UnaffectedBy            string     `bun:"unaffected_by"`
	StatedBy                *int64     `bun:"stated_by"`
	StatedWho               string     `bun:"stated_who"`
	StatedIn                string     `bun:"stated_in"`
	StatedWhy               string     `bun:"stated_why"`
	StatedWords             string     `bun:"stated_words"`
	StatedNotes             string     `bun:"stated_notes"`
	StatedFile              string     `bun:"stated_file"`
}

// Registering narrows the register.
//
// An auditor's questions, and nothing that would make it a second findings
// list. What a register is asked is "show me what nobody decided", "show me
// the dismissals", "show me this component" — each of them a way of reading
// the same complete answer rather than a different question. What is left out
// is deliberate: a minimum severity, because the register applies none.
type Registering struct {
	// States keeps rows standing in any of these, by the four words the row
	// itself carries.
	States []DecisionStanding
	// Outcomes keeps rows whose standing decision is one of these.
	Outcomes []string
	// Component and Issue keep one of each, by name.
	Component string
	Issue     string
	// Open and Closed keep one side of the build's history. Both false is
	// everything, which is what a register is.
	Open   bool
	Closed bool
	// Because keeps rows closed for any of these reasons. A row still open
	// closed for none, so naming any keeps only closed rows.
	Because []Closure
}

// narrow applies it to the register's statement.
//
// Over the decision occurrence's own columns rather than over the word the row
// carries: the word is worked out as the row is read, and the two are the same
// rule spelled for a reader and for the engine.
func (r Registering) narrow(q *bun.SelectQuery) *bun.SelectQuery {
	if len(r.States) > 0 {
		var said []string
		for _, word := range r.States {
			if expr, known := registerState(word); known {
				said = append(said, expr)
			}
		}
		if len(said) == 0 {
			// A word none of the four recognizes keeps nothing, rather than
			// keeping everything: a filter that silently widens is how a
			// register reads as complete about rows it left out.
			return q.Where("1 = 0")
		}
		q = q.Where("(" + strings.Join(said, " OR ") + ")")
	}
	if len(r.Outcomes) > 0 {
		// Asked of a decision occurrence on the record, so a superseded
		// decision's outcome does not answer for an occurrence nothing stands
		// at.
		q = q.Where("("+onTheRecord+`COALESCE("cl"."outcome", '') ELSE '' END) IN (?)`,
			bun.List(r.Outcomes))
	}
	// The component's row name or the name the row's build stated, which is
	// the one the register shows.
	if r.Component != "" {
		folded := graph.Folded(r.Component)
		q = q.Where(`("c"."name_folded" = ? OR "f"."component_id" IN (SELECT "rn"."component_id"`+
			` FROM "graph_node" AS "rn" WHERE "rn"."build_id" = "f"."build_id" AND "rn"."name_folded" = ?))`,
			folded, folded)
	}
	if r.Issue != "" {
		// Typed, so matched on the folded name the way the issue was stored.
		q = q.Where(`"v"."identifier_folded" = ?`, FoldIdentifier(r.Issue))
	}
	// Both sides asked for is both sides, which is the whole register.
	if r.Open && !r.Closed {
		q = q.Where(`"f"."closed_at" IS NULL`)
	}
	if r.Closed && !r.Open {
		q = q.Where(`"f"."closed_at" IS NOT NULL`)
	}
	if len(r.Because) > 0 {
		q = q.Where(`"f"."closed_because" IN (?)`, bun.List(r.Because))
	}
	return q
}

// registerState is the predicate behind one of the four words a register row
// carries, spelled beside the column they are read from so the filter and the
// word cannot come to mean different things.
func registerState(word DecisionStanding) (string, bool) {
	live := `"de"."live_key" IS NOT NULL`
	lapsed := `"de"."state" = '` + StateLapsed + `'`
	switch word {
	case StandingUndecided:
		return `"de"."id" IS NULL`, true
	case StandingAgreed:
		return "(" + live + ` AND "de"."state" = '` + StateApproved + `')`, true
	case StandingLapsed:
		return "(" + lapsed + ")", true
	case StandingWaiting:
		return "(" + live + ` AND "de"."state" NOT IN ('` + StateApproved + `', '` + StateLapsed + `'))`, true
	default:
		return "", false
	}
}

// registerOrder is the register's order: by issue, the name the build
// stated for the component, the occurrence, and the finding, which makes it
// total, so no row is repeated or skipped from one page to the next.
var registerOrder = `"v"."identifier", ` + registerComponent + `, "f"."occurrence_identity", "f"."id"`

// registerComponent is the name the build stated for the component, which a
// row shows and the order reads.
var registerComponent = graph.StatedName("sn", `"f"."build_id"`, `"f"."component_id"`, "c")

// registerKeys is the build's findings narrowed for a reader, with what the
// narrowing reads and, where ordered, what the order reads, and nothing else:
// the issue, the component and the name the build stated for it, and the
// decision on the record only where a narrowing asks about it.
func (s *Store) registerKeys(productID int64, narrow func(*bun.SelectQuery) *bun.SelectQuery,
	only Registering, ordered bool) *bun.SelectQuery {

	var q *bun.SelectQuery
	if len(only.States) > 0 || len(only.Outcomes) > 0 {
		q = s.registerJoins(productID, narrow)
	} else {
		q = narrow(s.db.NewSelect())
		if ordered || only.Issue != "" {
			q = q.Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`)
		}
		if ordered || only.Component != "" {
			q = q.Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`)
		}
	}
	if ordered {
		q = q.Join(graph.StatedJoin("sn", `"f"."build_id"`, `"f"."component_id"`))
	}
	return q
}

// registerJoins is the build's findings with everything a row or a filter is
// asked about joined in: what a row is read from, and what the page and the
// count are narrowed over where a narrowing asks about the decision.
//
// One spelling, because the count is a statement of its own and a narrowing
// applied to one and not the other is a page of one list with the total of
// another.
func (s *Store) registerJoins(productID int64,
	narrow func(*bun.SelectQuery) *bun.SelectQuery) *bun.SelectQuery {

	return narrow(s.db.NewSelect()).
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`).
		Join(rating.Here, productID).
		Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
		// The component's consumer. Left, because a build holds some
		// components directly and those have no consumer at all.
		Join(`LEFT JOIN "component" AS "uc" ON "uc"."id" = "f"."consumer_id"`).
		// The one decision on the record at the occurrence, or none, filed under
		// any issue read as the finding's.
		Join(`LEFT JOIN (`+DecisionOccurrences+`) ON `+DecisionOccurrenceAt("?")+`
			AND `+onTheRecordHere, productID).
		Join(`LEFT JOIN "decision" AS "cl" ON "cl"."id" = "de"."decision_id"`)
}

// onTheRecordHere picks, among every decision row ever written at an occurrence,
// the one the register reports: the live decision that covers the finding's
// versions, or where none does, the latest lapsed one. A withdrawn row is on
// no record, and a live decision keyed on other versions answers for another
// build's finding at the same occurrence.
//
// Rows are never deleted, so an occurrence carries its whole history, and
// matched by occurrence alone an occurrence withdrawn and proposed again reads
// twice. The versions are the findings list's own test, so the register and the
// list agree about every occurrence. The decision's outcome is read by a scalar
// rather than through the join, because the decision joined is the one this
// condition selects.
//
// Two live decisions can cover one finding: a decision keyed on its versions and
// a correction, which covers the occurrence at any version. The one reported is
// the one the finding's own screen names: the correction in force, and
// otherwise the oldest.
var onTheRecordHere = `(("de"."live_key" IS NOT NULL AND ` + keyMatchesOn("de", outcomeOf("de")) + `
	AND NOT EXISTS (SELECT 1 FROM "decision_occurrence" AS "d3"
		JOIN "vulnerability" AS "d3v" ON "d3v"."id" = "d3"."vulnerability_id"
		WHERE "d3"."product_id" = "de"."product_id"
		  AND "d3v"."issue_id" = "dv"."issue_id"
		  AND "d3"."occurrence_identity" = "de"."occurrence_identity"
		  AND "d3"."live_key" IS NOT NULL
		  AND ` + keyMatchesOn("d3", outcomeOf("d3")) + `
		  AND (` + rankOf("d3") + ` < ` + rankOf("de") + `
		    OR (` + rankOf("d3") + ` = ` + rankOf("de") + ` AND "d3"."id" < "de"."id"))))
	OR ("de"."state" = '` + StateLapsed + `' AND NOT EXISTS (SELECT 1 FROM "decision_occurrence" AS "d2"
		JOIN "vulnerability" AS "d2v" ON "d2v"."id" = "d2"."vulnerability_id"
		WHERE "d2"."product_id" = "de"."product_id"
		  AND "d2v"."issue_id" = "dv"."issue_id"
		  AND "d2"."occurrence_identity" = "de"."occurrence_identity"
		  AND (("d2"."live_key" IS NOT NULL AND ` + keyMatchesOn("d2", outcomeOf("d2")) + `)
		    OR ("d2"."state" = '` + StateLapsed + `' AND "d2"."id" > "de"."id")))))`

// outcomeOf is the outcome of a decision occurrence's decision, as a scalar.
func outcomeOf(occurrence string) string {
	return `(SELECT "clr"."outcome" FROM "decision" AS "clr" WHERE "clr"."id" = "` + occurrence + `"."decision_id")`
}

// rankOf orders the live decisions at one occurrence the way the finding's screen
// does: a correction in force before anything else.
func rankOf(occurrence string) string {
	return `(CASE WHEN ` + outcomeOf(occurrence) + ` = '` + OutcomeMismatched + `'
		AND ` + InForceOn(occurrence) + `
		THEN 0 ELSE 1 END)`
}

// registerQuery is the register, unbounded. What a caller adds is how much of
// it they want.
//
// The standing decision at each occurrence, and the agreement it holds. Left
// joins throughout, because an occurrence nobody has decided about is the row
// this exists to show — an inner join answers the question the audit list
// already answers.
func (s *Store) registerQuery(productID int64,
	narrow func(*bun.SelectQuery) *bun.SelectQuery) *bun.SelectQuery {

	return s.registerJoins(productID, narrow).
		// A lapsed decision is on the record: who proposed and who approved
		// it is what a compliance reader comes here for, and the findings list
		// says "lapsed" about the same occurrence.
		Join(`LEFT JOIN "person" AS "pp" ON "pp"."id" = "de"."proposed_by"`).
		// The supplier's statement answering the occurrence, where one does.
		Join(`LEFT JOIN "received_vex_statement" AS "sr" ON "sr"."id" = "f"."stated_by"`).
		Join(WordsJoin("sr")).
		Join(NotesJoin("sr")).
		ColumnExpr(`"v"."identifier" AS "vulnerability"`).
		ColumnExpr(rating.EffectiveExpr + ` AS "severity"`).
		Join(graph.StatedJoin("sn", `"f"."build_id"`, `"f"."component_id"`)).
		ColumnExpr(registerComponent + ` AS "component"`).
		ColumnExpr(graph.StatedVersion("sn", `"f"."build_id"`, `"f"."component_id"`, "c") + ` AS "version"`).
		ColumnExpr(`"c"."purl" AS "purl"`).
		ColumnExpr(`"f"."occurrence_identity" AS "occurrence_identity"`).
		Join(graph.StatedJoin("sun", `"f"."build_id"`, `"f"."consumer_id"`)).
		ColumnExpr(`COALESCE(` + graph.StatedName("sun", `"f"."build_id"`, `"f"."consumer_id"`, "uc") + `, '') AS "consumer"`).
		// A decision counts where it is live or where it lapsed. Lapsed is what
		// happened to it and is part of the record; a superseded one is not,
		// and reporting it would say an occurrence is decided when it is not.
		ColumnExpr(onTheRecord + `COALESCE("cl"."outcome", '') ELSE '' END AS "outcome"`).
		ColumnExpr(onTheRecord + `COALESCE("cl"."justification", '') ELSE '' END AS "justification"`).
		ColumnExpr(onTheRecord + `"de"."state" ELSE '' END AS "decision_state"`).
		ColumnExpr(onTheRecord + `COALESCE("pp"."identity", '') ELSE '' END AS "proposed_by"`).
		ColumnExpr(onTheRecord + `"de"."proposed_at" ELSE NULL END AS "proposed_at"`).
		// The agreement that put it in force, asked as a scalar rather than
		// joined. Nothing makes an approval unique per decision — a second
		// approver adds a row — and joined, each extra one multiplies the
		// finding it belongs to on a page whose total counts findings, so the
		// page holds fewer findings than it says and every later offset skips
		// some of the register.
		ColumnExpr(onTheRecord + `COALESCE((SELECT "p2"."identity" FROM "decision_approval" AS "da2"
			JOIN "person" AS "p2" ON "p2"."id" = "da2"."approved_by"
			WHERE "da2"."decision_id" = "de"."decision_id" AND "da2"."withdrawn_at" IS NULL
			ORDER BY "da2"."approved_at", "da2"."id" LIMIT 1), '') ELSE '' END AS "approved_by"`).
		ColumnExpr(onTheRecord + `(SELECT MIN("da3"."approved_at") FROM "decision_approval" AS "da3"
			WHERE "da3"."decision_id" = "de"."decision_id" AND "da3"."withdrawn_at" IS NULL)
			ELSE NULL END AS "approved_at"`).
		// And whether that agreement was carried rather than given. The same
		// row the identity above comes from, ordered the same way, so the two
		// cannot describe different approvals.
		ColumnExpr(onTheRecord + `COALESCE((SELECT CASE WHEN "da4"."carried_from" IS NULL THEN 0 ELSE 1 END
			FROM "decision_approval" AS "da4"
			WHERE "da4"."decision_id" = "de"."decision_id" AND "da4"."withdrawn_at" IS NULL
			ORDER BY "da4"."approved_at", "da4"."id" LIMIT 1), 0) ELSE 0 END AS "agreement_carried"`).
		ColumnExpr(`"f"."opened_at" AS "opened_at"`).
		ColumnExpr(`"f"."closed_at" AS "closed_at"`).
		ColumnExpr(`"f"."due_at" AS "due_at"`).
		// The reason it closed, in both the words the tool chose and the words
		// a person typed. A closure with no reason is refused, so the reason
		// given is read back here for whoever asks.
		ColumnExpr(`COALESCE("f"."closed_because", '') AS "closed_because"`).
		ColumnExpr(`COALESCE("f"."closed_note", '') AS "closed_note"`).
		ColumnExpr(`COALESCE("f"."unaffected_by", '') AS "unaffected_by"`).
		ColumnExpr(`"f"."stated_by" AS "stated_by"`).
		ColumnExpr(`COALESCE("sr"."publisher", '') AS "stated_who"`).
		ColumnExpr(`COALESCE("sr"."within", "sr"."component", '') AS "stated_in"`).
		ColumnExpr(`COALESCE("sr"."justification", '') AS "stated_why"`).
		ColumnExpr(WordsColumn + ` AS "stated_words"`).
		ColumnExpr(NotesColumn + ` AS "stated_notes"`).
		ColumnExpr(`COALESCE("sr"."document", '') AS "stated_file"`).
		OrderExpr(registerOrder)
}

// onTheRecord opens the case expression each of the decision occurrence's own
// columns is wrapped in: a decision is part of this record where it is live or
// where it lapsed, and a superseded one is not.
const onTheRecord = `CASE WHEN "de"."live_key" IS NOT NULL OR "de"."state" = '` + StateLapsed + `' THEN `

// disposedFrom is one row as the register states it.
func disposedFrom(row registerRow) Disposed {
	one := Disposed{
		Vulnerability: row.Vulnerability, Severity: row.Severity,
		Component: row.Component, Version: row.Version, Purl: row.Purl, Occurrence: row.Occurrence,
		Consumer: row.Consumer,
		Outcome:  row.Outcome, Justification: row.Justification,
		ProposedBy: row.ProposedBy, ProposedAt: row.ProposedAt,
		ApprovedBy: row.ApprovedBy, ApprovedAt: row.ApprovedAt,
		AgreementCarried: row.Carried,
		OpenedAt:         row.OpenedAt, ClosedAt: row.ClosedAt, DueAt: row.DueAt,
		ClosedBecause: Closure(row.ClosedBecause), ClosedNote: row.ClosedNote,
		UnaffectedBy: row.UnaffectedBy,
	}
	if row.StatedBy != nil {
		one.Stated = &SupplierSaid{
			Publisher: row.StatedWho, Product: row.StatedIn, Justification: row.StatedWhy,
			Statement: row.StatedWords, Notes: row.StatedNotes, Document: row.StatedFile,
		}
	}
	// The same four words the state filter uses, at the grain of one
	// occurrence: an occurrence has one standing decision or none, so there is no
	// aggregate to take here and no way for this to disagree with the
	// list.
	one.State = occurrenceStanding(row.DecisionOccurrenceState)
	// A deadline met, which is answerable only for something that closed: an
	// open row has not missed its deadline, it has not reached the end of the
	// question.
	//
	// Closed exactly at the deadline met it. The rate reads the boundary
	// that way — something open at its deadline instant is not yet
	// overdue — and two screens that disagree about the same second are
	// two screens that disagree.
	//
	// Never answered for a closure saying the deadline was never one, which
	// met or missed nothing.
	if row.ClosedAt != nil && row.DueAt != nil && !slices.Contains(MetNothing(), Closure(row.ClosedBecause)) {
		met := !row.ClosedAt.After(*row.DueAt)
		one.Met = &met
	}
	return one
}

// occurrenceStanding is the standing of one occurrence, from the state of the
// decision standing there, or none. An occurrence has one standing decision or
// none, so there is no aggregate to take and no way for this to disagree with
// the list.
func occurrenceStanding(occurrence string) DecisionStanding {
	switch occurrence {
	case "":
		return StandingUndecided
	case StateApproved:
		return StandingAgreed
	case StateLapsed:
		return StandingLapsed
	default:
		return StandingWaiting
	}
}
