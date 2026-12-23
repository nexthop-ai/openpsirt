// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triage

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/filed"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/markdown"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
	"github.com/nexthop-ai/openpsirt/internal/trail"
)

// Incident is somebody's record that this product was exploited through
// an issue.
//
// The one fact about exploitation that nothing computes. A feed says a
// vulnerability is being exploited somewhere in the world, and a triage
// outcome says the vulnerability applies to this product; neither of those is
// this. It arrives from a customer, a researcher or an investigation, and it
// is the only one of the three that is an incident.
//
// Against the issue and one product, which is the shape an assessment already
// has. An occurrence would be wrong twice over: the attack is a fact about the
// product rather than about a dependency path, and keyed to an occurrence it would
// lapse the next time somebody rebuilt.
//
// It lives here rather than beside the findings because of what it does to
// them. A decision that the issue does not apply is refused while it stands, and
// a record arriving over such a decision takes that decision's agreement back —
// those are the rules for what may be decided and for when a decision stops
// applying, which is this package.
//
// Nothing verifies it, and nothing could. That is what makes it append-only,
// and what makes clearing it a deliberate act with a name and a reason
// attached.
type Incident struct {
	bun.BaseModel `bun:"table:incident,alias:eh"`

	ID              int64 `bun:"id,pk,autoincrement"`
	VulnerabilityID int64 `bun:"vulnerability_id,notnull"`
	// ProductID is the product that was exploited. Recording one and clearing
	// one both ask for triage on this product: a record changes where this
	// product's findings sit and refuses a dismissal somebody there would
	// otherwise be free to make, and holding a role somewhere else buys
	// neither.
	ProductID int64 `bun:"product_id,notnull"`
	// KnownAt is when this became known here, which is what every window a
	// deployment might be under counts from.
	//
	// Supplied rather than taken from the clock. Somebody learns of an attack
	// before they reach a screen, and the gap between the two is exactly what
	// a window measures — recorded as the moment of typing, every window would
	// start late by however long it took to write it down.
	KnownAt time.Time `bun:"known_at,notnull"`
	// Grounds is what is being asserted and on what evidence. Required,
	// because nothing re-checks this and the grounds are the whole of what a
	// later reader has.
	Grounds    string    `bun:"grounds,notnull"`
	RecordedBy int64     `bun:"recorded_by,notnull"`
	RecordedAt time.Time `bun:"recorded_at,notnull"`
	// The clearing, where the record stopped standing. A person clears it,
	// since an incident that turned out not to be one is still a thing
	// somebody has to say. The one other clearing is a merge of two issues
	// that met a standing record under each name in this product: the newer
	// stands, the other is cleared with the merge as its reason, and no
	// person is named.
	ClearedAt      *time.Time `bun:"cleared_at"`
	ClearedBy      *int64     `bun:"cleared_by"`
	ClearedBecause *string    `bun:"cleared_because"`
	// LiveVulnerabilityID is the issue this is a record about while it still
	// stands, and null once it is cleared. Paired with the product under a
	// unique constraint, that is what enforces one standing record per issue
	// and product in the database rather than in a check — nulls do not
	// collide, so any number of cleared records sit beside the one that
	// stands.
	LiveVulnerabilityID *int64 `bun:"live_vulnerability_id"`
}

// Standing reports whether this record is the one in force.
func (e Incident) Standing() bool { return e.ClearedAt == nil }

// earliestKnown is the earliest year a moment may be recorded in.
//
// The column's own floor rather than a decision about history: two of the four
// engines store no moment before the year 1000, and one bound here is what
// stops a request being taken on two of them and refused on the other two.
// Well clear of it, because a record of an attack on software is not a
// medieval one.
const earliestKnown = 2000

// GroundsLimit is how much a record may say, in bytes.
//
// The same bound every other typed field here is held to. A record is read by
// somebody answering a question about an incident, not a place to keep an
// investigation.
const GroundsLimit = markdown.MaxBytes

// ErrIncidentStands is returned where a record already stands about an
// issue in this product. Another product's record is not in the way of one.
var ErrIncidentStands = refusal.New(
	"an incident already stands in this product through this issue")

// ErrNoSuchIncident is returned where a record is missing or is about an
// issue this subject may not be told about. One error for both, because
// telling them apart turns a record identifier into a directory.
var ErrNoSuchIncident = refusal.New("no incident is kept there")

// ErrContradictsIncident is returned where somebody states an issue does
// not apply to a product an incident stands in through it.
var ErrContradictsIncident = refusal.New(
	"an incident stands in this product through this issue, so it cannot also " +
		"record that the issue does not apply. Clear that record first, or record " +
		"an outcome that is true beside it")

// ErrBulkOverIncident is returned where one act over many issues would
// set aside or put off an issue an incident stands in this product through.
var ErrBulkOverIncident = refusal.New(
	"this selection reaches an issue an incident stands in this product through. " +
		"An act over many issues does not set that aside or put it off: take it out " +
		"of the selection and answer it at its own finding")

// settingAside reports whether a decision of this outcome takes a finding out of
// the working list or off its clock without promising work.
//
// A promise to upgrade or to patch hides the finding too, and is left out:
// the next scan checks every row it names, and a bulk promise over an attacked
// issue is the fix arriving rather than the response window's deadline leaving.
func settingAside(outcome Outcome) bool {
	return outcome.HidesRisk() && !outcome.Commits()
}

// RecordIncident records that this product was exploited through an
// issue.
//
// It cannot be refused by anything already on record. A dismissal standing at
// one of the issue's occurrences is a decision, and this is a fact — so the record
// is written and the agreement under the dismissal is taken back, returning
// those findings to the queue for somebody to answer again.
//
// One act, because half of it is worse than none: the record written without
// the agreement withdrawn leaves a product reading as exploited and as
// dismissed at once, which is the state the refusal at submission exists to
// make impossible from the other direction.
func (s *Store) RecordIncident(ctx context.Context, subject access.Subject,
	productID, vulnerabilityID int64, knownAt time.Time, grounds string) (
	*Incident, Undone, error) {

	var (
		recorded *Incident
		undone   Undone
	)
	if subject.Kind != access.Person || subject.ID == 0 {
		return nil, undone, refusal.New(
			"an incident is kept against whoever recorded it")
	}
	// Triage on this product, asked before anything in the request is
	// resolved, so a product somebody holds nothing on refuses in the same
	// words whether or not the issue is there.
	if !subject.TriagesIn(productID) {
		return nil, undone, access.Denied("record that this product was exploited")
	}
	if strings.TrimSpace(grounds) == "" {
		return nil, undone, refusal.New(
			"say what happened. Nothing re-checks an incident, so what " +
				"is written here is the whole of what the next person has")
	}
	if len(grounds) > GroundsLimit {
		return nil, undone, refusal.Errorf("what happened is longer than %d bytes", GroundsLimit)
	}
	// The same policy every other typed field goes through, run before the
	// text is stored rather than when it is read back.
	if err := markdown.Check(grounds); err != nil {
		return nil, undone, err
	}
	if knownAt.IsZero() {
		return nil, undone, refusal.New(
			"say when this became known, which is what any window counts from")
	}
	// Bounded at both ends, because the column is not. A moment still to come
	// is not one anybody learned of, and a moment before the range two of the
	// four engines store at all is a request they refuse where the other two
	// take it — the same answer for one request, decided by which database
	// this deployment runs.
	if knownAt.After(s.now().UTC()) {
		return nil, undone, refusal.New(
			"say when this became known. A moment still to come is not one anybody has learned of")
	}
	if knownAt.Year() < earliestKnown {
		return nil, undone, refusal.Errorf(
			"say when this became known. A moment before %d is not one this deployment holds",
			earliestKnown)
	}

	err := s.writing(ctx, func(ctx context.Context, within *Store, tx bun.Tx) error {
		// Reset on every attempt. A retry re-runs this closure, and a list of
		// who to tell appended to across two attempts tells somebody twice.
		undone = Undone{}

		// Inside the transaction, because a retry re-runs this against a
		// database that has moved and an authorization answered against the
		// old one describes a world that is gone.
		told, err := finding.MayBeToldOfWithin(ctx, tx, subject, productID, vulnerabilityID)
		if err != nil {
			return err
		}
		if !told {
			return ErrNoSuchIncident
		}

		now := within.now().UTC().Truncate(time.Microsecond)
		live := vulnerabilityID
		recorded = &Incident{
			VulnerabilityID: vulnerabilityID, ProductID: productID,
			KnownAt: knownAt.UTC().Truncate(time.Microsecond),
			Grounds: grounds, RecordedBy: subject.ID, RecordedAt: now,
			LiveVulnerabilityID: &live,
		}
		if _, err := tx.NewInsert().Model(recorded).Exec(ctx); err != nil {
			if database.IsDuplicate(err) {
				// The unique constraint over the live issue and product
				// refused it, which is the only thing that could: two records
				// arriving together both walk through any check made before
				// the write.
				return ErrIncidentStands
			}
			return fmt.Errorf("record that this product was exploited: %w", err)
		}
		if err := within.noteIncident(ctx, tx, subject, productID, vulnerabilityID,
			nil, trail.Said(recorded.KnownAt.UTC().Format(time.RFC3339), true)); err != nil {
			return err
		}
		if undone, err = within.unsayWhatARecordContradicts(ctx, subject, productID,
			vulnerabilityID, now); err != nil {
			return err
		}
		// A standing correction loses its answers about this issue
		// alone; it is one argument per issue, and the rest still hold.
		//
		// A pass beside this one reads no incident and answers, so every
		// correction standing here is restamped, an answer withdrawn or not.
		// The stamps are read before the answers.
		var standing []int64
		if err := tx.NewSelect().Model((*SourceCorrection)(nil)).Column("decision_id").
			Where(`"sc"."product_id" = ?`, productID).
			Where(`"sc"."withdrawn_at" IS NULL`).Scan(ctx, &standing); err != nil {
			return fmt.Errorf("read the standing corrections here: %w", err)
		}
		stamps, err := within.stampsOf(ctx, standing)
		if err != nil {
			return err
		}
		lapsed, err := finding.WithdrawForIncident(ctx, tx, productID, vulnerabilityID, now)
		if err != nil {
			return err
		}
		for _, decision := range standing {
			if err := within.restamp(ctx, decision, stamps[decision]); err != nil {
				return err
			}
		}
		if len(lapsed) > 0 {
			told, err := within.proposersOfAll(ctx, lapsed, database.InBulk.Most)
			if err != nil {
				return err
			}
			for i := range told {
				told[i].SourceWithdrawn = WithdrawnByIncident
			}
			undone.Lapsed = told
		}
		return finding.IncidentChanged(ctx, tx, productID, vulnerabilityID, true, now)
	})
	if err != nil {
		return nil, Undone{}, err
	}
	return recorded, undone, nil
}

// ClearIncident takes a record back.
//
// An explicit act with a person and a reason on it. Nothing else clears one:
// no scan, no rescan, no closure of the findings it was about. A record that
// turned out to be wrong is still a thing somebody has to say, and a record
// that quietly went away is one nobody can account for afterwards.
//
// What it does not do is put back what recording it undid. An agreement taken
// back is taken back; whether the dismissal was right is a question for
// whoever answers the finding, not something this may decide on their behalf.
func (s *Store) ClearIncident(ctx context.Context, subject access.Subject, id int64,
	because string) error {

	if subject.Kind != access.Person || subject.ID == 0 {
		return refusal.New("clearing an incident is recorded against whoever did it")
	}
	if strings.TrimSpace(because) == "" {
		return refusal.New(
			"say why. An incident is cleared by somebody deciding it was " +
				"wrong, and the deciding is what the next person needs")
	}
	if len(because) > GroundsLimit {
		return refusal.Errorf("the reason is longer than %d bytes", GroundsLimit)
	}
	if err := markdown.Check(because); err != nil {
		return err
	}

	return s.writing(ctx, func(ctx context.Context, within *Store, tx bun.Tx) error {
		record := new(Incident)
		if err := tx.NewSelect().Model(record).Where(`"eh"."id" = ?`, id).Scan(ctx); err != nil {
			return database.FromRead(err, ErrNoSuchIncident,
				fmt.Sprintf("read incident %d", id))
		}
		if !subject.TriagesIn(record.ProductID) {
			return ErrNoSuchIncident
		}
		told, err := finding.MayBeToldOfWithin(ctx, tx, subject,
			record.ProductID, record.VulnerabilityID)
		if err != nil {
			return err
		}
		if !told {
			return ErrNoSuchIncident
		}
		if !record.Standing() {
			return ErrNoSuchIncident
		}

		now := within.now().UTC().Truncate(time.Microsecond)
		res, err := tx.NewUpdate().Model((*Incident)(nil)).
			Set(`"cleared_at" = ?`, now).
			Set(`"cleared_by" = ?`, subject.ID).
			Set(`"cleared_because" = ?`, because).
			// Released, so another record may be kept about the same issue
			// here. What was cleared is history, and history must not stop
			// anybody recording the next thing that happens.
			Set(`"live_vulnerability_id" = ?`, nil).
			Where(`"id" = ?`, id).
			// Still standing when this lands. Two people clearing at once
			// would otherwise both write, and the second would overwrite the
			// first person's reason with their own.
			Where(`"cleared_at" IS NULL`).
			Exec(ctx)
		if err != nil {
			return fmt.Errorf("clear an incident: %w", err)
		}
		cleared, err := database.Affected(res)
		if err != nil {
			return fmt.Errorf("clear an incident: %w", err)
		}
		if cleared == 0 {
			return ErrNoSuchIncident
		}
		if err := within.noteIncident(ctx, tx, subject,
			record.ProductID, record.VulnerabilityID,
			trail.Said(record.KnownAt.UTC().Format(time.RFC3339), true), nil); err != nil {
			return err
		}
		return finding.IncidentChanged(ctx, tx,
			record.ProductID, record.VulnerabilityID, false, now)
	})
}

// noteIncident writes the act into the administrative trail.
//
// In the transaction that makes it, so a failure here fails the act. Both are
// one thing: an incident decides what the triage record may
// say, and one kept with nobody's name on it is the state the trail exists to
// prevent.
//
// The moment it became known is what goes in the trail, rather than the
// grounds. The grounds are on the record and are as long as somebody needed;
// what a reader of the trail is asking is when this started and when it
// stopped.
func (s *Store) noteIncident(ctx context.Context, tx bun.IDB, subject access.Subject,
	productID, vulnerabilityID int64, was, became *string) error {

	about, err := TrailAbout(ctx, tx, productID, vulnerabilityID)
	if err != nil {
		return err
	}
	return trail.NewStore(tx).Record(ctx, subject, trail.Incident, about, was, became)
}

// TrailAbout is what the administrative trail records a change to a record of
// being exploited about: the issue as it is filed here, on the product the
// record was recorded against. Composed from stored names, which is the shape
// the trail reads back when somebody asks what has happened about one issue.
func TrailAbout(ctx context.Context, tx bun.IDB, productID, vulnerabilityID int64) (string, error) {
	var named struct {
		Issue   string `bun:"issue"`
		Product string `bun:"product"`
	}
	err := tx.NewSelect().
		TableExpr(`"vulnerability" AS "v"`).
		ColumnExpr(`"v"."identifier" AS "issue"`).
		ColumnExpr(`(SELECT "p"."name" FROM "product" AS "p" WHERE "p"."id" = ?) AS "product"`,
			productID).
		Where(`"v"."id" = ?`, vulnerabilityID).
		Scan(ctx, &named)
	if err != nil {
		return "", fmt.Errorf("read what this record is about: %w", err)
	}
	return trail.OnProduct(named.Issue, named.Product), nil
}

// unsayWhatARecordContradicts takes back the agreements a record of this
// product being exploited through an issue contradicts.
//
// The decision itself stands. What is withdrawn is the second person's agreement
// to it, which returns the rows to the queue: somebody argued that this does
// not apply and somebody else agreed, and a record of the product being
// exploited through it is new evidence against both halves. Whether the decision
// was wrong is for whoever answers it again to say.
//
// That outcome, and an act over many issues that sets this one aside or puts
// it off. A decision that the scanner matched the wrong thing, made at the
// finding, is about identity rather than about applicability — being
// exploited through an issue says nothing about whether a particular
// component is the one the scanner meant — and the outcomes that promise work
// or put it off, made at the finding, are not contradicted by an attack at
// all. Made in bulk they are one sentence over a selection, and a standing
// incident is a deadline that does not leave anybody's list that way.
//
// Whole decisions, the way every other undo here works: the agreement is recorded
// against the decision, so taking it back takes it back for every row. A decision
// reaching occurrences in another product goes back to the queue whole, which is
// the same rule that stops a partial undo leaving rows approved under an
// agreement the record says was withdrawn.
//
// The count it answers is of the rows the person recording may read. The
// agreements are taken back whatever their visibility, because the record is
// about the issue in the product; a count of rows they may not read would say
// how much undisclosed work stood on the issue.
func (s *Store) unsayWhatARecordContradicts(ctx context.Context, subject access.Subject,
	productID, vulnerabilityID int64, now time.Time) (Undone, error) {

	by := subject.ID

	// The decisions with a live row here that this record contradicts, and that
	// somebody has agreed to. Read before anything is written: afterwards
	// there is nothing to tell them from the decisions that were already waiting.
	agreed, err := s.contradicted(ctx, s.db.NewSelect().
		TableExpr(`"decision_occurrence" AS "de"`).
		Join(`JOIN "decision" AS "cl" ON "cl"."id" = "de"."decision_id"`).
		Join(`JOIN "decision_approval" AS "da" ON "da"."decision_id" = "de"."decision_id"`+
			` AND "da"."withdrawn_at" IS NULL`), productID, vulnerabilityID)
	if err != nil {
		return Undone{}, err
	}
	if len(agreed) == 0 {
		return Undone{}, nil
	}

	// Who wrote them, read inside the same transaction as the writes that
	// follow and before them: what is being reported is who wrote the decisions
	// this took the agreement from, which the withdrawal does not change.
	var rows []int64
	if err := s.db.NewSelect().Model((*DecisionOccurrence)(nil)).
		ColumnExpr(`"id"`).
		Where(`"decision_id" IN (?)`, bun.List(agreed)).
		Order("id ASC").
		Scan(ctx, &rows); err != nil {
		return Undone{}, fmt.Errorf("read what stands against this issue here: %w", err)
	}
	told, err := s.proposersOf(ctx, rows)
	if err != nil {
		return Undone{}, err
	}

	// The rows that will return to waiting and the person recording may read,
	// counted before they move.
	shown, err := readableBy(s.db.NewSelect().Model((*DecisionOccurrence)(nil)).
		Where(`"de"."decision_id" IN (?)`, bun.List(agreed)).
		Where(`"de"."state" = ?`, Approved), subject, "de").Count(ctx)
	if err != nil {
		return Undone{}, fmt.Errorf("read what stands against this issue here: %w", err)
	}

	if _, err := s.db.NewUpdate().Model((*Approval)(nil)).
		Set(`"withdrawn_at" = ?`, now).
		Set(`"withdrawn_by" = ?`, by).
		Where(`"decision_id" IN (?)`, bun.List(agreed)).
		Where(`"withdrawn_at" IS NULL`).Exec(ctx); err != nil {
		return Undone{}, fmt.Errorf("take back what was agreed about this issue: %w", err)
	}
	if _, err := s.returnToWaiting(ctx, agreed); err != nil {
		return Undone{}, fmt.Errorf("take back what was agreed about this issue: %w", err)
	}
	return Undone{Rows: int64(shown), Told: told}, nil
}

// contradicted is the decisions with a live row here, among those q reads, that a
// incident contradicts: a decision that the issue does not
// apply, however it was made, and an act over many issues that sets this one
// aside or puts it off.
func (s *Store) contradicted(ctx context.Context, q *bun.SelectQuery, productID,
	vulnerabilityID int64) ([]int64, error) {

	var rows []struct {
		DecisionID int64 `bun:"decision_id"`
	}
	err := q.
		ColumnExpr(`"de"."decision_id" AS "decision_id"`).
		Where(`"de"."product_id" = ?`, productID).
		Where(finding.FiledUnder(filed.DecisionOccurrenceIssue), vulnerabilityID).
		Where(`"de"."live_key" IS NOT NULL`).
		Where(`"cl"."outcome" IN (?)`, bun.List(settingAsideOutcomes())).
		Scan(ctx, &rows)
	if err != nil {
		return nil, fmt.Errorf("read what stands against this issue here: %w", err)
	}
	seen := map[int64]bool{}
	var out []int64
	for _, row := range rows {
		if seen[row.DecisionID] {
			continue
		}
		seen[row.DecisionID] = true
		decision := new(Decision)
		if err := s.db.NewSelect().Model(decision).Where(`"cl"."id" = ?`, row.DecisionID).
			Scan(ctx); err != nil {
			return nil, fmt.Errorf("read what stands against this issue here: %w", err)
		}
		if decision.Outcome == NotApplicable {
			out = append(out, decision.ID)
			continue
		}
		bulk, err := s.overMany(ctx, *decision)
		if err != nil {
			return nil, err
		}
		if bulk {
			out = append(out, decision.ID)
		}
	}
	return out, nil
}

// overMany reports whether a decision is an act over many issues: one made that
// way, rows an approver or its author set aside from one, or one re-made
// after it lapsed.
//
// Followed back through what the decision came from. Setting rows aside makes a
// decision of its own, and one set aside from that makes another; re-affirming a
// lapsed decision makes it again as a decision at the finding, carrying the old
// agreement. Each is still the selection it began as, and the rule that no
// act over many issues reaches an attacked one would otherwise end one step
// from where it began.
//
// An extension carries one decision to one new issue, so it is not followed. A
// decision at the finding that came from nothing is one decision about one
// finding.
//
// A chain too long to follow is read as bulk. The rule refuses in doubt
// rather than letting a selection through on the length of its history.
func (s *Store) overMany(ctx context.Context, decision Decision) (bool, error) {
	for range 64 {
		switch decision.Kind {
		case BulkDecision:
			return true, nil
		case ReturnedDecision, FindingDecision:
		default:
			return false, nil
		}
		if decision.DerivedFrom == nil {
			return false, nil
		}
		from := *decision.DerivedFrom
		decision = Decision{}
		if err := s.db.NewSelect().Model(&decision).Where(`"cl"."id" = ?`, from).
			Scan(ctx); err != nil {
			return false, fmt.Errorf("read what this decision came from: %w", err)
		}
	}
	return true, nil
}

// standsIncident reports the issues an incident stands in this product
// through, among the ones named.
//
// Asked inside the transaction a decision is written in. Read before it opened,
// the answer would describe a world a retry has left behind — and the thing it
// decides is whether the decision may be written at all.
func standsIncident(ctx context.Context, tx bun.IDB, productID int64,
	issues []int64) (map[int64]bool, error) {

	return finding.Incident(ctx, tx, productID, issues)
}

// refuseIfIncident turns away a set of proposals that a standing record
// of this product being exploited refuses, at submission. refuseIncident
// holds which decisions those are.
//
// Recording it the other way round is allowed and does something different —
// the record lands and the decision goes back to the queue — because a fact
// cannot be refused and a decision can.
func (s *Store) refuseIfIncident(ctx context.Context, decision *Decision,
	proposals []Proposal) error {

	occurrences := make([]Occurrence, 0, len(proposals))
	for _, p := range proposals {
		occurrences = append(occurrences, p.Occurrence)
	}
	return s.refuseIncident(ctx, decision, occurrences)
}

// refuseIfIncidentOn is the same refusal asked of a decision's stored rows.
//
// Approving writes no decision occurrence, so it does not meet the refusal where rows
// are written. A decision proposed before a record arrived and agreed to after it
// is refused here, so no product reads as exploited and as dismissed at once.
func (s *Store) refuseIfIncidentOn(ctx context.Context, decision *Decision,
	rows []DecisionOccurrence) error {

	occurrences := make([]Occurrence, 0, len(rows))
	for _, row := range rows {
		occurrences = append(occurrences, Occurrence{
			ProductID: row.ProductID, VulnerabilityID: row.VulnerabilityID,
		})
	}
	return s.refuseIncident(ctx, decision, occurrences)
}

// settingAsideOutcomes is every outcome settingAside admits, for a query.
func settingAsideOutcomes() []Outcome {
	var out []Outcome
	for _, outcome := range Outcomes() {
		if settingAside(outcome) {
			out = append(out, outcome)
		}
	}
	return out
}

// refuseIncident is the rule itself, over wherever a decision lands.
//
// Two rules share the lookup. A decision that the issue does not apply is
// refused however it was made, because it contradicts the record. An act over
// many issues that sets one aside or puts it off is refused because a
// standing incident is a deadline somebody may be answering to, and one
// sentence over a selection is not how that leaves anybody's list.
func (s *Store) refuseIncident(ctx context.Context, decision *Decision, occurrences []Occurrence) error {
	if decision == nil {
		return nil
	}
	// The decision's outcome rather than each row's. One act is one argument and
	// the decision is where it is held; reading it off the rows would ask the
	// same question as many times as the act has occurrences.
	contradicts := decision.Outcome == NotApplicable
	bulk := false
	if !contradicts && settingAside(decision.Outcome) {
		var err error
		if bulk, err = s.overMany(ctx, *decision); err != nil {
			return err
		}
	}
	if !contradicts && !bulk {
		return nil
	}
	// One identifier per issue, not per occurrence. A decision over a kernel
	// covers thousands of occurrences and every one of them names the same issue,
	// so binding them all sends thousands of copies of one value — and a bare
	// list that long is refused outright by one engine, which would turn a
	// bulk dismissal into a driver error rather than a decision.
	byProduct := map[int64]map[int64]bool{}
	for _, occurrence := range occurrences {
		issues, held := byProduct[occurrence.ProductID]
		if !held {
			issues = map[int64]bool{}
			byProduct[occurrence.ProductID] = issues
		}
		issues[occurrence.VulnerabilityID] = true
	}
	for productID, issues := range byProduct {
		wanted := make([]int64, 0, len(issues))
		for id := range issues {
			wanted = append(wanted, id)
		}
		standing, err := standsIncident(ctx, s.db, productID, wanted)
		if err != nil {
			return err
		}
		if len(standing) > 0 {
			if contradicts {
				return ErrContradictsIncident
			}
			return ErrBulkOverIncident
		}
	}
	return nil
}

// IncidentAt is every record kept about one issue in one product, newest
// first, cleared ones among them.
//
// Cleared records are part of the answer rather than history to be hidden:
// what a regulator asks is what was known and when, and a record somebody took
// back is a thing that was said. It stays readable with who cleared it and
// why.
//
// One issue in one product, which is what makes the narrowing exact: whether
// this reader may be told of that pair is one question with one answer. A list
// across the deployment is a different shape — its total says how many records
// exist, which is a disclosure on its own — and it belongs with the surface
// that watches them.
//
// Unpaged, because the set is what a product has been attacked through with
// one issue. A deployment holding more of those than a page has a problem no
// paging would help with.
func (s *Store) IncidentAt(ctx context.Context, subject access.Subject,
	productID, vulnerabilityID int64) ([]Incident, error) {

	told, err := finding.MayBeToldOfWithin(ctx, s.db, subject, productID, vulnerabilityID)
	if err != nil {
		return nil, err
	}
	if !told {
		return nil, ErrNoSuchIncident
	}
	var kept []Incident
	err = s.db.NewSelect().Model(&kept).
		Where(`"eh"."product_id" = ?`, productID).
		Where(finding.FiledUnder(filed.ExploitedIssue), vulnerabilityID).
		Order("eh.recorded_at DESC", "eh.id DESC").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("read what this product was exploited through: %w", err)
	}
	return kept, nil
}
