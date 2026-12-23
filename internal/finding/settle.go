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

	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/trail"
)

// liveDecision is a decision occurrence that still holds its key, as a merge
// settles it.
type liveDecision struct {
	ID              int64     `bun:"id"`
	DecisionID      int64     `bun:"decision_id"`
	ProductID       int64     `bun:"product_id"`
	VulnerabilityID int64     `bun:"vulnerability_id"`
	Occurrence      string    `bun:"occurrence_identity"`
	Component       *string   `bun:"component_upstream_version"`
	Consumer        *string   `bun:"consumer_upstream_version"`
	State           string    `bun:"state"`
	ProposedAt      time.Time `bun:"proposed_at"`
	// Outcome and Kind are the decision's.
	Outcome, Kind string
}

// answers is whether the decision is a standing correction, whose rows are
// answers the transaction may yet withdraw.
func (d liveDecision) answers() bool {
	return d.Kind == CorrectionBySource || d.Kind == CorrectionByName
}

// anyVersion is whether the decision stands at whatever versions the occurrence
// holds.
func (d liveDecision) anyVersion() bool { return slices.Contains(AnyVersionOutcomes(), d.Outcome) }

// outranks is whether one decision has more standing than another: approved
// over proposed, and otherwise the newer.
func (d liveDecision) outranks(other liveDecision) bool {
	if (d.State == StateApproved) != (other.State == StateApproved) {
		return d.State == StateApproved
	}
	if !d.ProposedAt.Equal(other.ProposedAt) {
		return d.ProposedAt.After(other.ProposedAt)
	}
	return d.ID > other.ID
}

// SupersededOccurrence is a live decision a merge took out of force because
// another live decision stood at the same occurrence under the other name.
type SupersededOccurrence struct {
	bun.BaseModel `bun:"table:decision_occurrence_superseded,alias:ds"`

	ID int64 `bun:"id,pk,autoincrement"`
	// DecisionOccurrenceID is the decision occurrence that lapsed and StandingID the one
	// that stands in its place.
	DecisionOccurrenceID int64 `bun:"decision_occurrence_id,notnull"`
	StandingID           int64 `bun:"standing_id,notnull"`
	MergeID              int64 `bun:"merge_id,notnull"`
	// Disagreed is whether the two said different things. A disagreement is
	// told to the product's triagers.
	Disagreed bool `bun:"disagreed,notnull"`
}

// Displaced is one record a merge took out of force because another stood
// in its place in the same product and said something different. The
// product's triagers are told.
type Displaced struct {
	Kind      DisplacedKind
	ProductID int64
	// RecordID is the record that stopped standing and StandingID the one that
	// stands in its place, both of Kind.
	RecordID   int64
	StandingID int64
	MergeID    int64
}

// DisplacedKind is which sort of record a merge displaced.
type DisplacedKind string

// The records a merge settles by standing.
const (
	// DisplacedDecisionOccurrence is a live decision at one occurrence.
	DisplacedDecisionOccurrence DisplacedKind = "decision"
	// DisplacedRating is a rating claim in one product.
	DisplacedRating DisplacedKind = "rating"
	// DisplacedIncident is an incident in the product through the issue.
	DisplacedIncident DisplacedKind = "incident"
)

// merged settles the decisions two issues held as one, but for those beside an
// answer that may yet be withdrawn, which finish settles.
func (o *settling) merged(ctx context.Context, db bun.IDB, kept, merge int64, now time.Time) error {
	m := laterDecisions{kept: kept, merge: merge, at: now}
	if err := db.NewSelect().Table("vulnerability").Column("id").
		Where(`"issue_id" = ?`, kept).OrderExpr(`"id"`).Scan(ctx, &m.names); err != nil {
		return fmt.Errorf("read what an issue is filed under: %w", err)
	}
	waits, err := o.settleDecisions(ctx, db, m, true)
	if waits {
		o.later = append(o.later, m)
	}
	return err
}

// settleDecisions leaves one live decision at each occurrence of the merged
// issue, and holds every live decision under the key of the issue it is read
// as.
//
// Decisions at different occurrences are untouched: they combine. Where one
// product and occurrence held a live decision under each name, about the same
// versions or with either standing at any version, the one with more standing
// stays and the other lapses, with a record naming the merge and the decision
// that stands in its place. The lapse is the one a moved version makes, and
// nothing else about the decision changes.
//
// A live decision then holds its key under the issue it is read as, because the
// key is what makes one live decision per occurrence a rule the database keeps.
// Left under the name it was filed under, a new decision about the same
// occurrence under the issue that stands would find nothing in its way.
//
// Where one of two is an answer of a standing correction and waiting is set,
// both are left as they are and it reports so: the answer may be withdrawn
// once the transaction's findings are written.
func (o *settling) settleDecisions(ctx context.Context, db bun.IDB, m laterDecisions, waiting bool) (bool, error) {
	live, err := liveAbout(ctx, db, m.names)
	if err != nil {
		return false, err
	}

	type at struct {
		product    int64
		occurrence string
	}
	byOccurrence := map[at][]liveDecision{}
	var order []at
	for _, d := range live {
		key := at{d.ProductID, d.Occurrence}
		if _, seen := byOccurrence[key]; !seen {
			order = append(order, key)
		}
		byOccurrence[key] = append(byOccurrence[key], d)
	}
	lapsed, left := map[int64]bool{}, map[int64]bool{}
	for _, key := range order {
		for _, set := range colliding(byOccurrence[key]) {
			if waiting && slices.ContainsFunc(set, liveDecision.answers) {
				for _, d := range set {
					left[d.ID] = true
				}
				continue
			}
			if err := o.supersede(ctx, db, set, m.merge, m.at, lapsed); err != nil {
				return false, err
			}
		}
	}

	for _, d := range live {
		if lapsed[d.ID] || left[d.ID] || d.VulnerabilityID == m.kept {
			continue
		}
		key := LiveKey(d.ProductID, m.kept, d.Occurrence, orBlank(d.Component), orBlank(d.Consumer),
			d.anyVersion())
		if _, err := db.NewUpdate().TableExpr(`"decision_occurrence"`).
			Set(`"live_key" = ?`, key).
			Where(`"id" = ?`, d.ID).Exec(ctx); err != nil {
			return false, fmt.Errorf("hold decision occurrence %d under the issue it is read as: %w", d.ID, err)
		}
	}
	return len(left) > 0, nil
}

// liveAbout is every live decision filed under these names, oldest row first.
//
// What each decision is is read apart from its rows. Joined, two engines start
// from the few decisions there are and read every row of each, 84,000 for one
// correction, at every merge.
func liveAbout(ctx context.Context, db bun.IDB, names []int64) ([]liveDecision, error) {
	var live []liveDecision
	if err := db.NewSelect().
		TableExpr(`"decision_occurrence" AS "de"`).
		ColumnExpr(`"de"."id", "de"."decision_id", "de"."product_id", "de"."vulnerability_id", "de"."occurrence_identity"`).
		ColumnExpr(`"de"."component_upstream_version", "de"."consumer_upstream_version"`).
		ColumnExpr(`"de"."state", "de"."proposed_at"`).
		Where(`"de"."vulnerability_id" IN (?)`, bun.List(names)).
		Where(`"de"."live_key" IS NOT NULL`).
		OrderExpr(`"de"."id"`).
		Scan(ctx, &live); err != nil {
		return nil, fmt.Errorf("read what stands about the merged issue: %w", err)
	}
	of := map[int64]decisionSaid{}
	var ids []int64
	for _, d := range live {
		if _, seen := of[d.DecisionID]; !seen {
			of[d.DecisionID] = decisionSaid{}
			ids = append(ids, d.DecisionID)
		}
	}
	if err := database.IDsInBatches(ctx, ids, func(ctx context.Context, batch []int64) error {
		var some []decisionSaid
		err := db.NewSelect().TableExpr(`"decision"`).Column("id", "outcome", "kind").
			Where(`"id" IN (?)`, bun.List(batch)).Scan(ctx, &some)
		for _, one := range some {
			of[one.ID] = one
		}
		return err
	}); err != nil {
		return nil, fmt.Errorf("read the decisions about the merged issue: %w", err)
	}
	for i := range live {
		live[i].Outcome, live[i].Kind = of[live[i].DecisionID].Outcome, of[live[i].DecisionID].Kind
	}
	return live, nil
}

// decisionSaid is what a decision says and which kind it is.
type decisionSaid struct {
	ID      int64  `bun:"id"`
	Outcome string `bun:"outcome"`
	Kind    string `bun:"kind"`
}

// colliding is the sets of live decisions at one occurrence that hold one key
// under more than one name, which is what one issue holds one of.
//
// A decision standing at any version collides with another standing at any
// version. The rest collide where their versions agree. A decision at any
// version and a decision about particular versions stand side by side under one
// issue, so they stand side by side after a merge: the first is about identity
// and does not lapse to a decision about a version (REQ-25).
func colliding(here []liveDecision) [][]liveDecision {
	type held struct {
		anyVersion          bool
		component, consumer string
	}
	byVersions := map[held][]liveDecision{}
	var order []held
	for _, d := range here {
		key := held{anyVersion: true}
		if !d.anyVersion() {
			key = held{component: strings.TrimSpace(orBlank(d.Component)),
				consumer: strings.TrimSpace(orBlank(d.Consumer))}
		}
		if _, seen := byVersions[key]; !seen {
			order = append(order, key)
		}
		byVersions[key] = append(byVersions[key], d)
	}
	var sets [][]liveDecision
	for _, key := range order {
		set := byVersions[key]
		filed := map[int64]bool{}
		for _, d := range set {
			filed[d.VulnerabilityID] = true
		}
		if len(filed) > 1 {
			sets = append(sets, set)
		}
	}
	return sets
}

// supersede keeps the decision in a colliding set with the most standing and
// lapses the rest, recording why.
func (o *settling) supersede(ctx context.Context, db bun.IDB, set []liveDecision, mergeID int64,
	now time.Time, lapsed map[int64]bool) error {

	winner := set[0]
	for _, d := range set[1:] {
		if d.outranks(winner) {
			winner = d
		}
	}
	for _, d := range set {
		if d.ID == winner.ID {
			continue
		}
		if _, err := db.NewUpdate().TableExpr(`"decision_occurrence"`).
			Set(`"state" = ?`, StateLapsed).
			Set(`"ended_at" = ?`, now).
			Set(`"live_key" = NULL`).
			Where(`"id" = ?`, d.ID).Exec(ctx); err != nil {
			return fmt.Errorf("lapse decision occurrence %d, which a merge superseded: %w", d.ID, err)
		}
		record := &SupersededOccurrence{
			DecisionOccurrenceID: d.ID, StandingID: winner.ID, MergeID: mergeID,
			Disagreed: d.Outcome != winner.Outcome,
		}
		if _, err := db.NewInsert().Model(record).Exec(ctx); err != nil {
			return fmt.Errorf("record why decision occurrence %d lapsed: %w", d.ID, err)
		}
		lapsed[d.ID] = true
		if record.Disagreed {
			o.displaced = append(o.displaced, Displaced{
				Kind: DisplacedDecisionOccurrence, ProductID: d.ProductID,
				RecordID: d.ID, StandingID: winner.ID, MergeID: mergeID,
			})
		}
	}
	return nil
}

// settleRecords holds what a product said about the absorbed issue under the
// issue it is read as: its rating in force, its labels, and the rating claim and
// the incident that stand there.
//
// Where the kept issue already holds its own rating in force or label in that
// product, its own stays and the absorbed issue's goes: both are derived or
// current state, and one issue carries one of each.
func (v *Vulnerabilities) settleRecords(ctx context.Context, kept int64, absorbed Vulnerability,
	mergeID int64, now time.Time) error {

	gone := absorbed.ID
	var rated []IssueRating
	if err := v.db.NewSelect().Model(&rated).
		Where(`"ir"."vulnerability_id" IN (?, ?)`, kept, gone).
		Scan(ctx); err != nil {
		return fmt.Errorf("read what the merged issues are rated: %w", err)
	}
	moved, err := moveOrDrop(ctx, v.db, (*IssueRating)(nil), rated, kept, gone, "a rating in force",
		func(r IssueRating) int64 { return r.VulnerabilityID }, func(r IssueRating) int64 { return r.ProductID },
		func(r IssueRating) int64 { return r.ID })
	if err != nil {
		return err
	}
	for _, r := range moved {
		// Everything open against the issue in that product now ranks and is
		// clocked by it, including what the kept issue held before.
		if err := rerank(ctx, v.db, r.ProductID, kept, r.Severity); err != nil {
			return err
		}
		if err := redue(ctx, v.db, r.ProductID, kept, now); err != nil {
			return err
		}
	}

	// The rating a product recorded a flaw at goes with the rating in force
	// it backs. Where the kept issue already holds one in that product, its
	// own stays, as its rating in force does.
	var recorded []RecordedRating
	if err := v.db.NewSelect().Model(&recorded).
		Where(`"rr"."vulnerability_id" IN (?, ?)`, kept, gone).
		Scan(ctx); err != nil {
		return fmt.Errorf("read how the merged issues were recorded: %w", err)
	}
	if _, err := moveOrDrop(ctx, v.db, (*RecordedRating)(nil), recorded, kept, gone, "how a flaw was recorded",
		func(r RecordedRating) int64 { return r.VulnerabilityID }, func(r RecordedRating) int64 { return r.ProductID },
		func(r RecordedRating) int64 { return r.ID }); err != nil {
		return err
	}

	// A label is a product's word on a row, kept only while it is on it, so it
	// moves with the findings it marks. One already on the kept issue's row is
	// the same word said once.
	var labels []Label
	if err := v.db.NewSelect().Model(&labels).
		Where(`"ft"."vulnerability_id" IN (?, ?)`, kept, gone).
		Scan(ctx); err != nil {
		return fmt.Errorf("read what the merged issues are marked with: %w", err)
	}
	type marked struct {
		product, component int64
		label              string
	}
	if _, err := moveOrDrop(ctx, v.db, (*Label)(nil), labels, kept, gone, "a mark",
		func(t Label) int64 { return t.VulnerabilityID },
		func(t Label) marked { return marked{t.ProductID, t.ComponentID, t.Label} },
		func(t Label) int64 { return t.ID }); err != nil {
		return err
	}

	why, err := v.supersededBecause(ctx, kept, absorbed)
	if err != nil {
		return err
	}
	if err := v.settleRatingClaims(ctx, kept, gone, mergeID, now, why); err != nil {
		return err
	}
	if err := v.settleAttacks(ctx, kept, gone, mergeID, now, why); err != nil {
		return err
	}
	// An incident that now stands for the kept issue marks
	// every one of its findings in that product.
	var attacked []int64
	if err := v.db.NewSelect().TableExpr(`"incident"`).
		Column("product_id").
		Where(`"live_vulnerability_id" = ?`, kept).
		Scan(ctx, &attacked); err != nil {
		return fmt.Errorf("read where the kept issue was attacked: %w", err)
	}
	for _, product := range attacked {
		if err := IncidentChanged(ctx, v.db, product, kept, true, now); err != nil {
			return err
		}
	}
	return nil
}

// superseding is what a record a merge displaced carries: the name of the
// issue that stands, and the reason it stopped standing.
type superseding struct {
	kept    string
	because string
}

// supersededBecause is what a record a merge displaced carries as the reason
// it stopped standing.
func (v *Vulnerabilities) supersededBecause(ctx context.Context, kept int64,
	absorbed Vulnerability) (superseding, error) {

	var name string
	if err := v.db.NewSelect().Model((*Vulnerability)(nil)).
		Column("identifier").
		Where(`"vu"."id" = ?`, kept).
		Scan(ctx, &name); err != nil {
		return superseding{}, fmt.Errorf("read what the merged issue is called: %w", err)
	}
	return superseding{kept: name,
		because: "Superseded when " + absorbed.Identifier + " merged into " + name + "."}, nil
}

// trailSuperseded records in the administration trail that a merge took one
// record in a product out of force, against the merge rather than a person.
func (v *Vulnerabilities) trailSuperseded(ctx context.Context, why superseding,
	productID int64, was string) error {

	var product string
	if err := v.db.NewSelect().TableExpr(`"product" AS "p"`).
		ColumnExpr(`"p"."name"`).
		Where(`"p"."id" = ?`, productID).
		Scan(ctx, &product); err != nil {
		return fmt.Errorf("read which product a merge superseded a record in: %w", err)
	}
	return trail.NewStore(v.db).RecordByMerge(ctx, trail.Merge, trail.OnProduct(why.kept, product),
		trail.Said(was, true), trail.Said(why.because, true))
}

// standingClaim is a rating claim that holds its key, as a merge settles it.
type standingClaim struct {
	ID         int64     `bun:"id"`
	ProductID  int64     `bun:"product_id"`
	LiveID     int64     `bun:"live_vulnerability_id"`
	Severity   string    `bun:"severity"`
	State      string    `bun:"state"`
	ProposedAt time.Time `bun:"proposed_at"`
}

// outranks is whether one claim has more standing than another: in force over
// waiting for a second person, and otherwise the newer.
func (c standingClaim) outranks(other standingClaim) bool {
	if (c.State == AssessmentLive) != (other.State == AssessmentLive) {
		return c.State == AssessmentLive
	}
	if !c.ProposedAt.Equal(other.ProposedAt) {
		return c.ProposedAt.After(other.ProposedAt)
	}
	return c.ID > other.ID
}

// settleRatingClaims leaves one rating claim standing per product about the
// merged issue, held under the issue it is read as.
//
// Where each issue held one in a product, the one with more standing stays and
// the other is withdrawn with the merge as its reason. The rating in force is
// then worked out again from the claim that stands, and a pair that rated the
// issue differently is told to the product's triagers.
func (v *Vulnerabilities) settleRatingClaims(ctx context.Context, kept, gone, mergeID int64,
	now time.Time, why superseding) error {

	var standing []standingClaim
	if err := v.db.NewSelect().TableExpr(`"assessment"`).
		Column("id", "product_id", "live_vulnerability_id", "severity", "state", "proposed_at").
		Where(`"live_vulnerability_id" IN (?, ?)`, kept, gone).
		OrderExpr(`"id"`).
		Scan(ctx, &standing); err != nil {
		return fmt.Errorf("read the rating claims standing about the merged issue: %w", err)
	}
	retire := func(c, winner standingClaim) error {
		product := c.ProductID
		if _, err := v.db.NewUpdate().TableExpr(`"assessment"`).
			Set(`"state" = ?`, AssessmentWithdrawn).
			Set(`"decided_at" = ?`, now).
			Set(`"decided_by" = NULL`).
			Set(`"withdrawn_because" = ?`, why.because).
			Set(`"live_vulnerability_id" = NULL`).
			Where(`"id" = ?`, c.ID).Exec(ctx); err != nil {
			return fmt.Errorf("withdraw rating claim %d, which a merge superseded: %w", c.ID, err)
		}
		if err := v.trailSuperseded(ctx, why, product,
			"rating claim: "+c.Severity+", "+c.State); err != nil {
			return err
		}
		if c.Severity != winner.Severity {
			v.owed.displaced = append(v.owed.displaced, Displaced{
				Kind: DisplacedRating, ProductID: product,
				RecordID: c.ID, StandingID: winner.ID, MergeID: mergeID,
			})
		}
		return nil
	}
	settled := func(winner standingClaim, contested bool) error {
		product := winner.ProductID
		if winner.LiveID != kept {
			if _, err := v.db.NewUpdate().TableExpr(`"assessment"`).
				Set(`"live_vulnerability_id" = ?`, kept).
				Where(`"id" = ?`, winner.ID).Exec(ctx); err != nil {
				return fmt.Errorf("hold rating claim %d under the issue it is read as: %w", winner.ID, err)
			}
		}
		if contested {
			// The rating in force follows the claim that stands, and with it
			// where the product's findings sit and how long they have.
			if err := liveRating(ctx, v.db, product, kept, "", now); err != nil {
				return err
			}
		}
		return nil
	}
	return settleStanding(standing, func(c standingClaim) int64 { return c.ProductID },
		func(c standingClaim) int64 { return c.ID }, standingClaim.outranks, retire, settled)
}

// settleStanding leaves one row standing per product, among rows read in
// identifier order: the one that outranks every other. Each other row is
// retired against it, and then settled runs on it, told whether the product
// held more than one.
//
// Products are taken in the order their first row came, so the writes a merge
// makes are the same on every run.
func settleStanding[T any](rows []T, product, id func(T) int64, outranks func(a, b T) bool,
	retire func(loser, winner T) error, settled func(winner T, contested bool) error) error {

	byProduct := map[int64][]T{}
	var products []int64
	for _, row := range rows {
		p := product(row)
		if _, seen := byProduct[p]; !seen {
			products = append(products, p)
		}
		byProduct[p] = append(byProduct[p], row)
	}
	for _, p := range products {
		here := byProduct[p]
		winner := here[0]
		for _, row := range here[1:] {
			if outranks(row, winner) {
				winner = row
			}
		}
		for _, row := range here {
			if id(row) == id(winner) {
				continue
			}
			if err := retire(row, winner); err != nil {
				return err
			}
		}
		if err := settled(winner, len(here) > 1); err != nil {
			return err
		}
	}
	return nil
}

// standingAttack is an incident that holds its key, as a merge
// settles it.
type standingAttack struct {
	ID         int64     `bun:"id"`
	ProductID  int64     `bun:"product_id"`
	LiveID     int64     `bun:"live_vulnerability_id"`
	KnownAt    time.Time `bun:"known_at"`
	RecordedAt time.Time `bun:"recorded_at"`
}

// outranks is whether one record has more standing than another: the one
// recorded later, and otherwise the later row.
func (a standingAttack) outranks(other standingAttack) bool {
	if !a.RecordedAt.Equal(other.RecordedAt) {
		return a.RecordedAt.After(other.RecordedAt)
	}
	return a.ID > other.ID
}

// settleAttacks leaves one incident standing per product
// about the merged issue, held under the issue it is read as.
//
// Every standing record has the same standing, so where each issue held one
// in a product the newer stays and the other is cleared with the merge as its
// reason. A pair that dated the attack differently is told to the product's
// triagers, because the date is what every window after an attack counts
// from.
func (v *Vulnerabilities) settleAttacks(ctx context.Context, kept, gone, mergeID int64,
	now time.Time, why superseding) error {

	var standing []standingAttack
	if err := v.db.NewSelect().TableExpr(`"incident"`).
		Column("id", "product_id", "live_vulnerability_id", "known_at", "recorded_at").
		Where(`"live_vulnerability_id" IN (?, ?)`, kept, gone).
		OrderExpr(`"id"`).
		Scan(ctx, &standing); err != nil {
		return fmt.Errorf("read the incidents through the merged issue: %w", err)
	}
	retire := func(a, winner standingAttack) error {
		product := a.ProductID
		if _, err := v.db.NewUpdate().TableExpr(`"incident"`).
			Set(`"cleared_at" = ?`, now).
			Set(`"cleared_by" = NULL`).
			Set(`"cleared_because" = ?`, why.because).
			Set(`"live_vulnerability_id" = NULL`).
			Where(`"id" = ?`, a.ID).Exec(ctx); err != nil {
			return fmt.Errorf("clear incident %d, which a merge superseded: %w", a.ID, err)
		}
		if err := v.trailSuperseded(ctx, why, product,
			"incident, known "+a.KnownAt.UTC().Format(time.RFC3339)); err != nil {
			return err
		}
		if !a.KnownAt.Equal(winner.KnownAt) {
			v.owed.displaced = append(v.owed.displaced, Displaced{
				Kind: DisplacedIncident, ProductID: product,
				RecordID: a.ID, StandingID: winner.ID, MergeID: mergeID,
			})
		}
		return nil
	}
	settled := func(winner standingAttack, _ bool) error {
		if winner.LiveID == kept {
			return nil
		}
		if _, err := v.db.NewUpdate().TableExpr(`"incident"`).
			Set(`"live_vulnerability_id" = ?`, kept).
			Where(`"id" = ?`, winner.ID).Exec(ctx); err != nil {
			return fmt.Errorf("hold incident %d under the issue it is read as: %w",
				winner.ID, err)
		}
		return nil
	}
	return settleStanding(standing, func(a standingAttack) int64 { return a.ProductID },
		func(a standingAttack) int64 { return a.ID }, standingAttack.outranks, retire, settled)
}

// orBlank reads a version that may not have been stated.
func orBlank(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// moveOrDrop carries the absorbed issue's rows to the kept issue, and drops
// each whose key the kept issue already holds: one issue carries one of each.
// It answers the rows it moved. A row moved holds its key, so a second
// absorbed row of that key is dropped.
func moveOrDrop[T any, K comparable](ctx context.Context, db bun.IDB, model any, rows []T, kept, gone int64,
	what string, issue func(T) int64, key func(T) K, id func(T) int64) ([]T, error) {

	on := map[K]bool{}
	for _, r := range rows {
		if issue(r) == kept {
			on[key(r)] = true
		}
	}
	var moved []T
	for _, r := range rows {
		if issue(r) != gone {
			continue
		}
		k := key(r)
		if on[k] {
			if _, err := db.NewDelete().Model(model).Where(`"id" = ?`, id(r)).Exec(ctx); err != nil {
				return nil, fmt.Errorf("leave the kept issue's own %s: %w", what, err)
			}
			continue
		}
		on[k] = true
		if _, err := db.NewUpdate().Model(model).Set(`"vulnerability_id" = ?`, kept).
			Where(`"id" = ?`, id(r)).Exec(ctx); err != nil {
			return nil, fmt.Errorf("carry %s to the issue it is about: %w", what, err)
		}
		moved = append(moved, r)
	}
	return moved, nil
}
