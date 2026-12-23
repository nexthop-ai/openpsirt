// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

// What withdraws an answer of a standing correction, a correction by source
// paths or by name. Held here because a merge of two issues and a flaw widened
// to another build withdraw answers in the transaction that writes the
// findings, and the triage package, which writes the answers, reads this one.

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/filed"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// The kinds of a decision that is a standing correction.
const (
	CorrectionBySource = "source"
	CorrectionByName   = "name"
)

// StandingRule is what a standing correction names, as whether an issue is
// matched otherwise reads it.
type StandingRule struct {
	DecisionID int64 `bun:"decision_id"`
	ProductID  int64 `bun:"product_id"`
	// Kind is its decision's. Source is the other name of the package's
	// product where it is CorrectionByName, and otherwise the source package.
	Kind string `bun:"kind"`
	// Package is the identifying name of the package it answers.
	Package string `bun:"package_name"`
	Source  string `bun:"source_name"`
}

// StandingAnswer is the files that justified one occurrence a correction by
// source paths answered. A correction by name writes one too, with no files:
// it is what is withdrawn.
type StandingAnswer struct {
	bun.BaseModel `bun:"table:source_answer,alias:sa"`

	ID                   int64  `bun:"id,pk,autoincrement"`
	DecisionOccurrenceID int64  `bun:"decision_occurrence_id,notnull"`
	Files                string `bun:"files,notnull"`
	// WithdrawnAt is when the answer was withdrawn, WithdrawnBecause what
	// withdrew it, and WithdrawnOn the files the record listed then, empty
	// where it listed none or the record did not withdraw it.
	WithdrawnAt      *time.Time        `bun:"withdrawn_at"`
	WithdrawnBecause *AnswerWithdrawal `bun:"withdrawn_because"`
	WithdrawnOn      *string           `bun:"withdrawn_on"`
}

// AnswerWithdrawal is what withdrew an answer of a standing correction.
type AnswerWithdrawal string

const (
	// WithdrawnByRecord is the issue's record listing a file under the paths,
	// or no files.
	WithdrawnByRecord AnswerWithdrawal = "record"
	// WithdrawnByMatch is an open finding of the issue at the occurrence
	// matched another way than the correction names: for one by source paths,
	// on the package's own name, a CPE or another source; for one by name,
	// under the component's own name or a further one. A flaw a person
	// recorded is a match on the package itself, for either.
	WithdrawnByMatch AnswerWithdrawal = "match"
	// WithdrawnByIncident is an incident recorded through the issue in the
	// product.
	WithdrawnByIncident AnswerWithdrawal = "incident"
)

// LapseOccurrences marks these rows as lapsed at a moment and answers how many
// it matched.
//
// The live key is released for the same reason a withdrawal releases it: the
// decision no longer covers what is there, and somebody has to be able to
// decide about what is there now. Only a proposed or approved row is marked,
// so a row another sweep, a withdrawal or an approval moved in between is not
// counted here as well.
func LapseOccurrences(ctx context.Context, tx bun.IDB, ids []int64, moment time.Time) (int64, error) {
	result, err := tx.NewUpdate().TableExpr(`"decision_occurrence"`).
		Set(`"state" = ?`, StateLapsed).
		Set(`"ended_at" = ?`, moment).
		Set(`"live_key" = ?`, nil).
		Where(`"id" IN (?)`, bun.List(ids)).
		Where(`"state" IN (?, ?)`, StateProposed, StateApproved).
		Exec(ctx)
	if err != nil {
		return 0, err
	}
	return database.Affected(result)
}

// WithdrawAnswers lapses these rows of standing corrections and records
// on each answer when, why, and the files the record listed where it was the
// record. A row another writer moved in between is a lost race.
func WithdrawAnswers(ctx context.Context, db bun.IDB, ids []int64, moment time.Time,
	because AnswerWithdrawal, on *string) error {

	for start := 0; start < len(ids); start += database.BatchSize {
		chunk := ids[start:min(start+database.BatchSize, len(ids))]
		changed, err := LapseOccurrences(ctx, db, chunk, moment)
		if err != nil {
			return err
		}
		if changed != int64(len(chunk)) {
			return database.ErrGoAgain
		}
		if _, err := db.NewUpdate().Model((*StandingAnswer)(nil)).
			Set(`"withdrawn_at" = ?`, moment).
			Set(`"withdrawn_because" = ?`, because).
			Set(`"withdrawn_on" = ?`, on).
			Where(`"sa"."decision_occurrence_id" IN (?)`, bun.List(chunk)).
			Exec(ctx); err != nil {
			return fmt.Errorf("record why an answer was withdrawn: %w", err)
		}
	}
	return nil
}

// matchedElsewhere is a finding `f2` beside its build and the last run the
// build applied, for the FROM of a statement asking how it is matched.
const matchedElsewhere = `"finding" AS "f2"` +
	` JOIN "build" AS "b2" ON "b2"."id" = "f2"."build_id"` +
	` JOIN "branch_or_tag" AS "st2" ON "st2"."id" = "b2"."branch_or_tag_id"` +
	` LEFT JOIN "scan_run" AS "r2" ON "r2"."id" = "b2"."last_run_id"`

// matchedAnotherWay is the condition, with its arguments, that a finding of
// matchedElsewhere is matched otherwise than a correction names.
// MatchedOtherwiseAt says what that is.
func matchedAnotherWay(rule StandingRule) (string, []any) {
	if rule.Kind == CorrectionByName {
		// A finding naming no other name is under the component's own,
		// whichever release's scan wrote it: before other names were matched
		// under, its own was the only one.
		return `("f2"."matched_names" IS NULL OR "f2"."matched_names" <> ?)`, []any{rule.Source}
	}
	return `("f2"."matched_through" <> ? OR ("f2"."matched_through" IS NULL` +
		` AND ("r2"."sources_recorded" = ? OR "f2"."kind" = ?)))`, []any{rule.Source, true, Entered}
}

// MatchedOtherwiseAt is the condition, with its arguments, that an open
// finding of the issue at the occurrence, in any build of the product, is not
// matched the way the correction names. For one by source paths that is a match
// on the package's own name, a CPE, or another source; for one by name, a match
// under the component's own name or any name beside the one it names, a further
// name among them. The withdrawal and the answer both ask it, so an answer
// written is never one the next pass withdraws.
//
// For a correction by source paths, a finding holding no source is read as
// matched on the package only where the last run its build applied recorded
// sources. Under an earlier run its match was never read, and an unknown match
// withdraws nothing: withdrawing on it hides nothing, and loses every answer a
// build not yet scanned again holds.
//
// A flaw a person recorded is a match on the package itself whatever its
// build's last run recorded: no run reads it.
//
// product, issue and occurrence are the columns the statement names them by,
// the issue being the one findings are held under. Anything else is a
// programming error, because each is placed in the statement as written.
func MatchedOtherwiseAt(product, issue, occurrence string, rule StandingRule) (string, []any) {
	switch {
	case product == `"de"."product_id"` && issue == `"dv"."issue_id"` && occurrence == `"de"."occurrence_identity"`:
	case product == `"st"."product_id"` && issue == `"f"."vulnerability_id"` && occurrence == `"f"."occurrence_identity"`:
	default:
		panic("finding.MatchedOtherwiseAt: " + product + ", " + issue + " and " + occurrence +
			" are not columns a statement here names")
	}
	matched, args := matchedAnotherWay(rule)
	return `EXISTS (SELECT 1 FROM ` + matchedElsewhere +
		` WHERE "st2"."product_id" = ` + product +
		` AND "f2"."vulnerability_id" = ` + issue +
		` AND "f2"."occurrence_identity" = ` + occurrence +
		` AND "f2"."closed_at" IS NULL` +
		` AND ` + matched + `)`, args
}

// matchedOtherwise selects the occurrences a correction answered at one
// MatchedOtherwiseAt holds, whatever their state.
func matchedOtherwise(db bun.IDB, rule StandingRule) *bun.SelectQuery {
	otherwise, args := MatchedOtherwiseAt(`"de"."product_id"`, `"dv"."issue_id"`, `"de"."occurrence_identity"`, rule)
	return db.NewSelect().
		TableExpr(DecisionOccurrences).
		ColumnExpr(`"de"."id"`).
		Where(`"de"."decision_id" = ?`, rule.DecisionID).
		Where(otherwise, args...).
		OrderExpr(`"de"."id"`)
}

// MatchedOtherwise is the live answers of a correction at an occurrence
// MatchedOtherwiseAt holds, about one issue or, with zero, about any.
func MatchedOtherwise(ctx context.Context, db bun.IDB, rule StandingRule, issue int64) ([]int64, error) {
	query := matchedOtherwise(db, rule).
		Where(`"de"."state" IN (?, ?)`, StateProposed, StateApproved)
	if issue != 0 {
		// The names the issue is filed under are read first: with the product
		// they head one index, so this reads the issue's answers and not all
		// of the correction's.
		var names []int64
		if err := db.NewSelect().Table("vulnerability").Column("id").
			Where(`"issue_id" = ?`, issue).Scan(ctx, &names); err != nil {
			return nil, fmt.Errorf("read what an issue is filed under: %w", err)
		}
		query = query.Where(`"de"."product_id" = ?`, rule.ProductID).
			Where(`"de"."vulnerability_id" IN (?)`, bun.List(names))
	}
	var ids []int64
	if err := query.Scan(ctx, &ids); err != nil {
		return nil, fmt.Errorf("read what is matched otherwise than through %s: %w", rule.Source, err)
	}
	return ids, nil
}

// MatchedOtherwiseAmong is which of these occurrences of a correction, live or
// not, MatchedOtherwiseAt holds.
func MatchedOtherwiseAmong(ctx context.Context, db bun.IDB, rule StandingRule, ids []int64) (map[int64]bool, error) {
	out := map[int64]bool{}
	if err := database.IDsInBatches(ctx, ids, func(ctx context.Context, batch []int64) error {
		var some []int64
		if err := matchedOtherwise(db, rule).Where(`"de"."id" IN (?)`, bun.List(batch)).Scan(ctx, &some); err != nil {
			return err
		}
		for _, id := range some {
			out[id] = true
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read which answers are matched otherwise than through %s: %w", rule.Source, err)
	}
	return out, nil
}

// AnswerWithdrawn is one answer of a standing correction withdrawn beside a
// scan's own pass, and what withdrew it. Whoever proposed it is told.
type AnswerWithdrawn struct {
	DecisionOccurrenceID int64
	Because              AnswerWithdrawal
}

// settling is what a transaction owes once its findings are written: the
// answers of standing corrections it made untrue, by merging issues or opening
// findings, are withdrawn, then the decisions a merge left two of beside one of
// those answers are settled, and the corrections it contradicts are restamped.
//
// Store.settled is the one way to hold one, and finishes it. A transaction
// interning a run's report takes its Vulnerabilities from it, so none can
// merge issues and commit owing this.
type settling struct {
	now func() time.Time
	// issues is every issue merged into or given a finding.
	issues []int64
	// later is each merge that left two decisions at an occurrence where one is
	// an answer that may be withdrawn.
	later []laterDecisions
	// displaced is the records the merges took out of force because another
	// said something different in the same product.
	displaced []Displaced
	// withdrawn is the answers withdrawn.
	withdrawn []AnswerWithdrawn

	rules     []StandingRule
	stamps    map[int64]int
	contested map[int64]bool
}

// laterDecisions is one merge whose decisions are settled once answers are
// withdrawn, with the names the issue kept was filed under after it.
type laterDecisions struct {
	kept, merge int64
	names       []int64
	at          time.Time
}

// settled runs fn in one transaction and finishes what it owes in the same
// one, last. What it answers is of the attempt that committed.
func (s *Store) settled(ctx context.Context,
	fn func(ctx context.Context, tx bun.IDB, owed *settling) error) (*settling, error) {

	var owed *settling
	err := database.Within(ctx, s.db, func(ctx context.Context, tx bun.IDB) error {
		owed = &settling{now: s.now}
		if err := fn(ctx, tx, owed); err != nil {
			return err
		}
		return owed.finish(ctx, tx)
	})
	if err != nil {
		return &settling{}, err
	}
	return owed, nil
}

// vulnerabilities is the issues as a run's report names them, a merge it
// causes recording the run and owing to this transaction.
func (o *settling) vulnerabilities(tx bun.IDB, run int64) *Vulnerabilities {
	v := NewVulnerabilities(tx)
	v.run, v.owed = run, o
	return v
}

// finish does what is owed. It is asked once every finding is written, so a
// build being scanned is judged by what its scan reports and never by the rows
// that scan replaces.
func (o *settling) finish(ctx context.Context, db bun.IDB) error {
	if len(o.issues) == 0 {
		return nil
	}
	// The issue each stands as now, each once: one merge's issue kept can be
	// the next one's absorbed.
	stands := map[int64]int64{}
	if err := database.IDsInBatches(ctx, o.issues, func(ctx context.Context, batch []int64) error {
		some, err := IssuesOf(ctx, db, batch)
		for id, issue := range some {
			stands[id] = issue
		}
		return err
	}); err != nil {
		return err
	}
	if err := o.standing(ctx, db); err != nil {
		return err
	}
	if len(o.rules) > 0 {
		now := o.now().UTC().Truncate(time.Microsecond)
		kept := slices.Clone(o.issues)
		for i, id := range kept {
			kept[i] = stands[id]
		}
		slices.Sort(kept)
		kept = slices.Compact(kept)
		if err := o.attacked(ctx, db, kept, now); err != nil {
			return err
		}
		for _, issue := range kept {
			if err := o.rematched(ctx, db, issue, now); err != nil {
				return err
			}
		}
	}
	// After the answers, so one withdrawn takes no decision a person made out
	// of force.
	for _, merge := range o.later {
		if _, err := o.settleDecisions(ctx, db, merge, false); err != nil {
			return err
		}
	}
	return o.restamp(ctx, db)
}

// attacked withdraws every live answer about each issue in each product an
// incident stands in through it, which a merge can bring to an issue answered
// under its other name. A pass beside this transaction reads no incident and
// answers, so each correction there is restamped, an answer withdrawn or not.
func (o *settling) attacked(ctx context.Context, db bun.IDB, issues []int64, now time.Time) error {
	type incident struct {
		ProductID int64 `bun:"product_id"`
		Issue     int64 `bun:"live_vulnerability_id"`
	}
	var standing []incident
	if err := database.IDsInBatches(ctx, issues, func(ctx context.Context, batch []int64) error {
		var some []incident
		err := db.NewSelect().TableExpr(`"incident"`).Column("product_id", "live_vulnerability_id").
			Where(`"live_vulnerability_id" IN (?)`, bun.List(batch)).
			OrderExpr(`"live_vulnerability_id", "product_id"`).Scan(ctx, &some)
		standing = append(standing, some...)
		return err
	}); err != nil {
		return fmt.Errorf("read where the merged issues were attacked: %w", err)
	}
	for _, at := range standing {
		here := false
		for _, rule := range o.rules {
			if rule.ProductID == at.ProductID {
				here, o.contested[rule.DecisionID] = true, true
			}
		}
		if !here {
			continue
		}
		ids, err := WithdrawForIncident(ctx, db, at.ProductID, at.Issue, now)
		if err != nil {
			return err
		}
		o.withdrew(ids, WithdrawnByIncident)
	}
	return nil
}

// withdrew records answers withdrawn.
func (o *settling) withdrew(ids []int64, because AnswerWithdrawal) {
	for _, id := range ids {
		o.withdrawn = append(o.withdrawn, AnswerWithdrawn{id, because})
	}
}

// WithdrawForIncident withdraws every live answer of a standing correction
// about an issue in a product an incident stands in through it, and answers the
// rows withdrawn. The correction keeps standing for every other issue.
func WithdrawForIncident(ctx context.Context, db bun.IDB, productID, vulnerabilityID int64,
	moment time.Time) ([]int64, error) {

	var ids []int64
	if err := db.NewSelect().
		TableExpr(`"decision_occurrence" AS "de"`).
		Join(`JOIN "source_answer" AS "sa" ON "sa"."decision_occurrence_id" = "de"."id"`).
		ColumnExpr(`"de"."id"`).
		Where(`"de"."product_id" = ?`, productID).
		Where(FiledUnder(filed.DecisionOccurrenceIssue), vulnerabilityID).
		Where(`"de"."state" IN (?, ?)`, StateProposed, StateApproved).
		Where(`"sa"."withdrawn_at" IS NULL`).
		OrderExpr(`"de"."id"`).
		Scan(ctx, &ids); err != nil {
		return nil, fmt.Errorf("read what standing corrections answer about this issue: %w", err)
	}
	return ids, WithdrawAnswers(ctx, db, ids, moment, WithdrawnByIncident, nil)
}

// rematched withdraws every live answer about one issue, in any product, at an
// occurrence an open finding is now matched at otherwise than the correction
// names.
//
// A pass over a build beside this one reads neither what this transaction
// wrote nor that it withdrew nothing, and answers. So every correction whose
// package holds a finding of the issue matched otherwise is restamped, an
// answer withdrawn or not, and of the two transactions one goes again.
func (o *settling) rematched(ctx context.Context, db bun.IDB, issue int64, now time.Time) error {
	products, err := productsHolding(ctx, db, issue)
	if err != nil {
		return err
	}
	for _, rule := range o.rules {
		if !slices.Contains(products, rule.ProductID) {
			continue
		}
		matched, args := matchedAnotherWay(rule)
		contested, err := db.NewSelect().
			TableExpr(matchedElsewhere).
			Join(`JOIN "component" AS "c" ON "c"."id" = "f2"."component_id"`).
			Where(`"st2"."product_id" = ?`, rule.ProductID).
			Where(`"f2"."vulnerability_id" = ?`, issue).
			Where(`"f2"."closed_at" IS NULL`).
			Where(graph.IdentifyingExpr("c")+` = ?`, rule.Package).
			Where(matched, args...).
			Exists(ctx)
		if err != nil {
			return fmt.Errorf("read whether %s is matched otherwise than through %s: %w", rule.Package, rule.Source, err)
		}
		if !contested {
			continue
		}
		o.contested[rule.DecisionID] = true
		ids, err := MatchedOtherwise(ctx, db, rule, issue)
		if err != nil {
			return err
		}
		if err := WithdrawAnswers(ctx, db, ids, now, WithdrawnByMatch, nil); err != nil {
			return err
		}
		o.withdrew(ids, WithdrawnByMatch)
	}
	return nil
}

// standing reads every correction that still answers, in every product, with
// its stamp. The stamps are read first: a write to a correction committing
// between the two changes the stamp, and the restamp then matches nothing.
func (o *settling) standing(ctx context.Context, db bun.IDB) error {
	var ids []int64
	if err := db.NewSelect().TableExpr(`"source_correction"`).Column("decision_id").
		Where(`"withdrawn_at" IS NULL`).Scan(ctx, &ids); err != nil {
		return fmt.Errorf("read the standing corrections: %w", err)
	}
	o.contested = map[int64]bool{}
	if len(ids) == 0 {
		return nil
	}
	var err error
	if o.stamps, err = DecisionStamps(ctx, db, ids); err != nil {
		return err
	}
	return database.IDsInBatches(ctx, ids, func(ctx context.Context, batch []int64) error {
		var some []StandingRule
		if err := db.NewSelect().TableExpr(`"source_correction"`).
			Column("decision_id", "product_id", "kind", "package_name", "source_name").
			Where(`"decision_id" IN (?)`, bun.List(batch)).
			Where(`"withdrawn_at" IS NULL`).
			Scan(ctx, &some); err != nil {
			return fmt.Errorf("read what the standing corrections name: %w", err)
		}
		o.rules = append(o.rules, some...)
		return nil
	})
}

// restamp restamps every correction found contested, in the order of
// their identifiers. It is the last write of the transaction
// (design-docs/database-transactions.md, "Reads a write depends on").
func (o *settling) restamp(ctx context.Context, db bun.IDB) error {
	ids := make([]int64, 0, len(o.contested))
	for id := range o.contested {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if err := Restamp(ctx, db, id, o.stamps[id]); err != nil {
			return err
		}
	}
	return nil
}

// decisionStamp is the stamp a decision's writers match on (Restamp).
type decisionStamp struct {
	bun.BaseModel `bun:"table:decision_stamp,alias:cs"`

	DecisionID int64 `bun:"decision_id,pk"`
	Stamp      int   `bun:"stamp,notnull"`
}

// Restamp changes a decision's stamp from the value read, inside the transaction
// that read it. A decision whose stamp another writer changed since matched
// nothing, and the attempt is a lost race the retry helper takes again whole.
//
// The stamp is a row of its own, which no foreign key points at, so nothing
// but another stamp's writer holds its lock. A decision nobody has stamped has no
// row and reads as zero; its first stamp inserts the row, and a duplicate key
// there is another writer's first stamp, the same lost race.
//
// The new value is always another number. MySQL and MariaDB leave unwritten a
// row an update leaves as it was, and a cluster certifies only rows that were
// written, so an update to the value already held lets both writers pass.
func Restamp(ctx context.Context, db bun.IDB, decisionID int64, read int) error {
	doing := fmt.Sprintf("restamp decision %d", decisionID)
	result, err := db.NewUpdate().Model((*decisionStamp)(nil)).
		Set(`"stamp" = ?`, read+1).
		Where(`"decision_id" = ?`, decisionID).
		Where(`"stamp" = ?`, read).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("%s: %w", doing, err)
	}
	if read != 0 {
		return database.MovedAll(result, 1, doing)
	}
	n, err := database.Affected(result)
	if err != nil {
		return fmt.Errorf("%s: %w", doing, err)
	}
	if n == 1 {
		return nil
	}
	if _, err := db.NewInsert().Model(&decisionStamp{DecisionID: decisionID, Stamp: read + 1}).Exec(ctx); err != nil {
		if database.IsDuplicate(err) {
			return fmt.Errorf("%s: %w", doing, database.ErrGoAgain)
		}
		return fmt.Errorf("%s: %w", doing, err)
	}
	return nil
}

// DecisionStamps is the stamp each of these decisions holds, by decision, as
// the transaction reads it. A decision with no stamp row holds zero, which is
// what the map answers for a decision it has no entry for.
func DecisionStamps(ctx context.Context, db bun.IDB, decisionIDs []int64) (map[int64]int, error) {
	out := make(map[int64]int, len(decisionIDs))
	if err := database.IDsInBatches(ctx, decisionIDs, func(ctx context.Context, batch []int64) error {
		var rows []decisionStamp
		if err := db.NewSelect().Model(&rows).
			Where(`"cs"."decision_id" IN (?)`, bun.List(batch)).Scan(ctx); err != nil {
			return err
		}
		for _, row := range rows {
			out[row.DecisionID] = row.Stamp
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read the decisions' stamps: %w", err)
	}
	return out, nil
}
