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
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// CorrectionByName is the kind of a decision that is a correction by name.
const CorrectionByName = "name"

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

// rematching withdraws the answers of standing corrections a transaction
// makes untrue by moving or opening findings outside a scan's own pass.
type rematching struct {
	read      bool
	rules     []StandingRule
	stamps    map[int64]int
	contested map[int64]bool
	withdrawn []int64
}

// settle withdraws every live answer about one issue, in any product, at an
// occurrence an open finding is now matched at otherwise than the correction
// names. It is asked once the findings are written.
//
// A pass over a build beside this one reads neither what this transaction
// wrote nor that it withdrew nothing, and answers. So every correction whose
// package holds a finding of the issue matched otherwise is restamped, an
// answer withdrawn or not, and of the two transactions one goes again.
func (r *rematching) settle(ctx context.Context, db bun.IDB, issue int64, now time.Time) error {
	if !r.read {
		if err := r.standing(ctx, db); err != nil {
			return err
		}
	}
	if len(r.rules) == 0 {
		return nil
	}
	products, err := productsHolding(ctx, db, issue)
	if err != nil {
		return err
	}
	for _, rule := range r.rules {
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
		r.contested[rule.DecisionID] = true
		ids, err := MatchedOtherwise(ctx, db, rule, issue)
		if err != nil {
			return err
		}
		if err := WithdrawAnswers(ctx, db, ids, now, WithdrawnByMatch, nil); err != nil {
			return err
		}
		r.withdrawn = append(r.withdrawn, ids...)
	}
	return nil
}

// standing reads every correction that still answers, in every product, with
// its stamp. The stamps are read first: a write to a correction committing
// between the two changes the stamp, and the restamp then matches nothing.
func (r *rematching) standing(ctx context.Context, db bun.IDB) error {
	var ids []int64
	if err := db.NewSelect().TableExpr(`"source_correction"`).Column("decision_id").
		Where(`"withdrawn_at" IS NULL`).Scan(ctx, &ids); err != nil {
		return fmt.Errorf("read the standing corrections: %w", err)
	}
	r.read, r.contested = true, map[int64]bool{}
	if len(ids) == 0 {
		return nil
	}
	var err error
	if r.stamps, err = DecisionStamps(ctx, db, ids); err != nil {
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
		r.rules = append(r.rules, some...)
		return nil
	})
}

// restamp restamps every correction settle found contested, in the order of
// their identifiers. It is the last write of the transaction
// (design-docs/database-transactions.md, "Reads a write depends on").
func (r *rematching) restamp(ctx context.Context, db bun.IDB) error {
	ids := make([]int64, 0, len(r.contested))
	for id := range r.contested {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if err := Restamp(ctx, db, id, r.stamps[id]); err != nil {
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
