// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triage

// A correction by source paths: one wrong match answering every issue a
// package is matched through its source package for, where the issue's record
// lists only files outside the paths the package is built from (REQ-90).

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/cverecord"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/filed"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/rating"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// SourceDecision is a correction by source paths: a wrong match answering
// every issue a package is matched through its source for whose record lists
// only files outside the paths the package is built from.
const SourceDecision DecisionKind = "source"

// What one correction by source paths may name.
const (
	// mostSourcePaths is how many paths one correction names. A binary is
	// built from a handful: linux-perf from three.
	mostSourcePaths = 64
	// longestSourcePath is how long one path may be, in bytes, as long as the
	// longest file a record names may be.
	longestSourcePath = 1_024
)

// SourceCorrection is what a standing correction names: one by source paths,
// or one by name (REQ-94), which is one rule answering whatever scans report
// that it covers.
type SourceCorrection struct {
	bun.BaseModel `bun:"table:source_correction,alias:sc"`

	ID         int64 `bun:"id,pk,autoincrement"`
	DecisionID int64 `bun:"decision_id,notnull"`
	ProductID  int64 `bun:"product_id,notnull"`
	// Kind is its decision's: SourceDecision or NameDecision.
	Kind DecisionKind `bun:"kind,notnull"`
	// Package and Source are in lower case: the package answered, by its
	// identifying name, and the source package it is matched through, or the
	// other name of its product it is matched under.
	Package string `bun:"package_name,notnull"`
	Source  string `bun:"source_name,notnull"`
	// Paths is the paths within the source the package is built from, one a
	// line in byte order. Empty on a correction by name.
	Paths string `bun:"source_paths,notnull"`
	// WithdrawnAt is when the decision was withdrawn, after which it answers
	// nothing more.
	WithdrawnAt *time.Time `bun:"withdrawn_at"`
}

// PathList is the paths a correction names.
func (c SourceCorrection) PathList() []string {
	if c.Paths == "" {
		return nil
	}
	return strings.Split(c.Paths, "\n")
}

// PackageShown is the package a correction names, for a person to read.
func (c SourceCorrection) PackageShown() string { return graph.IdentifyingShown(c.Package) }

// holds reports whether an issue whose record lists these files is one the
// correction can answer. One by name asks nothing of the record.
func (c SourceCorrection) holds(files []string) bool {
	return c.Kind == NameDecision || outsideAll(files, c.PathList())
}

// sourceAnswer is the files that justified one occurrence a correction by
// source paths answered. A correction by name writes one too, with no files:
// it is what a later scan withdraws.
type sourceAnswer struct {
	bun.BaseModel `bun:"table:source_answer,alias:sa"`

	ID                   int64  `bun:"id,pk,autoincrement"`
	DecisionOccurrenceID int64  `bun:"decision_occurrence_id,notnull"`
	Files                string `bun:"files,notnull"`
	// WithdrawnAt is when the answer was withdrawn, WithdrawnBecause what
	// withdrew it, and WithdrawnOn the files the record listed then, empty
	// where it listed none or the record did not withdraw it.
	WithdrawnAt      *time.Time        `bun:"withdrawn_at"`
	WithdrawnBecause *SourceWithdrawal `bun:"withdrawn_because"`
	WithdrawnOn      *string           `bun:"withdrawn_on"`
}

// SourceWithdrawal is what withdrew an answer of a standing correction.
type SourceWithdrawal string

const (
	// WithdrawnByRecord is the issue's record listing a file under the paths,
	// or no files.
	WithdrawnByRecord SourceWithdrawal = "record"
	// WithdrawnByMatch is an open finding of the issue at the occurrence
	// matched another way than the correction names: for one by source paths,
	// on the package's own name, a CPE or another source; for one by name,
	// under the component's own name or a further one. A flaw a person
	// recorded is a match on the package itself, for either.
	WithdrawnByMatch SourceWithdrawal = "match"
	// WithdrawnByIncident is an incident recorded through the issue in the
	// product.
	WithdrawnByIncident SourceWithdrawal = "incident"
)

// SourceWithdrawals is every reason an answer is withdrawn, in the order the
// API offers them.
func SourceWithdrawals() []SourceWithdrawal {
	return []SourceWithdrawal{WithdrawnByRecord, WithdrawnByMatch, WithdrawnByIncident}
}

// SourceAnswer is what one occurrence a standing correction answered rests
// on. For one by source paths that is the files the record listed when it was
// answered and, where a later record withdrew the answer, the files that record
// listed; an answer by name rests on no files.
type SourceAnswer struct {
	AnsweredOn []string
	Withdrawn  bool
	// Because is what withdrew it, and WithdrawnOn the files the record
	// listed where the record did.
	Because     SourceWithdrawal
	WithdrawnOn []string
}

// BySource is what one pass of the standing corrections over a build did: the
// occurrences it answered, and the answers it withdrew.
type BySource struct {
	Answered  int
	Withdrawn Lapsed
}

// SourceProposal is somebody proposing a correction by source paths.
type SourceProposal struct {
	ProductID int64
	// Package is the binary package answered, by the name a finding shows;
	// Source is the source package it is matched through.
	Package string
	Source  string
	// Paths is the paths within the source the package is built from.
	Paths         []string
	Justification Justification
	Reasoning     string
	By            int64
}

// SourceProposed is what proposing a standing correction recorded.
type SourceProposed struct {
	DecisionID int64
	// Answered is how many occurrences it answered when proposed.
	Answered int
}

// ErrNothingMatchedThrough is returned when a correction by source paths
// proposed now would answer nothing.
var ErrNothingMatchedThrough = refusal.New("nothing open in this product is matched that way with " +
	"every file its record lists outside those paths")

// ErrSourceWithdrawn is returned when a standing correction that was withdrawn
// is revised.
var ErrSourceWithdrawn = refusal.New("a correction by source paths or by name that was withdrawn stays " +
	"withdrawn; propose a new one")

// normalized is a proposal with its names folded and its paths in the one
// spelling they are compared in, or the refusal saying what is wrong with it.
func (p SourceProposal) normalized() (SourceProposal, error) {
	p.Package = graph.Folded(p.Package)
	p.Source = graph.Folded(p.Source)
	switch {
	case p.Package == "":
		return p, refusal.New("a correction by source paths names the package it answers")
	case p.Source == "":
		return p, refusal.New("a correction by source paths names the source package it is matched through")
	case p.Package == p.Source:
		return p, refusal.New("a package matched under its own name is a match on the package itself, " +
			"which a correction by source paths never answers; name the source it is built from")
	case utf8.RuneCountInString(p.Package) > database.NameWidth || utf8.RuneCountInString(p.Source) > database.NameWidth:
		return p, refusal.Errorf("a package name is at most %d characters", database.NameWidth)
	}
	seen := map[string]bool{}
	var paths []string
	for _, stated := range p.Paths {
		if strings.TrimSpace(stated) == "" {
			continue
		}
		cleaned, ok := cverecord.SourcePath(stated)
		switch {
		case strings.ContainsFunc(stated, unicode.IsControl):
			return p, refusal.Errorf("%q holds a control character; name one path per entry", stated)
		case !ok:
			return p, refusal.Errorf("%q leaves the source tree; name a path within it, such as tools/perf", stated)
		case cleaned == "":
			return p, refusal.New("the root of the source holds every file, so it answers nothing; " +
				"name the directories the package is built from")
		case len(cleaned) > longestSourcePath:
			return p, refusal.Errorf("a source path is at most %d bytes", longestSourcePath)
		}
		if !seen[cleaned] {
			seen[cleaned] = true
			paths = append(paths, cleaned)
		}
	}
	if len(paths) == 0 {
		return p, refusal.New("a correction by source paths names the paths the package is built from")
	}
	if len(paths) > mostSourcePaths {
		return p, refusal.Errorf("that is %d paths and one correction names at most %d", len(paths), mostSourcePaths)
	}
	sort.Strings(paths)
	p.Paths = paths
	return p, nil
}

// argument is the decision a correction by source paths records: a wrong
// match, for one of the two reasons saying something is not there.
func (p SourceProposal) argument() Proposal {
	return Proposal{
		Outcome: Mismatched, Justification: p.Justification,
		Reasoning: p.Reasoning, By: p.By, NeedsApproval: true,
	}
}

// ProposeBySource records a correction by source paths and answers every
// occurrence in the product it already covers. It waits for a second person
// like any correction, and answers nothing until one agrees.
//
// Refused where it answers nothing now, because a correction nothing stands
// under is one no reviewer can see the reach of.
func (s *Store) ProposeBySource(ctx context.Context, subject access.Subject,
	p SourceProposal) (*SourceProposed, error) {

	p, err := p.normalized()
	if err != nil {
		return nil, err
	}
	if p.By != subject.ID {
		return nil, refusal.Errorf("a decision is recorded as made by whoever made it")
	}
	if !mayDecide(subject, p.ProductID, access.Public) {
		return nil, ErrNotTheirs
	}
	if err := p.argument().valid(s.now()); err != nil {
		return nil, err
	}
	return s.proposeStanding(ctx, p.argument(), SourceCorrection{
		ProductID: p.ProductID, Kind: SourceDecision,
		Package: p.Package, Source: p.Source, Paths: strings.Join(p.Paths, "\n"),
	}, ErrNothingMatchedThrough)
}

// proposeStanding records a standing correction and answers what it covers
// now, or refuses with nothing where that is nothing.
func (s *Store) proposeStanding(ctx context.Context, argument Proposal, rule SourceCorrection,
	nothing error) (*SourceProposed, error) {

	var proposed *SourceProposed
	err := s.writing(ctx, func(ctx context.Context, within *Store, tx bun.Tx) error {
		proposed = nil
		decision, err := within.newDecision(ctx, rule.Kind, argument.By, nil, "", argument)
		if err != nil {
			return err
		}
		recorded := rule
		recorded.DecisionID = decision.ID
		if recorded.Package, err = within.identifiedAs(ctx, rule); err != nil {
			return err
		}
		if _, err := tx.NewInsert().Model(&recorded).Exec(ctx); err != nil {
			return fmt.Errorf("record a standing correction: %w", err)
		}
		answered, err := within.answerBy(ctx, decision, recorded, 0)
		if err != nil {
			return err
		}
		if answered == 0 {
			return nothing
		}
		proposed = &SourceProposed{DecisionID: decision.ID, Answered: answered}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return proposed, nil
}

// identifiedAs is the identifying name of the package a proposal names. A
// person names it as a finding shows it, and a name holding its own version is
// shown with it, where the correction answers the package at every version.
//
// Only the findings the correction could answer are read, so the name of a
// package elsewhere, or of an undisclosed finding's, changes nothing. A name
// that is an identifying name already is kept, and so is one that packages of
// several identifying names are shown under: which is meant is not known.
func (s *Store) identifiedAs(ctx context.Context, rule SourceCorrection) (string, error) {
	builds := s.db.NewSelect().TableExpr(`"build" AS "sb"`).ColumnExpr(`"sb"."id"`).
		Join(`JOIN "branch_or_tag" AS "ss" ON "ss"."id" = "sb"."branch_or_tag_id"`).
		Where(`"ss"."product_id" = ?`, rule.ProductID)
	var identifying []string
	if err := s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
		ColumnExpr(`DISTINCT `+graph.IdentifyingExpr("c")+` AS "identifying"`).
		Where(`"st"."product_id" = ?`, rule.ProductID).
		Where(`"f"."closed_at" IS NULL`).
		Where(`"f"."visibility" = ?`, access.Public).
		Where(matchedAs(rule), rule.Source).
		// The row's own name, and the name a build here states for it, which is
		// the one a finding shows.
		Where(`"f"."component_id" IN (SELECT "named"."id" FROM (SELECT "nc"."id" FROM "component" AS "nc"`+
			` WHERE "nc"."name_folded" = ? UNION SELECT "nn"."component_id" FROM "graph_node" AS "nn"`+
			` WHERE "nn"."name_folded" = ? AND "nn"."build_id" IN (?)) AS "named")`,
			rule.Package, rule.Package, builds).
		Scan(ctx, &identifying); err != nil {
		return "", fmt.Errorf("read what %s is identified by: %w", rule.Package, err)
	}
	if len(identifying) != 1 {
		return rule.Package, nil
	}
	return identifying[0], nil
}

// AnswerBySource re-examines what the corrections by source paths and by name
// standing in the build's product have answered, then answers, by each, every
// open finding of the build it covers that nothing answers yet. A scan runs it
// once the findings and the records' files are written, which is how an issue
// published later is answered and how an answer a later record contradicts is
// withdrawn.
func (s *Store) AnswerBySource(ctx context.Context, buildID int64) (BySource, error) {
	var out BySource
	var withdrawn map[SourceWithdrawal][]int64
	err := s.writing(ctx, func(ctx context.Context, within *Store, tx bun.Tx) error {
		out, withdrawn = BySource{}, map[SourceWithdrawal][]int64{}
		var productID int64
		if err := tx.NewSelect().TableExpr(`"build" AS "b"`).
			Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
			ColumnExpr(`"st"."product_id"`).
			Where(`"b"."id" = ?`, buildID).Scan(ctx, &productID); err != nil {
			return fmt.Errorf("read the product of build %d: %w", buildID, err)
		}
		// The stamp of every correction in the product, read before whether
		// each stands: a withdrawal committing after this read changes the
		// stamp, so the restamp below matches nothing and the pass is taken
		// again against the withdrawn correction.
		var all []int64
		if err := tx.NewSelect().Model((*SourceCorrection)(nil)).Column("decision_id").
			Where(`"sc"."product_id" = ?`, productID).Scan(ctx, &all); err != nil {
			return fmt.Errorf("read the standing corrections here: %w", err)
		}
		if len(all) == 0 {
			return nil
		}
		stamps, err := within.stampsOf(ctx, all)
		if err != nil {
			return err
		}
		rules, err := within.standingBySource(ctx, productID)
		if err != nil {
			return err
		}
		for _, rule := range rules {
			moved, err := within.recheckBy(ctx, rule)
			if err != nil {
				return err
			}
			touched := false
			for because, ids := range moved {
				withdrawn[because] = append(withdrawn[because], ids...)
				touched = touched || len(ids) > 0
			}
			if touched {
				if err := within.restamp(ctx, rule.DecisionID, stamps[rule.DecisionID]); err != nil {
					return err
				}
			}
		}
		for _, rule := range rules {
			decision := new(Decision)
			if err := tx.NewSelect().Model(decision).Where(`"id" = ?`, rule.DecisionID).Scan(ctx); err != nil {
				return fmt.Errorf("read correction %d: %w", rule.DecisionID, err)
			}
			n, err := within.answerBy(ctx, decision, rule, buildID)
			if err != nil {
				return err
			}
			if n > 0 {
				if err := within.restamp(ctx, rule.DecisionID, stamps[rule.DecisionID]); err != nil {
					return err
				}
			}
			out.Answered += n
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	// Committed, so what was withdrawn is reported even when reading who to
	// tell fails part way.
	for _, because := range SourceWithdrawals() {
		ids := withdrawn[because]
		if len(ids) == 0 {
			continue
		}
		out.Withdrawn.Rows += int64(len(ids))
		told, err := s.proposersOfAll(ctx, ids, database.InBulk.Most)
		for i := range told {
			told[i].SourceWithdrawn = because
		}
		out.Withdrawn.Told = append(out.Withdrawn.Told, told...)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

// recheckBy withdraws every live answer of a correction that no longer holds,
// by what withdrew it:
//
//   - the issue's record no longer puts every file outside the paths: it now
//     lists a file under one, or lists none;
//   - an open finding of the issue at the occurrence, in any build of the
//     product, is matched another way than the correction names.
//
// The first is asked of a correction by source paths alone. The row lapses,
// which opens the finding for a person and tells the proposer, and its answer
// keeps the files it was answered on beside the moment, the reason, and the
// files the record lists now.
//
// Every live answer in the product is examined, not only the scanned build's:
// a record is one per issue, and the build that last reported it need not be
// the one scanned next. An answer at an occurrence no build holds open any more
// is left: it covers nothing, and is examined again where the issue returns.
func (s *Store) recheckBy(ctx context.Context, rule SourceCorrection) (map[SourceWithdrawal][]int64, error) {
	var live []struct {
		ID              int64 `bun:"id"`
		VulnerabilityID int64 `bun:"vulnerability_id"`
	}
	if err := s.db.NewSelect().Model((*DecisionOccurrence)(nil)).
		Join(`JOIN "source_answer" AS "sa" ON "sa"."decision_occurrence_id" = "de"."id"`).
		ColumnExpr(`"de"."id", "de"."vulnerability_id"`).
		Where(`"de"."decision_id" = ?`, rule.DecisionID).
		Where(`"de"."state" IN (?, ?)`, Proposed, Approved).
		Where(`"sa"."withdrawn_at" IS NULL`).
		OrderExpr(`"de"."id"`).
		Scan(ctx, &live); err != nil {
		return nil, fmt.Errorf("read what correction %d answers: %w", rule.DecisionID, err)
	}
	if len(live) == 0 {
		return nil, nil
	}
	issues := make([]int64, 0, len(live))
	seen := map[int64]bool{}
	for _, row := range live {
		if !seen[row.VulnerabilityID] {
			seen[row.VulnerabilityID] = true
			issues = append(issues, row.VulnerabilityID)
		}
	}
	files, err := finding.ProgramFiles(ctx, s.db, issues)
	if err != nil {
		return nil, err
	}
	rematched, err := s.matchedOtherwise(ctx, rule)
	if err != nil {
		return nil, err
	}
	type withdrawal struct {
		because SourceWithdrawal
		on      *string
	}
	byReason := map[withdrawal][]int64{}
	var order []withdrawal
	for _, row := range live {
		var w withdrawal
		switch listed := files[row.VulnerabilityID]; {
		case !rule.holds(listed):
			on := strings.Join(listed, "\n")
			w = withdrawal{because: WithdrawnByRecord, on: &on}
		case rematched[row.ID]:
			w = withdrawal{because: WithdrawnByMatch}
		default:
			continue
		}
		key := w
		if w.on != nil {
			// Grouped by the files, so one statement records each list.
			for _, held := range order {
				if held.because == w.because && held.on != nil && *held.on == *w.on {
					key = held
				}
			}
		}
		if _, ok := byReason[key]; !ok {
			order = append(order, key)
		}
		byReason[key] = append(byReason[key], row.ID)
	}
	out := map[SourceWithdrawal][]int64{}
	moment := s.now().Truncate(time.Microsecond)
	for _, w := range order {
		ids := byReason[w]
		if err := s.withdrawAnswers(ctx, ids, moment, w.because, w.on); err != nil {
			return nil, fmt.Errorf("withdraw what correction %d answered: %w", rule.DecisionID, err)
		}
		out[w.because] = append(out[w.because], ids...)
	}
	return out, nil
}

// withdrawAnswers lapses these rows of standing corrections and records
// on each answer when, why, and the files the record listed where it was the
// record. A row another writer moved in between is a lost race.
func (s *Store) withdrawAnswers(ctx context.Context, ids []int64, moment time.Time,
	because SourceWithdrawal, on *string) error {

	for start := 0; start < len(ids); start += database.BatchSize {
		chunk := ids[start:min(start+database.BatchSize, len(ids))]
		changed, err := markLapsed(ctx, s.db, chunk, moment)
		if err != nil {
			return err
		}
		if changed != int64(len(chunk)) {
			return database.ErrGoAgain
		}
		if _, err := s.db.NewUpdate().Model((*sourceAnswer)(nil)).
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

// matchedOtherwise is the live answers of a correction at an occurrence
// matchedOtherwiseAt holds.
func (s *Store) matchedOtherwise(ctx context.Context, rule SourceCorrection) (map[int64]bool, error) {
	otherwise, args := matchedOtherwiseAt(`"de"."product_id"`, `"dv"."issue_id"`, `"de"."occurrence_identity"`, rule)
	var ids []int64
	if err := s.db.NewSelect().Model((*DecisionOccurrence)(nil)).
		ColumnExpr(`"de"."id"`).
		Join(finding.DecisionOccurrenceIssue).
		Where(`"de"."decision_id" = ?`, rule.DecisionID).
		Where(`"de"."state" IN (?, ?)`, Proposed, Approved).
		Where(otherwise, args...).
		Scan(ctx, &ids); err != nil {
		return nil, fmt.Errorf("read what is matched otherwise than through %s: %w", rule.Source, err)
	}
	out := make(map[int64]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// matchedOtherwiseAt is the condition, with its arguments, that an open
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
// A flaw a person recorded is asked like any other finding, and names no source
// and no other name: somebody said the package itself has it.
//
// product, issue and occurrence are the columns the statement names them by,
// the issue being the one findings are held under. Anything else is a
// programming error, because each is placed in the statement as written.
func matchedOtherwiseAt(product, issue, occurrence string, rule SourceCorrection) (string, []any) {
	switch {
	case product == `"de"."product_id"` && issue == `"dv"."issue_id"` && occurrence == `"de"."occurrence_identity"`:
	case product == `"st"."product_id"` && issue == `"f"."vulnerability_id"` && occurrence == `"f"."occurrence_identity"`:
	default:
		panic("triage.matchedOtherwiseAt: " + product + ", " + issue + " and " + occurrence +
			" are not columns a statement here names")
	}
	matched := `("f2"."matched_through" <> ?` +
		` OR ("f2"."matched_through" IS NULL AND "r2"."sources_recorded" = ?))`
	args := []any{rule.Source, true}
	if rule.Kind == NameDecision {
		// A finding naming no other name is under the component's own,
		// whichever release's scan wrote it: before other names were matched
		// under, its own was the only one.
		matched = `("f2"."matched_names" IS NULL OR "f2"."matched_names" <> ?)`
		args = []any{rule.Source}
	}
	return `EXISTS (SELECT 1 FROM "finding" AS "f2"` +
		` JOIN "build" AS "b2" ON "b2"."id" = "f2"."build_id"` +
		` JOIN "branch_or_tag" AS "st2" ON "st2"."id" = "b2"."branch_or_tag_id"` +
		` LEFT JOIN "scan_run" AS "r2" ON "r2"."id" = "b2"."last_run_id"` +
		` WHERE "st2"."product_id" = ` + product +
		` AND "f2"."vulnerability_id" = ` + issue +
		` AND "f2"."occurrence_identity" = ` + occurrence +
		` AND "f2"."closed_at" IS NULL` +
		` AND ` + matched + `)`, args
}

// withdrawForIncident withdraws every live answer of a standing correction
// about an issue in a product an incident was just recorded through,
// and answers the rows withdrawn. The correction keeps standing for every
// other issue.
func (s *Store) withdrawForIncident(ctx context.Context, productID, vulnerabilityID int64,
	moment time.Time) ([]int64, error) {

	var ids []int64
	if err := s.db.NewSelect().Model((*DecisionOccurrence)(nil)).
		Join(`JOIN "source_answer" AS "sa" ON "sa"."decision_occurrence_id" = "de"."id"`).
		ColumnExpr(`"de"."id"`).
		Where(`"de"."product_id" = ?`, productID).
		Where(finding.FiledUnder(filed.DecisionOccurrenceIssue), vulnerabilityID).
		Where(`"de"."state" IN (?, ?)`, Proposed, Approved).
		Where(`"sa"."withdrawn_at" IS NULL`).
		OrderExpr(`"de"."id"`).
		Scan(ctx, &ids); err != nil {
		return nil, fmt.Errorf("read what standing corrections answer about this issue: %w", err)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if err := s.withdrawAnswers(ctx, ids, moment, WithdrawnByIncident, nil); err != nil {
		return nil, err
	}
	return ids, nil
}

// standingBySource is the corrections by source paths and by name that still
// answer in a product: those not withdrawn, holding a live row or a row a later record
// withdrew. A correction whose rows were all set aside answers nothing.
func (s *Store) standingBySource(ctx context.Context, productID int64) ([]SourceCorrection, error) {
	var rules []SourceCorrection
	if err := s.db.NewSelect().Model(&rules).
		Where(`"sc"."product_id" = ?`, productID).
		Where(`"sc"."withdrawn_at" IS NULL`).
		Where(`EXISTS (SELECT 1 FROM "decision_occurrence" AS "lv" WHERE "lv"."decision_id" = "sc"."decision_id" ` +
			`AND ("lv"."live_key" IS NOT NULL OR EXISTS (SELECT 1 FROM "source_answer" AS "lsa" ` +
			`WHERE "lsa"."decision_occurrence_id" = "lv"."id" AND "lsa"."withdrawn_at" IS NOT NULL)))`).
		Order("sc.id").
		Scan(ctx); err != nil {
		return nil, fmt.Errorf("read the corrections standing here: %w", err)
	}
	return rules, nil
}

// SourceOf is what a standing correction names, or nil where the decision is
// not one. The decision's own reading rights are the caller's to have asked.
func (s *Store) SourceOf(ctx context.Context, decisionID int64) (*SourceCorrection, error) {
	var rules []SourceCorrection
	if err := s.db.NewSelect().Model(&rules).Where(`"sc"."decision_id" = ?`, decisionID).
		Scan(ctx); err != nil {
		return nil, fmt.Errorf("read what correction %d names: %w", decisionID, err)
	}
	if len(rules) == 0 {
		return nil, nil
	}
	return &rules[0], nil
}

// SourceAnswers is what each of these decision occurrences rests on, for
// those a standing correction wrote. The rows' own reading rights are
// the caller's to have asked.
func (s *Store) SourceAnswers(ctx context.Context, occurrenceIDs []int64) (map[int64]SourceAnswer, error) {
	out := map[int64]SourceAnswer{}
	for start := 0; start < len(occurrenceIDs); start += database.BatchSize {
		end := min(start+database.BatchSize, len(occurrenceIDs))
		var answers []sourceAnswer
		if err := s.db.NewSelect().Model(&answers).
			Where(`"sa"."decision_occurrence_id" IN (?)`, bun.List(occurrenceIDs[start:end])).
			Scan(ctx); err != nil {
			return nil, fmt.Errorf("read the files a correction answered on: %w", err)
		}
		for _, answer := range answers {
			one := SourceAnswer{Withdrawn: answer.WithdrawnAt != nil}
			if answer.Files != "" {
				one.AnsweredOn = strings.Split(answer.Files, "\n")
			}
			if answer.WithdrawnBecause != nil {
				one.Because = *answer.WithdrawnBecause
			}
			if answer.WithdrawnOn != nil && *answer.WithdrawnOn != "" {
				one.WithdrawnOn = strings.Split(*answer.WithdrawnOn, "\n")
			}
			out[answer.DecisionOccurrenceID] = one
		}
	}
	return out, nil
}

// matchedThrough is one open occurrence a standing correction covers,
// before its issue's files are read.
type matchedThrough struct {
	resolved
	key string
}

// answerBy writes a row of the decision at every open occurrence in the
// product, or in one build of it where a build is named, that the correction
// covers and no correction answers yet, with the files that justified it.
//
// An occurrence is covered where it is a public finding of a published issue,
// at the package, matched the way the correction names, and, for one by source
// paths, the issue's record lists files, none of them under the paths. An
// undisclosed finding is left for a
// person, and so is an issue this product records as attacked through, and an
// occurrence matchedOtherwiseAt holds in any build of the product.
//
// A row waits for a second person unless an approval of the reasoning the
// decision rests on stands, which is what a second person agreed to: the
// rule, over whatever it reaches.
func (s *Store) answerBy(ctx context.Context, decision *Decision, rule SourceCorrection, buildID int64) (int, error) {
	covered, err := s.matchedThrough(ctx, rule, buildID)
	if err != nil || len(covered) == 0 {
		return 0, err
	}
	issues := make([]int64, 0, len(covered))
	seenIssue := map[int64]bool{}
	for _, at := range covered {
		if !seenIssue[at.VulnerabilityID] {
			seenIssue[at.VulnerabilityID] = true
			issues = append(issues, at.VulnerabilityID)
		}
	}
	files, err := finding.ProgramFiles(ctx, s.db, issues)
	if err != nil {
		return 0, err
	}
	attacked, err := standsIncident(ctx, s.db, rule.ProductID, issues)
	if err != nil {
		return 0, err
	}
	answered, err := s.answeredAlready(ctx, rule, covered)
	if err != nil {
		return 0, err
	}
	var proposals []Proposal
	var justified []string
	for _, at := range covered {
		listed := files[at.VulnerabilityID]
		if answered[at.key] || attacked[at.VulnerabilityID] || !rule.holds(listed) {
			continue
		}
		one := decision.argument()
		one.By, one.NeedsApproval = decision.ProposedBy, true
		one.Occurrence, one.SeverityCenti = at.Occurrence, at.SeverityCenti
		proposals = append(proposals, one)
		if rule.Kind == NameDecision {
			listed = nil
		}
		justified = append(justified, strings.Join(listed, "\n"))
	}
	if len(proposals) == 0 {
		return 0, nil
	}
	written, err := s.proposeAll(ctx, decision, proposals)
	if err != nil {
		return 0, err
	}
	answers := make([]sourceAnswer, 0, len(written))
	ids := make([]int64, 0, len(written))
	for i, row := range written {
		answers = append(answers, sourceAnswer{DecisionOccurrenceID: row.ID, Files: justified[i]})
		ids = append(ids, row.ID)
	}
	if err := database.InBatchesUnkeyed(ctx, s.db, answers); err != nil {
		return 0, fmt.Errorf("record the files a correction answered on: %w", err)
	}
	if err := s.followTheDecision(ctx, decision, ids); err != nil {
		return 0, err
	}
	return len(written), nil
}

// followTheDecision puts rows just written where the decision's other rows
// are: approved while an approval of its current reasoning stands, and with
// its author where every row still waiting was sent back.
func (s *Store) followTheDecision(ctx context.Context, decision *Decision, ids []int64) error {
	if decision.RevisionID == nil {
		return nil
	}
	agreed, err := s.db.NewSelect().Model((*Approval)(nil)).
		Where(`"da"."decision_id" = ?`, decision.ID).
		Where(`"da"."revision_id" = ?`, *decision.RevisionID).
		Where(`"da"."withdrawn_at" IS NULL`).
		Exists(ctx)
	if err != nil {
		return fmt.Errorf("read whether correction %d is agreed to: %w", decision.ID, err)
	}
	if agreed {
		return s.approveWhileRevised(ctx, *decision, ids, "answer by an agreed correction",
			"the reasoning changed while this was being answered; it is answered on the next scan")
	}
	var waiting []struct {
		SentBackAt *time.Time `bun:"sent_back_at"`
	}
	if err := s.db.NewSelect().Model((*DecisionOccurrence)(nil)).
		Column("sent_back_at").
		Where(`"de"."decision_id" = ?`, decision.ID).
		Where(`"de"."state" = ?`, Proposed).
		Where(`"de"."id" NOT IN (?)`, bun.List(ids)).
		Scan(ctx, &waiting); err != nil {
		return fmt.Errorf("read what of correction %d waits: %w", decision.ID, err)
	}
	var sentBack *time.Time
	for _, row := range waiting {
		if row.SentBackAt == nil {
			return nil
		}
		if sentBack == nil || row.SentBackAt.After(*sentBack) {
			sentBack = row.SentBackAt
		}
	}
	if sentBack == nil {
		return nil
	}
	if _, err := s.db.NewUpdate().Model((*DecisionOccurrence)(nil)).
		Set(`"sent_back_at" = ?`, *sentBack).
		Where(`"id" IN (?)`, bun.List(ids)).Exec(ctx); err != nil {
		return fmt.Errorf("return what correction %d answered to its author: %w", decision.ID, err)
	}
	return nil
}

// outsideAll reports whether a record's files are evidence the issue is not in
// the package: at least one file, and none under any of the paths.
func outsideAll(files, paths []string) bool {
	if len(files) == 0 {
		return false
	}
	for _, file := range files {
		for _, path := range paths {
			if cverecord.Under(file, path) {
				return false
			}
		}
	}
	return true
}

// answeredAlready is the occurrences, among those covered, a correction answers
// nothing at: one any live decision holds, under either key; one a decision set
// aside or returned from the correction ever held; and one whose answer an
// incident withdrew. A standing won't-fix keyed on the versions is held as
// surely as a correction keyed on the occurrence. The other two stay out of the
// correction for good: re-answering them would bring back, under the old
// agreement, what the agreement excluded or what an attack ended.
func (s *Store) answeredAlready(ctx context.Context, rule SourceCorrection,
	covered []matchedThrough) (map[string]bool, error) {

	keys := make([]string, 0, 2*len(covered))
	keyOf := make(map[string]string, 2*len(covered))
	for _, at := range covered {
		for _, key := range liveKeysFor(at.Occurrence) {
			keys = append(keys, key)
			keyOf[key] = at.key
		}
	}
	held := map[string]bool{}
	for start := 0; start < len(keys); start += database.BatchSize {
		var some []string
		if err := s.db.NewSelect().Model((*DecisionOccurrence)(nil)).
			Column("live_key").
			Where(`"de"."live_key" IN (?)`, bun.List(keys[start:min(start+database.BatchSize, len(keys))])).
			Scan(ctx, &some); err != nil {
			return nil, fmt.Errorf("read what is already decided: %w", err)
		}
		for _, key := range some {
			held[keyOf[key]] = true
		}
	}

	lineage, err := s.lineageOf(ctx, rule.DecisionID)
	if err != nil {
		return nil, err
	}
	var before []struct {
		VulnerabilityID    int64  `bun:"vulnerability_id"`
		OccurrenceIdentity string `bun:"occurrence_identity"`
	}
	query := s.db.NewSelect().Model((*DecisionOccurrence)(nil)).
		ColumnExpr(`"de"."vulnerability_id", "de"."occurrence_identity"`).
		Where(`"de"."live_key" IS NULL`).
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			q = q.Where(`"de"."decision_id" = ? AND EXISTS (SELECT 1 FROM "source_answer" AS "ia"`+
				` WHERE "ia"."decision_occurrence_id" = "de"."id" AND "ia"."withdrawn_because" = ?)`,
				rule.DecisionID, WithdrawnByIncident)
			if len(lineage) > 1 {
				q = q.WhereOr(`"de"."decision_id" IN (?)`, bun.List(lineage[1:]))
			}
			return q
		})
	if err := query.Scan(ctx, &before); err != nil {
		return nil, fmt.Errorf("read what correction %d held before: %w", rule.DecisionID, err)
	}
	if len(before) == 0 {
		return held, nil
	}
	filedUnder := make([]int64, 0, len(before))
	for _, row := range before {
		filedUnder = append(filedUnder, row.VulnerabilityID)
	}
	issueOf, err := finding.IssuesOf(ctx, s.db, filedUnder)
	if err != nil {
		return nil, err
	}
	ended := make(map[[2]string]bool, len(before))
	for _, row := range before {
		ended[[2]string{strconv.FormatInt(issueOf[row.VulnerabilityID], 10), row.OccurrenceIdentity}] = true
	}
	for _, at := range covered {
		if ended[[2]string{strconv.FormatInt(at.VulnerabilityID, 10), at.OccurrenceIdentity}] {
			held[at.key] = true
		}
	}
	return held, nil
}

// lineageOf is a decision and every decision set aside or returned from it,
// at any remove. A chain too long to follow is cut where it is, which errs
// toward answering less.
func (s *Store) lineageOf(ctx context.Context, decisionID int64) ([]int64, error) {
	all := []int64{decisionID}
	frontier := all
	for range 64 {
		var next []int64
		if err := s.db.NewSelect().Model((*Decision)(nil)).Column("id").
			Where(`"derived_from" IN (?)`, bun.List(frontier)).
			Where(`"kind" IN (?)`, bun.List([]DecisionKind{ReturnedDecision, FindingDecision})).
			Scan(ctx, &next); err != nil {
			return nil, fmt.Errorf("read what decision %d was split into: %w", decisionID, err)
		}
		if len(next) == 0 {
			break
		}
		all = append(all, next...)
		frontier = next
	}
	return all, nil
}

// matchedAs is the condition that a finding is matched the way a correction
// names. A finding matched under several names holds them all, so it equals no
// one of them.
func matchedAs(rule SourceCorrection) string {
	if rule.Kind == NameDecision {
		return `"f"."matched_names" = ?`
	}
	return `"f"."matched_through" = ?`
}

// matchedThrough reads the open public findings of published issues at the
// correction's package, matched through its source, once per occurrence and
// filed under the issue each is read as. An occurrence matchedOtherwiseAt
// holds is left out: the next pass would withdraw its answer.
func (s *Store) matchedThrough(ctx context.Context, rule SourceCorrection, buildID int64) ([]matchedThrough, error) {
	var rows []struct {
		ProductID          int64  `bun:"product_id"`
		VulnerabilityID    int64  `bun:"vulnerability_id"`
		OccurrenceIdentity string `bun:"occurrence_identity"`
		ComponentUpstream  string `bun:"component_upstream"`
		ConsumerUpstream   string `bun:"consumer_upstream"`
		Published          string `bun:"published_severity"`
		Assessed           string `bun:"assessed_severity"`
		ScoreCenti         int    `bun:"score_centi"`
		OnTag              int    `bun:"on_tag"`
	}
	otherwise, otherwiseArgs := matchedOtherwiseAt(`"st"."product_id"`, `"f"."vulnerability_id"`,
		`"f"."occurrence_identity"`, rule)
	query := s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`).
		Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
		Join(`LEFT JOIN "component" AS "uc" ON "uc"."id" = "f"."consumer_id"`).
		Join(rating.For(rating.OnBranchOrTag)).
		ColumnExpr(`"st"."product_id" AS "product_id"`).
		ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`"f"."occurrence_identity" AS "occurrence_identity"`).
		ColumnExpr(finding.ComponentUpstreamExpr+` AS "component_upstream"`).
		ColumnExpr(finding.ConsumerUpstreamExpr+` AS "consumer_upstream"`).
		ColumnExpr(`COALESCE("v"."severity", '') AS "published_severity"`).
		ColumnExpr(`COALESCE("ir"."severity", '') AS "assessed_severity"`).
		ColumnExpr(`COALESCE("v"."score_centi", 0) AS "score_centi"`).
		ColumnExpr(`MAX(CASE WHEN "st"."kind" = ? THEN 1 ELSE 0 END) AS "on_tag"`, catalog.Tag).
		Where(`"st"."product_id" = ?`, rule.ProductID).
		Where(`"f"."closed_at" IS NULL`).
		Where(`"f"."kind" = ?`, finding.Vulnerable).
		Where(`"f"."visibility" = ?`, access.Public).
		Where(matchedAs(rule), rule.Source).
		Where(graph.IdentifyingExpr("c")+` = ?`, rule.Package).
		Where(`NOT `+otherwise, otherwiseArgs...).
		GroupExpr(`"st"."product_id", "f"."vulnerability_id", "f"."occurrence_identity", ` +
			`"c"."upstream_version", "c"."version", "uc"."upstream_version", "uc"."version", ` +
			`"v"."severity", "ir"."severity", "v"."score_centi"`).
		OrderExpr(`"f"."vulnerability_id", "f"."occurrence_identity"`)
	if buildID != 0 {
		query = query.Where(`"f"."build_id" = ?`, buildID)
	}
	if err := query.Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("read what is matched through %s: %w", rule.Source, err)
	}
	occurrences := make([]Occurrence, 0, len(rows))
	for _, row := range rows {
		occurrences = append(occurrences, Occurrence{
			ProductID: row.ProductID, VulnerabilityID: row.VulnerabilityID,
			OccurrenceIdentity: row.OccurrenceIdentity, Visibility: access.Public,
			ComponentUpstream: row.ComponentUpstream, ConsumerUpstream: row.ConsumerUpstream,
			OnTag: row.OnTag == 1,
		})
	}
	stood, err := s.asTheyStand(ctx, occurrences)
	if err != nil {
		return nil, err
	}
	// One row per occurrence: builds holding it at two versions read it twice,
	// and a correction is keyed without the versions.
	seen := map[string]bool{}
	covered := make([]matchedThrough, 0, len(stood))
	for i, at := range stood {
		key := liveKeyFor(at, true)
		if seen[key] {
			continue
		}
		seen[key] = true
		covered = append(covered, matchedThrough{
			resolved: resolved{Occurrence: at, SeverityCenti: finding.Rating{
				Published: rows[i].Published, Assessed: rows[i].Assessed, ScoreCenti: rows[i].ScoreCenti,
			}.Score()},
			key: key,
		})
	}
	return covered, nil
}
