// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/markdown"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
	"github.com/nexthop-ai/openpsirt/internal/setting"
)

// ErrNotOursToSay is what an issue a scanner reported answers.
//
// The builds holding one of those is a fact the scans establish, and editing it
// here would be overwriting what was found with what somebody thinks. A flaw
// recorded by hand has no scan behind it, which is exactly why its build set
// is ours to correct.
var ErrNotOursToSay = refusal.New(
	"which builds hold a scanned issue is what the scans found, not something to set here")

// Reset is what setting the builds did.
type Reset struct {
	Added  int
	Closed int
	// Withdrawn is the decision occurrences of standing corrections a build
	// added withdrew. Whoever proposed each is told.
	Withdrawn []int64
}

// Affects makes the builds a recorded flaw is filed against exactly these.
//
// Research narrows and widens what somebody first believed, and the first
// belief is written down before the analysis is finished — that is the point of
// being able to record one early. So the set is editable, declaratively: this
// is the list, work out what changed.
//
// Widening opens findings; narrowing closes them as `invalid` — because a
// build taken out of the set was never affected, rather than having stopped
// being affected. The record of it stays, with the reason, so that the history
// says what was believed and when it was corrected.
//
// A reason is required whenever anything is closed. Taking a build back out
// of an advisory's affected list with no explanation is the state a history
// exists to prevent.
func (s *Store) Affects(ctx context.Context, subject access.Subject,
	productID, vulnerabilityID int64, buildIDs []int64, because string) (*Reset, error) {

	if len(buildIDs) == 0 {
		return nil, ErrNoBuild
	}
	if subject.Kind != access.Person || subject.ID == 0 {
		return nil, access.Denied(fmt.Sprintf("say what is affected in product %d", productID))
	}
	because = strings.TrimSpace(because)
	// The submission policy, before the note is stored. It is the same column
	// a person's closure writes, and both writers have to hold to it or the
	// column is only as bounded as the laxer of the two.
	if err := markdown.Check(because); err != nil {
		return nil, err
	}

	wanted := make(map[int64]bool, len(buildIDs))
	for _, build := range buildIDs {
		other, err := productOf(ctx, s.db, build)
		if err != nil {
			return nil, err
		}
		if other != productID {
			return nil, ErrSeveralProducts
		}
		wanted[build] = true
	}

	// Everything filed now, and the flaw's subject, asked once before the
	// transaction as an early refusal: a build that does not hold it is
	// refused naming it before anything opens. What is written rests on the
	// same questions asked again inside, because a retry runs against a
	// database that has moved.
	standing, err := filedAgainst(ctx, s.db, productID, vulnerabilityID)
	if err != nil {
		return nil, err
	}
	if len(standing) == 0 {
		return nil, ErrNothingOpenThere
	}
	for build := range wanted {
		if standingAt(standing, build) {
			continue
		}
		if _, _, err := likeIn(ctx, s.db, build, &standing[0]); err != nil {
			return nil, err
		}
	}

	out := &Reset{}
	err = database.Within(ctx, s.db, func(ctx context.Context, tx bun.IDB) error {
		now := s.now().UTC().Truncate(time.Microsecond)
		out.Added, out.Closed, out.Withdrawn = 0, 0, nil

		// rows is what is open now, read inside the transaction: a
		// retry re-runs this against a database somebody else may have
		// moved. Ordered, because the first row is what a filing
		// against another build is copied from. Unordered, which row
		// that is depends on the plan an engine happened to pick, so
		// the same request could produce a different row on a
		// different engine or after an index changed. The earliest
		// filing is the one to copy: it is the record of what was
		// first known about this issue here.
		rows, err := filedAgainst(ctx, tx, productID, vulnerabilityID)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return ErrNothingOpenThere
		}

		here := map[int64]bool{}
		// The rows of each build being taken out: a build holding the
		// component at two occurrences is one build.
		closing := map[int64][]int64{}
		// The number of rows this would open, counted as they are resolved.
		opened := 0
		out.Closed = 0
		for i := range rows {
			row := &rows[i]
			// Only a flaw somebody recorded. A scanned issue's build set is
			// what the scans found.
			if row.Kind != Entered {
				return ErrNotOursToSay
			}
			// The same right recording it asked for, checked against what each
			// row actually is: somebody who may argue about disclosed findings
			// has not been handed the undisclosed ones.
			if !subject.Triages(row.Visibility, productID) {
				return access.Denied(
					fmt.Sprintf("say what is affected in product %d", productID))
			}
			here[row.BuildID] = true
			if !wanted[row.BuildID] {
				closing[row.BuildID] = append(closing[row.BuildID], row.ID)
			}
		}
		if len(closing) > 0 && because == "" {
			return ErrNoReason
		}

		// Bounded by what is written, as recording is: a build added to the
		// set opens one row per occurrence the component sits at there, so a
		// component two things pull in doubles what a request naming a long
		// list of builds writes.
		cap, err := setting.NewStore(tx).Count(ctx,
			setting.WriteCeiling, setting.DefaultWriteCeiling)
		if err != nil {
			return fmt.Errorf("read how much one action may write: %w", err)
		}

		// Widening first. A build added and then immediately closed by the
		// same call is not something to guard against — the two sets are
		// disjoint by construction — and doing the opening first means a
		// failure leaves the set larger rather than smaller, which is the
		// safer direction for a list of what is affected.
		for build := range wanted {
			if here[build] {
				continue
			}
			// Resolved again inside the transaction: a build that stopped
			// shipping the component since the early check is refused rather
			// than given a finding under its root.
			componentID, name, err := likeIn(ctx, tx, build, &rows[0])
			if err != nil {
				return err
			}
			// One row per occurrence, as recording it did: where the component
			// sits comes from the build's own graph, so a flaw filed against
			// another build is keyed the way a scan of that build would key
			// it.
			sittings, err := sittingsOf(ctx, tx, build, componentID)
			if err != nil {
				return err
			}
			opened += len(sittings)
			if opened > cap {
				return fmt.Errorf("%w: those builds hold it at %d occurrences or more, "+
					"and one action here writes %d", ErrTooManyOccurrences, opened, cap)
			}
			for _, sitting := range sittings {
				row := openIn(build, vulnerabilityID, componentID, name,
					sitting, &rows[0], now)
				if _, err := tx.NewInsert().Model(row).Exec(ctx); err != nil {
					return fmt.Errorf("record it against another build: %w", err)
				}
			}
			// Builds, not rows. A build holding the component at two occurrences
			// is one build added, and what this reports is the set somebody
			// just stated.
			out.Added++
		}
		if opened > 0 {
			if err := Arrived(ctx, tx, s.sweeps, productID); err != nil {
				return err
			}
		}

		// Each build taken out is counted where this closed a row of it: a
		// concurrent edit that closed its rows first took it out, and this
		// did not.
		// In order of build, so two edits closing the same builds lock them
		// in the same order.
		for _, build := range slices.Sorted(maps.Keys(closing)) {
			ofBuild := closing[build]
			closed := int64(0)
			if err := database.IDsInBatches(ctx, ofBuild, func(ctx context.Context, batch []int64) error {
				result, err := tx.NewUpdate().Model((*Finding)(nil)).
					Set(`"closed_at" = ?`, now).
					Set(`"closed_by" = ?`, subject.ID).
					Set(`"closed_note" = ?`, because).
					Set(`"closed_because" = ?`, Invalid).
					Where(`"id" IN (?)`, bun.List(batch)).
					// Still open, checked as the write happens: two people
					// editing the set at once is ordinary, and the second must
					// not overwrite the first's reason.
					Where(`"closed_at" IS NULL`).
					Exec(ctx)
				if err != nil {
					return fmt.Errorf("take build %d back out: %w", build, err)
				}
				matched, err := database.Affected(result)
				if err != nil {
					return fmt.Errorf("take build %d back out: %w", build, err)
				}
				closed += matched
				return nil
			}); err != nil {
				return err
			}
			if closed > 0 {
				out.Closed++
			}
		}
		if opened == 0 {
			return nil
		}
		// A correction may still answer this issue where a scanned finding of it
		// closed, and would cover the build just added.
		var rematched rematching
		if err := rematched.settle(ctx, tx, vulnerabilityID, now); err != nil {
			return err
		}
		out.Withdrawn = rematched.withdrawn
		return rematched.restamp(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// likeIn resolves what in an added build holds the flaw a row records, and the
// name its occurrence is keyed on.
//
// Resolved from the row's component: root, version, ecosystem and namespace,
// then name. A flaw recorded against a build's root is recorded against the
// added build's root, whose name is the variant's own, and a component the
// added build ships at several versions is the one at the row's version,
// ecosystem and namespace. Where the build ships it at none of those, its
// ecosystem and namespace decide, and the name alone only for a component
// whose identifier names no ecosystem: an npm package and a Python one of one
// name are different software. A package named after its own version is
// found last by its identifying name, in the same ecosystem, since the added
// build may ship it at another version under another name.
func likeIn(ctx context.Context, db bun.IDB, buildID int64, like *Finding) (int64, string, error) {
	root, err := db.NewSelect().
		TableExpr(`"graph_node" AS "n"`).
		Where(`"n"."build_id" = ?`, like.BuildID).
		Where(`"n"."component_id" = ?`, like.ComponentID).
		Where(`"n"."is_root" = ?`, true).
		Exists(ctx)
	if err != nil {
		return 0, "", fmt.Errorf("read whether the flaw is recorded against its build: %w", err)
	}
	if root {
		return carrying(ctx, db, buildID, Entering{})
	}
	var c struct {
		Name    string `bun:"name"`
		Version string `bun:"version"`
		Purl    string `bun:"purl"`
	}
	// The name and version the flaw's own build stated, which is what another
	// build of the product knows the component as. The row's may be another
	// product's, and another build may state them for a different package.
	if err := db.NewSelect().TableExpr(`"component" AS "c"`).
		ColumnExpr(graph.BuildName("?", `"c"."id"`, "c")+` AS "name"`, like.BuildID).
		ColumnExpr(graph.BuildVersion("?", `"c"."id"`, "c")+` AS "version"`, like.BuildID).
		ColumnExpr(`COALESCE("c"."purl", '') AS "purl"`).
		Where(`"c"."id" = ?`, like.ComponentID).
		Scan(ctx, &c); err != nil {
		return 0, "", fmt.Errorf("look up what component %d is: %w", like.ComponentID, err)
	}
	parts := graph.PartsOfPurl(c.Purl)
	ecosystem := graph.EcosystemOf(c.Purl)
	// Narrowest first: the row's version, ecosystem and namespace, then its
	// ecosystem and namespace where it states either, then the name alone
	// where it states no ecosystem.
	tries := []Entering{{Component: c.Name, Version: c.Version, Ecosystem: ecosystem, Namespace: parts.Namespace}}
	if ecosystem != "" || parts.Namespace != "" {
		tries = append(tries, Entering{Component: c.Name, Ecosystem: ecosystem, Namespace: parts.Namespace})
	}
	if ecosystem == "" {
		tries = append(tries, Entering{Component: c.Name})
	}
	var id int64
	var name string
	for _, try := range tries {
		id, name, err = carrying(ctx, db, buildID, try)
		if !errors.Is(err, ErrNoSuchComponent) {
			break
		}
	}
	if errors.Is(err, ErrNoSuchComponent) {
		id, name, err = renamedIn(ctx, db, buildID, c.Name, c.Version, c.Purl)
	}
	var several *graph.Ambiguous
	if errors.As(err, &several) {
		return 0, "", ErrSeveralLikeIt
	}
	return id, name, err
}

// renamedIn resolves the one component of a build continuing a package whose
// name holds its own version: the same identifying name, as the build stated
// it, in the same ecosystem. A name holding no version of its own is not
// there, as the lookups before this one found.
func renamedIn(ctx context.Context, db bun.IDB, buildID int64, name, version, purl string) (int64, string, error) {
	identifying := graph.IdentifyingName(name, version, purl)
	if identifying == strings.TrimSpace(name) {
		return 0, "", ErrNoSuchComponent
	}
	var nodes []struct {
		Name    string `bun:"name"`
		Version string `bun:"version"`
		Purl    string `bun:"purl"`
	}
	if err := db.NewSelect().TableExpr(`"graph_node" AS "n"`).
		Join(`JOIN "component" AS "c" ON "c"."id" = "n"."component_id"`).
		ColumnExpr(graph.NodeName("n", "c")+` AS "name", `+graph.NodeVersion("n", "c")+` AS "version"`).
		ColumnExpr(`COALESCE("c"."purl", '') AS "purl"`).
		Where(`"n"."build_id" = ?`, buildID).
		Where(`"n"."closed_scan_id" IS NULL`).
		Where(`"n"."is_root" = ?`, false).
		Scan(ctx, &nodes); err != nil {
		return 0, "", fmt.Errorf("read what build %d holds under another version's name: %w", buildID, err)
	}
	ecosystem, folded := graph.EcosystemOf(purl), graph.Folded(identifying)
	var found *Entering
	for _, node := range nodes {
		if graph.EcosystemOf(node.Purl) != ecosystem ||
			graph.Folded(graph.IdentifyingName(node.Name, node.Version, node.Purl)) != folded {
			continue
		}
		if found != nil && (!strings.EqualFold(found.Component, node.Name) || found.Version != node.Version) {
			return 0, "", ErrSeveralLikeIt
		}
		found = &Entering{Component: node.Name, Version: node.Version, Ecosystem: ecosystem,
			Namespace: graph.PartsOfPurl(node.Purl).Namespace}
	}
	if found == nil {
		return 0, "", ErrNoSuchComponent
	}
	return carrying(ctx, db, buildID, *found)
}

// ErrSeveralLikeIt says a build added to a recorded flaw holds more than one
// component the flaw's component could be.
var ErrSeveralLikeIt = refusal.New("that build holds more than one component this flaw could be recorded " +
	"against, so which it affects cannot be told: record the flaw for that build on its own")

// openIn is the finding this flaw makes in a build that has just been added to
// its set.
//
// Everything but the occurrence is copied from a row that already exists, so a
// build added later is on the same clock, counted from the same first rating,
// and at the same rating as the ones recorded first. Working it out again from
// today's settings would give the newest build a later deadline for the same
// flaw.
func openIn(buildID, vulnerabilityID, componentID int64, name string,
	where sits, like *Finding, now time.Time) *Finding {

	return &Finding{
		BuildID: buildID, Kind: Entered, Visibility: like.Visibility,
		VulnerabilityID:    vulnerabilityID,
		ComponentID:        componentID,
		ConsumerID:         optional(where.consumerID),
		OccurrenceIdentity: OccurrenceIdentity(name, where.consumer),
		FixState:           FixUnknown,
		OpenedAt:           now,
		Urgency:            like.Urgency,
		DiscloseAt:         like.DiscloseAt,
		DueAt:              like.DueAt,
		RatedAt:            like.RatedAt,
	}
}

// filedAgainst is every open finding for one issue in one product, earliest
// opened first.
func filedAgainst(ctx context.Context, db bun.IDB, productID, vulnerabilityID int64) ([]Finding, error) {
	var rows []Finding
	kinds, kindArgs := kind.Triage.Where(`"f"."kind"`)
	err := db.NewSelect().Model(&rows).
		Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		Where(kinds, kindArgs...).
		Where(`"st"."product_id" = ?`, productID).
		Where(`"f"."vulnerability_id" = ?`, vulnerabilityID).
		Where(`"f"."closed_at" IS NULL`).
		Order("f.opened_at ASC", "f.id ASC").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("read which builds hold it: %w", err)
	}
	return rows, nil
}

// BuildHeld is one build of a product, by branch or tag and variant.
type BuildHeld struct {
	BranchOrTag string `bun:"branch_or_tag"`
	Variant     string `bun:"variant"`
}

// HeldAt is the builds of one product where an issue stands open, the set
// Affects replaces: one row per build, ordered by branch or tag and variant, at
// most limit of them, and whether more stand open past those.
//
// One statement, so the set is one moment's answer: an editor writing it back
// whole closes every build the set misses. Narrowed to what the subject may
// read in the product, in the query.
func (s *Store) HeldAt(ctx context.Context, subject access.Subject,
	productID, vulnerabilityID int64, limit int) ([]BuildHeld, bool, error) {

	if subject.Kind != access.Person {
		return nil, false, access.Denied(fmt.Sprintf("read which builds hold it in product %d", productID))
	}
	readable, all := subject.Products()
	if !all && !slices.Contains(readable, productID) {
		return nil, false, nil
	}
	var out []BuildHeld
	kinds, kindArgs := kind.Triage.Where(`"f"."kind"`)
	q := s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		ColumnExpr(`DISTINCT "st"."name" AS "branch_or_tag", "va"."name" AS "variant"`).
		Join(`JOIN "build" AS "b" ON "b"."id" = "f"."build_id"`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		Join(`JOIN "variant" AS "va" ON "va"."id" = "b"."variant_id"`).
		Where(kinds, kindArgs...).
		Where(`"st"."product_id" = ?`, productID).
		Where(`"f"."vulnerability_id" = ?`, vulnerabilityID).
		Where(`"f"."closed_at" IS NULL`)
	err := inOneProduct(q, subject, productID, all).
		OrderExpr(`"branch_or_tag", "variant"`).
		// One past the bound, so a set larger than limit is told apart from
		// one exactly that size.
		Limit(int64(limit)+1).
		Scan(ctx, &out)
	if err != nil {
		return nil, false, fmt.Errorf("read which builds hold it: %w", err)
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// standingAt reports whether one of these findings is in that build.
func standingAt(rows []Finding, buildID int64) bool {
	for i := range rows {
		if rows[i].BuildID == buildID {
			return true
		}
	}
	return false
}
