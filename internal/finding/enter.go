// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/cvss"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/markdown"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
	"github.com/nexthop-ai/openpsirt/internal/setting"
	"github.com/nexthop-ai/openpsirt/internal/weakness"
)

// Entering is a flaw somebody is recording in what this deployment ships.
//
// Not something a scanner found. A scanner reports a known issue in a
// component somebody else wrote; this is a vulnerability in our own product,
// usually before anybody outside knows about it — which is why it starts
// undisclosed and why the whole disclosure apparatus hangs off it.
type Entering struct {
	// BuildIDs are the builds it is in. A flaw is in something we shipped,
	// and which releases is the first question anybody asks — usually more
	// than one, because the same code ships on several lines and as several
	// variants at once.
	//
	// One issue, and one finding per occurrence it has in each build. That
	// is the shape a scanner's findings already take, so a flaw somebody
	// recorded lists, ranks, comes due, carries decisions and appears in a
	// comparison exactly as one that was reported does — rather than in a
	// scheme of its own that everything downstream would need to know about.
	// A component two things pull in is two occurrences, and a decision
	// occurrence is keyed on one of them.
	BuildIDs []int64
	// Component names what in the build carries it, as the build calls it.
	// Empty is the build itself, which is the honest answer where the flaw is
	// in how the pieces are put together rather than in one of them.
	Component string
	// Version, Ecosystem and Namespace narrow a name that reaches more than
	// one component. A name is not unique within a build — a real switch image
	// ships three vendored versions of one library, and thirteen names in it
	// are held at one version by two components — so a name alone is a
	// question rather than an answer, and the answer to an ambiguous one is a
	// refusal that says which choices there are.
	Version   string
	Ecosystem string
	Namespace string
	// Summary is what the flaw is, in the words of whoever found it. It is
	// what a triager reads first and often all they read.
	Summary string
	// Severity is how bad it is judged to be, in the same words a report uses,
	// so that everything ranking and clocking findings treats it the same way.
	//
	// It may be left unstated. Somebody recording what they have just
	// found, before anybody has worked out how bad it is, has not decided it
	// is mild — and making them pick a word to get the record written is how
	// a guess ends up stored as a judgment.
	//
	// An unrated finding is carried, listed and assignable, and carries no
	// deadline until somebody rates it (REQ-33): the clock is set from an
	// urgency, and there is none yet to set it from.
	Severity string
	// Vector is the CVSS base vector, where somebody has worked one out. The
	// score is derived from it here and never taken alongside it, so the two
	// cannot say different things — the number is what sorts and the vector is
	// what somebody can argue with.
	Vector string
	// Weaknesses is what kind of flaw it is, by the classification the world
	// uses. Recorded because it is what makes a set of findings comparable to
	// anything outside this deployment.
	//
	// The root cause first. A published advisory states one weakness, so
	// something has to say which — and unlike a feed, which marks one or marks
	// none, a person naming several has said which they meant by naming it
	// first. That is a stated contract rather than an inference from the
	// order, which is why the API says it where somebody types them.
	Weaknesses []string
	// Disclosed says this is already public. The default is that it is not:
	// somebody recording a flaw in their own product before it is announced is
	// the case this exists for, and defaulting the other way makes the
	// dangerous mistake the quiet one.
	Disclosed bool
	// Told is where it came from: who reported it and when, or that it was
	// found here. Every flaw is recorded with a report, so this is written as
	// one in the same act.
	//
	// The day it arrived is what the embargo runs from, which is why it
	// travels with the record rather than being filled in afterwards.
	Told Told
	// FromReport names a vulnerability report already recorded in this
	// product, which the flaw is the record of. The report is judged to be
	// this flaw in the same act, and who told us, and when, is read from it
	// rather than stated again.
	FromReport string
	// Then runs last inside the transaction that records the flaw, with the
	// issue minted, so what is recorded beside the flaw stands or falls with
	// it. A static analysis code finding recorded as a flaw is recorded this way.
	Then func(ctx context.Context, tx bun.IDB, vulnerabilityID int64, now time.Time) error
}

// ErrToldTwice is a flaw recorded from a report that also says who told us.
// The report already says it, and two answers would leave nothing saying
// which is the record.
var ErrToldTwice = refusal.New("a flaw recorded from a report takes who told us from the report")

// rated is the severity words somebody may record. The same set a report may
// carry, so that a finding a person entered ranks and expires beside the ones a
// scanner found rather than in a scheme of its own.
var rated = func() map[string]bool {
	set := map[string]bool{}
	for _, word := range Recordable() {
		set[word] = true
	}
	return set
}()

// ErrNoSuchComponent says the build holds nothing by that name.
var ErrNoSuchComponent = refusal.New("this build holds nothing by that name")

// ErrNothingSaid says a recorded finding arrived without a summary.
//
// A sentinel because it is the caller's to fix. Whitespace passes a minimum
// length and is not a summary, so this is reachable from a request rather than
// only from a caller inside this process.
var ErrNothingSaid = refusal.New("a recorded finding has to say what the flaw is")

// MostWeaknesses is how many weaknesses one recorded flaw states.
const MostWeaknesses = 16

// ErrNotAWeakness refuses a weakness that is not a weakness identifier, or
// more of them than one flaw states.
var ErrNotAWeakness = refusal.Errorf("a flaw states at most %d weaknesses, each written as CWE- "+
	"and a number, such as CWE-125", MostWeaknesses)

// ErrTooManyOccurrences says one recording would open more findings than this
// deployment allows one action to write.
//
// A recording opens one finding per occurrence the component has, in every
// build named — so a widely vendored component across a long list of builds is
// a large write from a small request, which is the shape REQ-27 bounds: what
// is written rather than what was asked for. The same cap the bulk triage
// action is held to, because it is the same question about the same table.
var ErrTooManyOccurrences = refusal.New("that would open more findings than one action may")

// ErrNothingScanned says the build holds no contents to record against.
var ErrNothingScanned = refusal.New(
	"nothing has been scanned into this build, so there is nothing to record against")

// Enter records a flaw in what a build ships, and returns the finding and the
// identifier it was filed under.
//
// It is filed under an identifier this deployment mints, because there is
// nothing else to file it under: a flaw nobody has published has no CVE, and
// waiting for one would mean the record of what we knew starts after the work
// does. The identifier is the product's own name, the year, and a number —
// `SONIC-2026-481907` — which is the shape a vendor advisory already takes.
// The number is drawn rather than counted, so it is not a running total of
// what this product has kept quiet. A CVE assigned later is recorded as
// another name for the same issue, and the issue is then filed under the CVE;
// nothing about the finding, the decisions or the approvals moves, because
// they are keyed on the issue rather than on what it is called.
//
// It opens with no run, and everything that asks when a finding opened
// reads the row rather than the run. A scan will not close it either: a run is
// the authority on what it found, and it found none of this.
func (s *Store) Enter(ctx context.Context, subject access.Subject, in Entering) ([]Finding, string, error) {
	if len(in.BuildIDs) == 0 {
		return nil, "", ErrNoBuild
	}
	// A build named twice is one build: a finding is a component at an
	// occurrence, and two rows at one occurrence are two findings for one flaw.
	in.BuildIDs = distinct(in.BuildIDs)
	// One product, because an identifier is minted per product and a flaw
	// recorded across two would have to be two records. Read from the builds
	// rather than taken from the caller, and disagreement is refused rather
	// than resolved by taking the first.
	productID, err := productOf(ctx, s.db, in.BuildIDs[0])
	if err != nil {
		return nil, "", err
	}
	for _, build := range in.BuildIDs[1:] {
		other, err := productOf(ctx, s.db, build)
		if err != nil {
			return nil, "", err
		}
		if other != productID {
			return nil, "", ErrSeveralProducts
		}
	}

	// Recording a flaw in our own product is triage work on a finding nobody
	// has disclosed, so it asks for the right that names that. Public triage
	// is not enough: somebody who may argue about known issues in shipped
	// components has not been given the undisclosed ones.
	visibility := access.Private
	if in.Disclosed {
		visibility = access.Public
	}
	// The same composition every other triage decision uses: each
	// visibility asks for the right that names it.
	if !subject.Triages(visibility, productID) {
		return nil, "", access.Denied(
			fmt.Sprintf("record a finding in product %d", productID))
	}
	if subject.ID == 0 {
		return nil, "", access.Denied("record a finding without being anybody")
	}
	if in.FromReport != "" {
		if in.Told.Stated() {
			return nil, "", ErrToldTwice
		}
		// Judging a report is working it, asked before its reference is
		// looked up.
		if err := mayWorkReference(subject, productID); err != nil {
			return nil, "", err
		}
	}
	if strings.TrimSpace(in.Summary) == "" {
		return nil, "", ErrNothingSaid
	}
	// Each weakness is a row, in a column a name's width on three engines, so
	// how many and what shape are refused here rather than found out by the
	// insert — which one engine accepts and three answer as a fault.
	kinds := cleaned(in.Weaknesses)
	if len(kinds) > MostWeaknesses {
		return nil, "", ErrNotAWeakness
	}
	for _, kind := range kinds {
		if !weakness.Shape.MatchString(kind) {
			return nil, "", ErrNotAWeakness
		}
	}
	// The same submission policy a justification goes through. It is our
	// own prose, written here and rendered as markdown where it is read
	// back, so the rule that decides what a link may be and refuses raw
	// HTML applies to it exactly as it does to the words beside it — and
	// the bound on how long a rendered field may be comes with it.
	if err := markdown.Check(in.Summary); err != nil {
		return nil, "", err
	}
	// The vector first, because it can settle the severity. Scored here rather
	// than taken as a number beside the vector, so that a stated vector and a
	// stated score cannot disagree with nothing to say which was meant.
	scored, err := cvss.Score(in.Vector)
	if err != nil {
		return nil, "", err
	}

	severity := strings.ToLower(strings.TrimSpace(in.Severity))
	if severity == "" && scored != nil {
		// Worked out rather than asked for. Somebody who has done the analysis
		// has already answered this, and asking again invites a word that
		// disagrees with the vector beside it.
		severity = scored.Severity
	}
	if severity != "" && !rated[severity] {
		// Checked against the words rather than folded through Band, which is
		// what a *report* goes through. Band answers "medium" for anything it
		// does not recognize, deliberately: a scanner that rated nothing is
		// silent, and silence is not a claim that something is mild. A person
		// typing "urgent" is not silent — they are wrong, and folding it would
		// replace their judgment with one nobody made.
		return nil, "", refusal.Errorf("%q is not a severity", in.Severity)
	}

	type at struct {
		build     int64
		component int64
		name      string
		// The component's occurrence in that build, which is what a decision
		// occurrence is keyed on. One entry per occurrence, because a
		// component can sit in more than one at once.
		consumerID int64
		consumer   string
	}

	var rows []Finding
	var identifier string
	err = database.Within(ctx, s.db, func(ctx context.Context, tx bun.IDB) error {
		// The moment, taken on every attempt. It decides the year the
		// identifier is minted in and every timestamp written, and a retry
		// crossing midnight would otherwise file a flaw under last year.
		now := s.now().UTC().Truncate(time.Microsecond)
		// The report the flaw is recorded from, read here because whether it
		// is still unjudged, and when it arrived, are facts a retry has to
		// ask again.
		var reported *FlawReport
		received := in.Told.When()
		foundHere := in.Told.FoundHere
		if in.FromReport != "" {
			reported = new(FlawReport)
			err := tx.NewSelect().Model(reported).
				Where(`"fr"."reference" = ?`, foldReference(in.FromReport)).
				Where(`"fr"."product_id" = ?`, productID).
				Scan(ctx)
			if database.IsNoRows(err) {
				return ErrNoSuchReport
			}
			if err != nil {
				return fmt.Errorf("read the report this is recorded from: %w", err)
			}
			if reported.VulnerabilityID != nil || reported.RulingID != nil {
				return ErrAlreadyJudged
			}
			received = reported.ReceivedOn
			foundHere = reported.FoundHere
			// A report that does not say when it arrived was here no
			// later than when it was recorded.
			if received == nil {
				at := reported.RecordedAt
				received = &at
			}
		}
		// Resolved in every build, inside the transaction that writes
		// the rows. A name one build holds and another does not is a
		// question about which builds are affected — so it is refused,
		// naming the build, rather than recorded against some of them
		// and silently not the rest.
		//
		// And read here rather than handed in, because a retry re-runs
		// this against a database that has moved: a scan landing
		// between two attempts can take a component out of a build,
		// and the row would still have been written, filing a flaw at
		// an occurrence the build no longer holds. Each of these is one
		// indexed lookup, so asking again costs about what carrying
		// the answer in did.
		occurrences := make([]at, 0, len(in.BuildIDs))
		for _, build := range in.BuildIDs {
			componentID, componentName, err := carrying(ctx, tx, build, in)
			if err != nil {
				return err
			}
			// Its occurrence, read from the same graph a scan reads. A flaw a
			// person records and the same flaw a scan finds are one thing, so
			// they are keyed the same way — and an occurrence recorded as
			// "directly under the product" when the component is nested is a
			// key no scanned row will ever share, which is two findings and
			// two decision occurrences for one flaw.
			sittings, err := sittingsOf(ctx, tx, build, componentID)
			if err != nil {
				return err
			}
			for _, sitting := range sittings {
				occurrences = append(occurrences, at{
					build: build, component: componentID, name: componentName,
					consumerID: sitting.consumerID, consumer: sitting.consumer,
				})
			}
		}

		// Bounded by what is written rather than by what was asked for. The
		// request bounds how many builds it may name, but a component that
		// two things pull in is two rows per build, and a widely vendored one
		// across a long list of builds is a large write from a small request.
		cap, err := setting.NewStore(tx).Count(ctx,
			setting.WriteCeiling, setting.DefaultWriteCeiling)
		if err != nil {
			return fmt.Errorf("read how much one action may write: %w", err)
		}
		if len(occurrences) > cap {
			return fmt.Errorf("%w: it sits at %d occurrences across those builds, "+
				"and one action here writes %d", ErrTooManyOccurrences, len(occurrences), cap)
		}

		// The product, read again in here. It was resolved before the
		// transaction for the refusal — a request is authorized before a name
		// in it is resolved, so that read has to stay — and then used inside
		// to mint the identifier, to name the product in it, and to read the
		// minimum severity. A retry runs against a database where a branch or tag may
		// have been re-pointed, and the identifier would have been minted
		// from a product that is gone, under an authorization taken against
		// it. Refused rather than guessed at, the way widening a flaw's build
		// set is.
		if still, err := productOf(ctx, tx, in.BuildIDs[0]); err != nil {
			return err
		} else if still != productID {
			return refusal.Errorf("the builds changed products while this was being written; try again")
		}

		product, err := productNameOf(ctx, tx, productID)
		if err != nil {
			return err
		}
		// Minted inside the transaction, so that a name drawn and found
		// free is still free when the row carrying it is written.
		identifier, err = mint(ctx, tx, s.drawer(), product, now.Year())
		if err != nil {
			return err
		}
		// The rating stays off the issue row, which every product holding
		// the issue reads. It is this product's rating, recorded below.
		named := Named{
			Identifier:  identifier,
			Issue:       kind.Flaw,
			Description: in.Summary,
			Weaknesses:  kinds,
		}
		if len(kinds) > 0 {
			named.PrimaryWeakness = kinds[0]
		}
		interned, err := NewVulnerabilities(tx).Intern(ctx, []Named{named})
		if err != nil {
			return err
		}
		vulnerabilityID := interned[identifier]
		if err := recordRating(ctx, tx, productID, vulnerabilityID, severity, scored); err != nil {
			return err
		}

		own, err := LoadOwnWindows(ctx, tx)
		if err != nil {
			return err
		}
		embargo, err := setting.NewStore(tx).Duration(ctx,
			setting.DiscloseAfter, setting.DefaultDiscloseAfter)
		if err != nil {
			return err
		}
		floor, err := MinimumSeverityFor(ctx, tx, productID)
		if err != nil {
			return err
		}
		// A flaw recorded against an issue this product has already been
		// attacked through ranks where that says it does. An entered finding
		// is opened and closed by people and no scan ever touches it, so a
		// row that missed the signal here would never pick it up.
		attacked, err := Incident(ctx, tx, productID, []int64{vulnerabilityID})
		if err != nil {
			return err
		}
		// The builds that carry deadlines at all. A tag and a release past
		// end of life do not, and a recount leaves their flaws off the clock,
		// so a flaw recorded on one is written off it.
		clocked, clockedArgs := catalog.OnTheClock("st", "p", now)
		var onClock []int64
		if err := tx.NewSelect().
			TableExpr(`"build" AS "b"`).
			Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
			Join(`JOIN "product" AS "p" ON "p"."id" = "st"."product_id"`).
			ColumnExpr(`"b"."id"`).
			Where(`"b"."id" IN (?)`, bun.List(in.BuildIDs)).
			Where(clocked, clockedArgs...).
			Scan(ctx, &onClock); err != nil {
			return fmt.Errorf("read which builds carry deadlines: %w", err)
		}
		carriesDeadlines := make(map[int64]bool, len(onClock))
		for _, id := range onClock {
			carriesDeadlines[id] = true
		}

		// One row per occurrence in every build, all pointing at the one issue.
		// Every one of them gets the same embargo, rank and deadline, except
		// that a build carrying no deadlines gets none: they are the same
		// flaw, and a deadline that differed per build would be the tool
		// deciding that one release matters more.
		rows = make([]Finding, 0, len(occurrences))
		for _, occurrence := range occurrences {
			row := Finding{
				BuildID: occurrence.build, Kind: Entered, Visibility: visibility,
				VulnerabilityID:    vulnerabilityID,
				ComponentID:        occurrence.component,
				ConsumerID:         optional(occurrence.consumerID),
				OccurrenceIdentity: OccurrenceIdentity(occurrence.name, occurrence.consumer),
				FixState:           FixUnknown,
				OpenedAt:           now,
			}
			// An embargo gets an end where somebody outside reported
			// it (REQ-37). A public finding gets none — it is already
			// disclosed, and a date on it would be a deadline for
			// something that has already happened — and neither does a
			// flaw found here, which nobody outside is counting down to.
			//
			// Counted from when the report arrived, where somebody
			// said when that was. A report arriving on 1 June and
			// typed in on 15 June otherwise puts our clock two
			// weeks behind the one the reporter has a publication
			// scheduled against — and they are the party who will
			// publish regardless, so ours is the clock that is
			// wrong. A report that does not say counts from when it
			// was recorded here.
			if visibility == access.Private && !foundHere {
				from := now
				if received != nil {
					from = received.UTC()
				}
				at := from.Add(embargo)
				row.DiscloseAt = &at
			}
			// Ranked and clocked exactly as a scanned finding is, from the
			// same signals. A finding that sorted or expired differently
			// because a person typed it would be a second policy nobody chose.
			ranked := Ranked{Shipped: true, Incident: attacked[row.VulnerabilityID]}
			row.RankIncident = ranked.Incident
			row.Urgency = int64(ranked.Rank())
			// Rated as it is recorded, where a severity was given, which is
			// when the clock starts. The own-product windows, and the one rule
			// a later rating recounts through, so the two cannot differ.
			if severity != "" {
				rated := now
				row.RatedAt = &rated
			}
			if carriesDeadlines[occurrence.build] {
				row.DueAt = ownDeadline(own, severity, row.RatedAt, row.FixState,
					false, ranked.Incident, now, nil, row.FixedAt, floor)
			}
			rows = append(rows, row)
		}
		if err := database.InBatches(ctx, tx, rows); err != nil {
			return fmt.Errorf("record the finding: %w", err)
		}
		// The reporter, in the same transaction as the flaw itself. A
		// report written afterwards is one that can be lost while the
		// finding stands, and the reporter is the party a coordinated
		// timeline is evidenced to. Written through the transaction
		// rather than through the store, because the store holds a
		// database and this is inside one of its transactions.
		then := func() error {
			if err := Arrived(ctx, tx, s.sweeps, productID); err != nil {
				return err
			}
			if in.Then == nil {
				return nil
			}
			return in.Then(ctx, tx, vulnerabilityID, now)
		}
		if reported != nil {
			if err := judgeReport(ctx, tx, reported.ID, vulnerabilityID, subject.ID, now,
				"judge the report this is recorded from"); err != nil {
				return err
			}
			return then()
		}
		// Every flaw has a report, whether it was sent in or found here, so
		// the vulnerability reports are the one list of where flaws came from and the same
		// fields answer it for both.
		told := in.Told
		reference, err := mintReference(ctx, tx, s.drawer(), product, now.Year())
		if err != nil {
			return err
		}
		report := &FlawReport{
			Reference:       reference,
			VulnerabilityID: &vulnerabilityID,
			// The product it was reported against, which is what decides
			// who may read the reporter's name and address later.
			ProductID: productID,
			// What was claimed is the flaw's own summary, so no report is
			// written with nothing claimed.
			ReportedProblem: strings.TrimSpace(in.Summary),
			ReportedBy:      strings.TrimSpace(told.ReportedBy),
			Contact:         strings.TrimSpace(told.Contact),
			Credit:          strings.TrimSpace(told.Credit),
			ReceivedOn:      told.When(),
			FoundHere:       told.FoundHere,
			// Judged at the moment it was recorded: whoever typed this in
			// said what the flaw is in the same act.
			EvaluatedAt: &now, EvaluatedBy: &subject.ID,
			RecordedBy: subject.ID,
			RecordedAt: now,
		}
		if _, err := tx.NewInsert().Model(report).Exec(ctx); err != nil {
			return fmt.Errorf("record who told us: %w", err)
		}
		return then()
	})
	if err != nil {
		return nil, "", err
	}
	return rows, identifier, nil
}

// ErrNoBuild and ErrSeveralProducts are the two ways the set of builds can be
// wrong, and they are told apart because the answers differ: one is "say where
// this is" and the other is "that is two records, not one".
var (
	ErrNoBuild         = refusal.New("say which builds ship it")
	ErrSeveralProducts = refusal.New(
		"those builds are of different products, and an identifier is minted per product — " +
			"record it once for each")
)

// carrying resolves what in the build holds the flaw, defaulting to the build
// itself, with the identifying name its occurrence is keyed on.
func carrying(ctx context.Context, db bun.IDB, buildID int64, in Entering) (int64, string, error) {
	name := strings.TrimSpace(in.Component)
	if name != "" {
		// The resolver every other component lookup goes through. An
		// ambiguous name is refused with the choices: one image carries three
		// vendored versions of one library under one name, and taking the
		// first row the name matches files a flaw against whichever was
		// interned first.
		id, err := graph.ComponentAsIn(ctx, db, buildID, name, graph.Choice{
			Version:   strings.TrimSpace(in.Version),
			Ecosystem: strings.TrimSpace(in.Ecosystem),
			Namespace: strings.TrimSpace(in.Namespace),
		})
		switch {
		case errors.Is(err, graph.ErrNoComponent):
			return 0, "", ErrNoSuchComponent
		case err != nil:
			return 0, "", err
		}
		// Named, and it is what the build is. Keyed with no name like the
		// branch below, because it is the same occurrence: the root's name
		// differs per variant, and an occurrence keyed on it is a different
		// occurrence in each of them.
		root, err := isRootIn(ctx, db, buildID, id)
		if err != nil {
			return 0, "", err
		}
		if root {
			return id, "", nil
		}
		// Keyed on the component row's identifying name, as a scan keys it,
		// whatever name or capitals were typed: a build's stated name keys
		// nothing, or one flaw recorded and scanned is two findings.
		var keyed graph.Component
		if err := db.NewSelect().Model(&keyed).Column("name", "version", "purl").
			Where(`"c"."id" = ?`, id).Scan(ctx); err != nil {
			return 0, "", fmt.Errorf("read what component %d is keyed on: %w", id, err)
		}
		return id, keyed.IdentifyingName(), nil
	}

	// The build itself. A flaw in how the pieces fit together belongs on the
	// thing that assembles them, and every build has a root — that is what the
	// inventory describes.
	//
	// The root is returned with no name. The product's name differs per
	// variant, so an occurrence keyed on it is a different occurrence in each
	// of them: one flaw across three variants would be three occurrences and
	// three decision occurrences.
	// The scan path collapses a root to no name for the same reason.
	var root struct {
		ID int64 `bun:"id"`
	}
	err := db.NewSelect().
		TableExpr(`"graph_node" AS "n"`).
		Join(`JOIN "component" AS "c" ON "c"."id" = "n"."component_id"`).
		ColumnExpr(`"c"."id" AS "id"`).
		Where(`"n"."build_id" = ?`, buildID).
		Where(`"n"."closed_scan_id" IS NULL`).
		Where(`"n"."is_root" = ?`, true).
		Limit(1).
		Scan(ctx, &root)
	if database.IsNoRows(err) {
		return 0, "", ErrNothingScanned
	}
	if err != nil {
		return 0, "", fmt.Errorf("look up what this build is: %w", err)
	}
	return root.ID, "", nil
}

// isRootIn says whether a component is what a build is, rather than something
// the build contains.
func isRootIn(ctx context.Context, db bun.IDB, buildID, componentID int64) (bool, error) {
	found, err := db.NewSelect().
		TableExpr(`"graph_node" AS "n"`).
		Where(`"n"."build_id" = ?`, buildID).
		Where(`"n"."component_id" = ?`, componentID).
		Where(`"n"."closed_scan_id" IS NULL`).
		Where(`"n"."is_root" = ?`, true).
		Count(ctx)
	if err != nil {
		return false, fmt.Errorf("look up whether that is the build itself: %w", err)
	}
	return found > 0, nil
}

// mint issues an identifier for a flaw recorded against this product.
//
// Shaped like a vendor advisory identifier because that is what it becomes:
// the product, the year, and a number. The number is drawn rather than
// counted. A counted identifier is a running total of what this product has
// kept quiet: walking upward from the first until the answers change reads off
// both how many undisclosed flaws exist and when the last one was recorded,
// which is a disclosure made by the name alone.
//
// Drawn from a source fit for the purpose, because guessing the next one is
// the whole of what this prevents. What happens to a collision is
// drawIdentifier's, below.
//
// A name is spoken for where any issue is known by it, under the name it is
// filed by or as an alias: a minted name an issue was later re-filed under a
// CVE by is still that issue's, and minting it again would intern a new flaw
// into the old issue. Compared folded, the form an issue is resolved by.
func mint(ctx context.Context, tx bun.IDB, draw drawing, product string, year int) (string, error) {
	return drawNamed(ctx, tx, draw, product, year, naming{
		what: "identifier", an: "an", pool: "%s in %d", shape: "%s-%d-%d",
		tables: []string{"vulnerability", "vulnerability_alias"}, column: "identifier_folded",
		fold: FoldIdentifier,
	})
}

// naming is one kind of name a product issues: what it is called, the pool
// its numbers are drawn from, its shape, and the tables and column that record
// the names already issued, with the form a candidate is compared in. The
// tables and column are written here in code and never taken from a request.
type naming struct {
	what, an    string
	pool, shape string
	tables      []string
	column      string
	fold        func(string) string
}

// drawNamed issues a name of one kind for a product in a year: the product's
// name in capitals, the year, and a drawn number, drawn again where the name
// is spoken for.
func drawNamed(ctx context.Context, tx bun.IDB, draw drawing, product string, year int,
	n naming) (string, error) {
	prefix := strings.ToUpper(strings.TrimSpace(product))
	if prefix == "" {
		return "", refusal.Errorf("a product with no name cannot issue %s %s", n.an, n.what)
	}
	return drawIdentifier(ctx, draw, fmt.Sprintf(n.pool, prefix, year),
		func(number int64) string {
			return fmt.Sprintf(n.shape, prefix, year, number)
		},
		func(ctx context.Context, candidate string) (bool, error) {
			if n.fold != nil {
				candidate = n.fold(candidate)
			}
			for _, table := range n.tables {
				taken, err := tx.NewSelect().
					TableExpr("?", bun.Ident(table)).
					Where("? = ?", bun.Ident(n.column), candidate).
					Exists(ctx)
				if err != nil {
					return false, fmt.Errorf(
						"read whether that %s is spoken for: %w", n.what, err)
				}
				if taken {
					return true, nil
				}
			}
			return false, nil
		})
}

// drawIdentifier draws a number nobody can guess and builds a name from it,
// drawing again where that name is spoken for.
//
// Six digits, kept to a fixed width so every identifier this deployment
// issues reads the same length. The width is not what makes it unguessable —
// the routes answer a name somebody holds and a name nobody holds identically
// — it is what stops the sequence from being readable.
//
// A collision with a name already recorded is answered by drawing again, so a
// name in use is never handed out twice. Two writers drawing the same number
// at the same moment are separated by the unique constraint on the column
// instead, and the loser is told its transaction was rolled back: a count does
// not block on an insert nobody has committed, so neither of them sees the
// other here. Eight collisions in a row against a space this size is not luck,
// and carrying on would be a loop nobody is watching.
func drawIdentifier(ctx context.Context, draw drawing, issuer string, name func(number int64) string,
	taken func(ctx context.Context, candidate string) (bool, error)) (string, error) {

	const lowest, span = 100000, 900000
	for attempt := 0; attempt < 8; attempt++ {
		drawn, err := draw(span)
		if err != nil {
			return "", fmt.Errorf("draw an identifier: %w", err)
		}
		candidate := name(drawn + lowest)
		held, err := taken(ctx, candidate)
		if err != nil {
			return "", err
		}
		if !held {
			return candidate, nil
		}
	}
	return "", refusal.Errorf(
		"no identifier could be drawn for %s — the ones it issues are nearly all taken",
		issuer)
}

// drawing is a source of numbers nobody can guess, below a bound.
type drawing func(span int64) (int64, error)

// unguessable draws from a source fit for the purpose.
func unguessable(span int64) (int64, error) {
	drawn, err := rand.Int(rand.Reader, big.NewInt(span))
	if err != nil {
		return 0, err
	}
	return drawn.Int64(), nil
}

// drawer is where this store draws the numbers it names things with: the
// unguessable source, unless a test fixed the sequence.
func (s *Store) drawer() drawing {
	if s.draws != nil {
		return s.draws
	}
	return unguessable
}

// productNameOf reads what a product is called, for the identifiers it issues.
func productNameOf(ctx context.Context, db bun.IDB, productID int64) (string, error) {
	var name string
	err := db.NewSelect().
		TableExpr(`"product" AS "p"`).
		ColumnExpr(`"p"."name"`).
		Where(`"p"."id" = ?`, productID).
		Scan(ctx, &name)
	if err != nil {
		return "", fmt.Errorf("look up what product %d is called: %w", productID, err)
	}
	return name, nil
}

// ComponentNameIn reads what a build calls one component, for an answer that
// has to name what it just recorded against.
func (s *Store) ComponentNameIn(ctx context.Context, buildID, componentID int64) (string, error) {
	var name string
	err := s.db.NewSelect().
		TableExpr(`"component" AS "c"`).
		ColumnExpr(graph.BuildName("?", `"c"."id"`, "c"), buildID).
		Where(`"c"."id" = ?`, componentID).
		Scan(ctx, &name)
	if err != nil {
		return "", fmt.Errorf("look up what component %d is called: %w", componentID, err)
	}
	return name, nil
}

// cleaned is the weaknesses as they will be stored: trimmed, upper-cased and
// without repeats or empties.
//
// Checked for shape by the caller and never against a catalog of weaknesses.
// A list that refused an identifier it had not heard of would refuse next
// year's, and what this is for is making a set of findings comparable to
// things outside — which is served by recording what was meant and not by
// having an opinion about it.
func cleaned(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, one := range in {
		one = weakness.Canonical(one)
		if one == "" || seen[one] {
			continue
		}
		seen[one] = true
		out = append(out, one)
	}
	return out
}
