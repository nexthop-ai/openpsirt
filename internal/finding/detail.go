// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

// Everything held about one issue in one component of one build.
//
// A different question from the list, and the one a person is looking at when
// they decide: not "what is open here" but "what do I know about this". It
// gathers what the scanners said, what was decided before, where the component
// sits and who is holding it — which is why it is long, and why it is not the
// list's code.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/currency"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// Measured is what produced a finding: the run, and what it was measured with.
//
// A build reporting nothing wrong and a build last measured against a
// vulnerability database from March look identical without it, and they are
// not the same statement at all.
type Measured struct {
	Scanner         string
	ScannerVersion  string
	DatabaseVersion string
	// RecordsVersion is the CVE record snapshot matches were narrowed with.
	RecordsVersion string
	// RanHere says we ran it, rather than a build sending us what its own
	// scanner found. Counts are only comparable between builds measured the
	// same way.
	RanHere bool
	// RanAt is when that run finished, which is nil for one still going.
	RanAt *time.Time
}

// Evidence is everything held about one issue in one component here.
//
// Assembled for somebody who has to decide about it and has a thousand more
// waiting. The measure it is built against: nothing here should send them to a
// search engine. If we hold the write-up, the score, the patch, or the version
// that fixes it, it is in this answer.
type Evidence struct {
	Vulnerability string
	Aliases       []string
	// AliasesByHand is every name a person recorded, the one it is filed
	// under included where a person typed it. These are the ones that may be
	// removed.
	AliasesByHand []string
	Severity      string
	// ScoreCenti and Vector are the severity as a number and the statement of
	// what that number assumes. Network-reachable and unauthenticated is a
	// different judgment from local-and-privileged at the same score.
	ScoreCenti int
	Vector     string
	// ScoreVersion is who published that score, which scoring system it
	// is, and whether it is the primary rating or a secondary one. A
	// reader asking "who says 5.9" had nowhere to go, on the one number a
	// deadline is set from.
	ScoreVersion string
	ScoreSource  string
	ScoreKind    string
	// Ratings is every published rating of the issue, one per generation of
	// the scheme and newest first. The screen shows the first and names the
	// others beside it.
	Ratings []CVSS
	// Exploited and LikelihoodPPM are what separate the handful that matter
	// from the thousands that can wait.
	Exploited     bool
	LikelihoodPPM int
	// Incident says somebody recorded this product being attacked through
	// the issue. A different fact from the one above: that is a feed's word
	// about the world, and this is an incident here. It admits the finding to
	// the line whatever the rating says, which is why it is read beside the
	// occurrences rather than left to the screen.
	Incident bool
	// LikelihoodPercentilePPM is where that estimate stands among all of
	// them, and the day it is about. The number alone is unreadable —
	// 0.00042 is not something anybody acts on — and the day is what says
	// whether it is current.
	LikelihoodPercentilePPM int
	LikelihoodOn            *time.Time
	Weaknesses              []string
	Description             string
	Advisory                string
	// References are everything the data points at, with patches told apart —
	// somebody deciding whether to backport rather than upgrade needs the
	// change itself, and hunting for it by hand is the step that does not
	// happen when a thousand findings are waiting.
	References []Reference
	// Links are worked out from the names held here rather than supplied by a
	// scanner, which is why they are kept apart from References. What a report
	// points at is whatever its data carried; these resolve because an
	// identifier names a record and a package identifier names a package.
	Links []Link

	// Assessed is what we say instead of the published rating, where
	// somebody has said something. Both are carried, because showing only
	// ours would read as the world's.
	Assessed  string
	Component string
	// Purl is the component's package identifier, where it has one. Carried
	// because a name alone does not say which package it is: two registries
	// and two namespaces hold different packages under one short name, and
	// what a third party said about one of them is not about the other.
	Purl     string
	Version  string
	Upstream string
	// FixState, FixedIn and FixedAt are what upstream has done about it, which
	// is the difference between "decide whether this matters" and "take the
	// next version".
	FixState FixState
	FixedIn  string
	FixedAt  *time.Time
	// FixedPackage is the operating system package FixedIn is a version of,
	// where the fix to take is a newer version of the package that installed
	// the component.
	FixedPackage string
	// ArrivedFrom is the version this occurrence held before, where the version
	// moved and the issue came with it. Its presence says somebody bumped this
	// and the bump did not resolve it — which is aimed at whoever did the
	// bump rather than at whoever triages.
	ArrivedFrom string
	// Recorded says a person entered this rather than a scanner reporting
	// it, which is what decides whether a person may close it. Everything
	// else about it behaves the same, so this is the one place the
	// difference has to be visible.
	Recorded bool
	// Undisclosed says this has not been announced and DiscloseAt when the
	// embargo ends. The finding screen's standing notice is what somebody
	// has to be unable to miss before saying anything about it.
	Undisclosed bool
	DiscloseAt  *time.Time
	// AssignedByRule names the assignment rule that placed this, where a rule did
	// rather than a person. A placement nobody can explain is one nobody
	// can correct.
	AssignedByRule string
	// Labels are the words somebody put on this, as they were typed.
	Labels []string
	// DueAt is the earliest deadline among these occurrences, which is the one
	// that makes the whole finding late — and NoDeadline says why there is
	// none where there is none. Blank, the screen would read as missing
	// data on the one row somebody is deciding about.
	DueAt      *time.Time
	NoDeadline NoDeadline
	// nothingToTake is whether upstream would close any of these occurrences,
	// worked out where both ends of the group are in hand. Unexported: it
	// answers one question on the way to NoDeadline above and is not part of
	// what a detail read reports.
	nothingToTake bool
	// unrated is a flaw recorded here with no severity in force, which has no
	// clock until it has one.
	unrated bool
	// OpenedAt is when the earliest of these occurrences first appeared here,
	// and FoundBy what produced it: which scanner, at which version,
	// against which vulnerability database.
	//
	// The run that answered is not the run that answers now, so this cannot be
	// worked out again later — it is a fact about a moment, like the version an
	// occurrence held before it moved, which is what makes storing it the
	// permitted kind of derivation. Without it, "which scanner and which
	// vulnerability database produced the finding you dismissed on 3 March" has
	// no answer, and a feed that shipped bad data for a week leaves a
	// population of work nothing can identify.
	OpenedAt time.Time
	FoundBy  *Measured

	// LatestVersion is what the ecosystem's own index says is newest, and
	// when it shipped . Empty where asking is turned off, where nothing
	// has asked yet, and where the index has never heard of the component.
	LatestVersion    string
	LatestReleasedAt *time.Time
	// NothingSince says upstream has shipped nothing since the year this issue
	// was named, and there is no fix. Two dates compared, not a judgment about
	// anybody's project: it is the reason there is no fix rather than a claim
	// that the project is dead.
	NothingSince bool
	// Occurrences is where it sits here — the consumer that pulls the component
	// in, and whether the build has already argued that occurrence away.
	Occurrences []Sitting
	// Claimed is what the build says about the occurrences shown, one entry per
	// claim covering any of them.
	Claimed []BuildClaim
	// AssignedTo is who is dealing with this, by sign-in identity, or empty
	// where nobody is. One name for the whole finding, because assignment is
	// set for a group at once; where the occurrences somehow disagree it is empty
	// rather than naming one of them.
	AssignedTo string
	// Matched says how the scanner reached this, and MatchedFrom where that
	// match came from. One answer for every occurrence, because they all come
	// from one line of a scanner's report.
	//
	// The source is here rather than on the issue because one issue reached
	// through two ecosystems has two answers and the issue can hold one. An
	// Alpine package linking to Debian's tracker is what the other way looks
	// like.
	Matched     Matched
	MatchedFrom string
	// MatchedIn and MatchedRange are the evidence for the decision Matched
	// asks for: which body of data answered, and the version range the match
	// fired on. A range naming no packaging revision, read beside a version
	// that has one, is the whole argument in a line.
	MatchedIn    string
	MatchedRange string
	// MatchedThrough is the source package the scanner matched this
	// through, where every detail of the match was through it, and
	// RecordFiles the files the issue's CVE record lists: together what a
	// correction by source paths answers on.
	MatchedThrough string
	// MatchedNames is the other names of the component's product the scanner
	// matched this under. Empty where its own name was enough.
	MatchedNames []string
	RecordFiles  []string
}

// occurrencesOf folds the open rows of one finding into the occurrences it sits
// at, one entry per occurrence, each with the way down to it.
//
// An occurrence is what a decision is keyed on, so two rows that share a key
// are one thing to answer about and one row to read. Two rows do share one
// where an inventory describes the same consumer twice — the same name and
// version as a source package and as the distribution's package are two
// components by content and one pair of names, which is the key — and usually
// only one of the two is reachable from the root. Listing both drew one way
// down twice, reported the second as though nothing placed the component, and
// stated a scope one larger than the submit then recorded.
//
// No query in it, for the reason evidenceFrom has none.
func occurrencesOf(rows []evidenceRow, chains map[int64][]graph.Step,
	shipped map[int64]graph.Step, scopes map[[2]int64]string) []Sitting {

	occurrences := make([]Sitting, 0, len(rows))
	at := make(map[string]int, len(rows))
	for _, row := range rows {
		// Down to the consumer, then this component under it. Where the build
		// pulls the component in directly there is no consumer, and the chain
		// down to the component itself is the whole of the answer.
		var walked []graph.Step
		here := shipped[row.ComponentID]
		here.Name = row.Component
		if row.ConsumerID != nil {
			if down, ok := chains[*row.ConsumerID]; ok && len(down) > 0 {
				walked = append(append([]graph.Step{}, down...), here)
			}
		} else if down, ok := chains[row.ComponentID]; ok && len(down) > 0 {
			walked = append([]graph.Step{}, down...)
		}
		if seen, ok := at[row.OccurrenceIdentity]; ok {
			// The way down of whichever of them the graph could walk, and the
			// build's own argument only where it covers every row the key
			// folds: an argument about one of two components is not an
			// argument about the occurrence.
			if len(occurrences[seen].Chain) == 0 {
				occurrences[seen].Chain = walked
			}
			occurrences[seen].Suppressed = occurrences[seen].Suppressed && row.Suppressed
			if occurrences[seen].AnsweredBy != row.AnsweredBy || occurrences[seen].AnsweredIn != row.AnsweredIn {
				occurrences[seen].AnsweredBy, occurrences[seen].AnsweredIn = "", ""
			}
			// A decision standing on either row stands at the occurrence. A
			// decision is keyed on the occurrence and expires on the versions,
			// and two rows of one occurrence need not hold the same ones — the
			// source package and the distribution's package of one name differ
			// by a packaging revision — so a decision occurrence matches one
			// row and not the other. Keeping the first row's answer dropped a
			// decision somebody had just made, and offered the occurrence
			// again. Lowest identifier wins, so every engine answers alike.
			if row.DecisionOccurrence != nil &&
				(occurrences[seen].DecisionOccurrence == nil || *row.DecisionOccurrence < *occurrences[seen].DecisionOccurrence) {
				occurrences[seen].DecisionOccurrence, occurrences[seen].Decision = row.DecisionOccurrence, row.Decision
			}
			continue
		}
		// puller is what the producer called the edge into here. An
		// occurrence under the build itself is pulled in by nothing, which
		// is the zero key.
		var puller int64
		if row.ConsumerID != nil {
			puller = *row.ConsumerID
		}
		at[row.OccurrenceIdentity] = len(occurrences)
		occurrences = append(occurrences, Sitting{
			OccurrenceIdentity: row.OccurrenceIdentity,
			Component:          row.Component, Consumer: row.Consumer,
			Suppressed: row.Suppressed, DecisionOccurrence: row.DecisionOccurrence, Decision: row.Decision,
			AnsweredBy: row.AnsweredBy, AnsweredIn: row.AnsweredIn,
			Urgency: row.Urgency, Chain: walked,
			DeclaredAs: scopes[[2]int64{row.ComponentID, puller}],
		})
	}
	return occurrences
}

// evidenceFrom is what a reader is shown about a finding, from the occurrences it
// sits at and the four things looked up about it.
//
// No query in it, which is the point: the two rules that are easy to get wrong
// — any occurrence answers about what the scanner matched, and disclosure is
// asked of every occurrence, because one undisclosed occurrence among fifty
// makes the whole of it undisclosed for anybody deciding what may be said — are
// checkable without a database.
func evidenceFrom(rows []evidenceRow, issue Vulnerability, component graph.Component,
	aliases []Alias, references []Reference, weaknesses []Weakness) *Evidence {

	evidence := &Evidence{
		Vulnerability: issue.Identifier, Severity: issue.Severity,
		Assessed: issue.Rated,
		Vector:   issue.Vector, Exploited: issue.Exploited,
		// Off the occurrences rather than off the issue: the record belongs to
		// one product, and the issue is shared by every product that holds it.
		Incident:    rows[0].Incident,
		Description: issue.Description, Advisory: issue.Advisory,
		References: references,
		Component:  component.Name, Version: component.Version,
		FixedAt:     rows[0].FixedAt,
		ArrivedFrom: rows[0].ArrivedFrom,
	}
	// Upstream's answer, asked of every occurrence rather than of the first. A
	// detail read is one issue at one component across its occurrences, and
	// occurrences that disagree have no single answer — which is what the mixed
	// state is for, and what the filter selects while the row claimed a
	// definite one.
	least, most := rows[0].FixState, rows[0].FixState
	for _, row := range rows {
		if row.FixState < least {
			least = row.FixState
		}
		if row.FixState > most {
			most = row.FixState
		}
	}
	evidence.FixState = agreedFixState(least, most)
	// A fix is named only where every occurrence names the same version of
	// the same package, as a list row names one.
	evidence.FixedIn = agreedFixedIn(least, most, rows[0].FixedIn)
	evidence.FixedPackage = agreedFixedIn(least, most, rows[0].FixedPackage)
	for _, row := range rows {
		if row.FixedIn != rows[0].FixedIn || row.FixedPackage != rows[0].FixedPackage {
			evidence.FixedIn, evidence.FixedPackage = "", ""
			break
		}
	}
	// An upstream release that closes any of these occurrences. Asked of
	// every occurrence rather than of the word above, because that word is
	// "mixed" wherever the occurrences disagree — which is not a state
	// upstream is ever in, and reading it as one says a supported release is
	// past its end of life.
	exploited := evidence.Exploited || evidence.Incident
	evidence.nothingToTake = true
	for _, row := range rows {
		if Clocked(FixState(row.FixState), exploited) {
			evidence.nothingToTake = false
			break
		}
	}
	evidence.unrated = Kind(rows[0].Kind) == Entered && issue.InForce() == ""
	// Any occurrence answers. They all come from one line of a scanner's report,
	// which the applier writes to every occurrence of the group.
	evidence.Matched = Matched(rows[0].Matched)
	evidence.Recorded = Kind(rows[0].Kind) == Entered
	// Any occurrence answers about the kind; disclosure is asked of all of them,
	// because one undisclosed occurrence among fifty makes the whole of it
	// undisclosed for anybody deciding what may be said. Anything not public
	// is undisclosed for that purpose, security testing material included.
	for _, row := range rows {
		if access.AsVisibility(row.Visibility) != access.Public {
			evidence.Undisclosed = true
		}
		if row.DiscloseAt != nil &&
			(evidence.DiscloseAt == nil || row.DiscloseAt.Before(*evidence.DiscloseAt)) {
			evidence.DiscloseAt = row.DiscloseAt
		}
	}
	evidence.MatchedFrom = rows[0].MatchedFrom
	evidence.MatchedIn = rows[0].MatchedIn
	evidence.MatchedRange = rows[0].MatchedRange
	evidence.MatchedThrough = rows[0].MatchedThrough
	if names := rows[0].MatchedNames; names != "" {
		evidence.MatchedNames = strings.Split(names, "\n")
	}
	if component.LatestVersion != nil {
		evidence.LatestVersion = *component.LatestVersion
	}
	evidence.LatestReleasedAt = component.LatestReleasedAt
	if component.LatestReleasedAt != nil && evidence.FixState != FixedUpstream {
		evidence.NothingSince = currency.NothingSince(
			issue.Identifier, *component.LatestReleasedAt)
	}
	if issue.ScoreCenti != nil {
		evidence.ScoreCenti = *issue.ScoreCenti
	}
	evidence.ScoreVersion, evidence.ScoreSource, evidence.ScoreKind =
		issue.ScoreVersion, issue.ScoreSource, issue.ScoreKind
	if issue.LikelihoodPercentilePPM != nil {
		evidence.LikelihoodPercentilePPM = *issue.LikelihoodPercentilePPM
	}
	evidence.LikelihoodOn = issue.LikelihoodOn
	if issue.LikelihoodPPM != nil {
		evidence.LikelihoodPPM = *issue.LikelihoodPPM
	}

	if component.UpstreamVersion != "" {
		evidence.Upstream = component.UpstreamName + " " + component.UpstreamVersion
	}
	for _, alias := range aliases {
		if alias.Identifier != issue.Identifier {
			evidence.Aliases = append(evidence.Aliases, alias.Identifier)
		}
		// The name it is filed under among them where a person typed it,
		// because that one may be removed too.
		if alias.ByHand {
			evidence.AliasesByHand = append(evidence.AliasesByHand, alias.Identifier)
		}
	}
	for _, weakness := range weaknesses {
		evidence.Weaknesses = append(evidence.Weaknesses, weakness.CWE)
	}
	// Worked out here rather than stored: an address derived from two names
	// cannot go stale while the names are right, and storing it would be a
	// second copy of the templates to keep in step.
	evidence.Purl = component.Purl
	evidence.Links = links(issue.Identifier, evidence.Aliases, component.Purl)
	return evidence
}

// versionsOf reads the version each of these components ships at in a build,
// as the build stated it, in one statement.
func (s *Store) versionsOf(ctx context.Context, buildID int64, ids []int64) (map[int64]graph.Step, error) {
	if len(ids) == 0 {
		return map[int64]graph.Step{}, nil
	}
	var rows []struct {
		ID      int64  `bun:"id"`
		Version string `bun:"version"`
		Purl    string `bun:"purl"`
	}
	if err := s.db.NewSelect().
		TableExpr(`"component" AS "c"`).
		ColumnExpr(`"c"."id" AS "id"`).
		ColumnExpr(graph.BuildVersion("?", `"c"."id"`, "c")+` AS "version"`, buildID).
		ColumnExpr(`"c"."purl" AS "purl"`).
		Where(`"c"."id" IN (?)`, bun.List(ids)).Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("read what those ship at: %w", err)
	}
	out := make(map[int64]graph.Step, len(rows))
	for _, row := range rows {
		out[row.ID] = graph.Step{Version: row.Version, Purl: row.Purl}
	}
	return out, nil
}

// Sitting is one occurrence of a component, as a finding presents it.
type Sitting struct {
	// OccurrenceIdentity is what a decision is made against, and what a request
	// names when making one.
	OccurrenceIdentity string
	// Component is which package of the fold this occurrence is. A fold covers
	// every binary one source package was built at one version, so an occurrence
	// named only by its consumer leaves a reader unable to tell one from
	// another.
	Component  string
	Consumer   string
	Suppressed bool
	// AnsweredBy is the supplier whose statement answers this occurrence on the
	// routes up the tree that run through their product, and AnsweredIn that
	// product. The occurrence stays open for the routes outside it. Empty where
	// no statement answers it, and where the rows the occurrence folds
	// disagree.
	AnsweredBy string
	AnsweredIn string
	Urgency    int64
	// DeclaredAs is what the producer called this dependency, where it said
	// anything: a CycloneDX component scope, or an SPDX lifecycle scope. It is
	// evidence and nothing reads it to decide anything — not the ranking, not
	// a prefilled outcome, and nothing is hidden by it.
	DeclaredAs string
	// DecisionOccurrence is the decision occurrence already standing here,
	// where one does. Once one decision can cover a chosen subset of
	// occurrences, a finding half answered has to look different from one
	// nobody has touched — otherwise the occurrences left open are invisible
	// and somebody answers them twice or not at all .
	//
	// Not the same as Suppressed, which is the build's own argument in its VEX
	// documents: a different statement by a different author.
	DecisionOccurrence *int64
	// Decision is the decision that occurrence is one row of. A decision
	// covering several occurrences can then name them rather than only count
	// them: "one location" says how big a decision was and not which code it
	// was about, and on a finding that is only partly decided that is the whole
	// question.
	Decision *int64
	// Chain is the way down to here, the build first and this component
	// last, with a version at every step.
	//
	// The direct consumer is what a decision is keyed on and it is not
	// enough to *read*: where a component is reached several ways the
	// consumer is often the same word twice, and two identical rows do not
	// distinguish two occurrences. The complete chain is carried on a finding for
	// that reason. It stays display-only — putting it back
	// into identity is what the occurrence identity was measured against and
	// rejected for, at 49,170 paths against 48 consumers.
	//
	// Empty where no way up reaches the build's root within the bound, which
	// is a real state and not an error: a producer that names no root. A
	// component nothing pulls in is the root and itself.
	Chain []graph.Step
}

// evidenceRow is one open occurrence of the fold a finding screen is about.
//
// Named rather than written inline because the assembly that reads it is a
// function of its own: what a reader is shown is worked out from these rows and
// four lookups, with no query in it, which is what makes the rules it holds —
// any occurrence answers about the match, and disclosure is asked of all of
// them — checkable without a database.
type evidenceRow struct {
	OccurrenceIdentity string     `bun:"occurrence_identity"`
	Consumer           string     `bun:"consumer"`
	ConsumerID         *int64     `bun:"consumer_id"`
	Component          string     `bun:"component"`
	ComponentID        int64      `bun:"component_id"`
	DecisionOccurrence *int64     `bun:"decision"`
	Decision           *int64     `bun:"claim"`
	Suppressed         bool       `bun:"suppressed"`
	ClaimedBy          *int64     `bun:"claimed_by"`
	AnsweredBy         string     `bun:"answered_by"`
	AnsweredIn         string     `bun:"answered_in"`
	Urgency            int64      `bun:"urgency"`
	Incident           bool       `bun:"incident"`
	FixState           string     `bun:"fix_state"`
	FixedIn            string     `bun:"fixed_in"`
	FixedPackage       string     `bun:"fixed_package"`
	FixedAt            *time.Time `bun:"fixed_at"`
	Matched            string     `bun:"matched"`
	Kind               string     `bun:"kind"`
	MatchedFrom        string     `bun:"matched_from"`
	MatchedIn          string     `bun:"matched_in"`
	MatchedRange       string     `bun:"matched_range"`
	MatchedThrough     string     `bun:"matched_through"`
	MatchedNames       string     `bun:"matched_names"`
	ArrivedFrom        string     `bun:"arrived_from"`
	Visibility         string     `bun:"visibility"`
	DiscloseAt         *time.Time `bun:"disclose_at"`
	OpenedAt           time.Time  `bun:"opened_at"`
	OpenedRunID        *int64     `bun:"opened_run_id"`
	DueAt              *time.Time `bun:"due_at"`
}

// standingHere is the body of the subquery that picks the one decision
// occurrence standing at a finding's occurrence: the correction in force if
// there is one, and otherwise the oldest decision keyed on the versions the
// occurrence holds. The caller supplies the product and reads one column off it.
//
// A decision waiting for a second person is in the list, because the screen
// says what has been decided here as well as what governs. It does not outrank
// an agreement: a correction nobody has agreed to governs nothing, and put
// first it named a decision on the screen that every other reader of the same
// occurrence — what suppresses a finding, what a published document says —
// disagreed with.
//
// Ordered rather than aggregated, so that every column read through it names
// the same row.
var standingHere = `FROM ` + DecisionOccurrences + `
	JOIN "decision" AS "cl" ON "cl"."id" = "de"."decision_id"
	WHERE ` + DecisionOccurrenceAt("?") + `
	  AND "de"."live_key" IS NOT NULL
	  AND ` + KeyMatches + `
	ORDER BY CASE WHEN "cl"."outcome" = '` + OutcomeMismatched + `'
	                   AND ` + InForceOn("de") + `
	              THEN 0 ELSE 1 END, "de"."id"
	LIMIT 1`

// Detail reads everything held about one issue in one component of a build.
func (s *Store) Detail(ctx context.Context, subject access.Subject, buildID, vulnerabilityID,
	componentID int64) (*Evidence, error) {

	productID, err := productOf(ctx, s.db, buildID)
	if err != nil {
		return nil, err
	}
	// Asked about the issue rather than about the product, because a
	// collaborator reads one issue here and nothing else.
	visible, err := access.ReadableOn(subject, productID, vulnerabilityID)
	if err != nil {
		return nil, err
	}

	var rows []evidenceRow
	kinds, kindArgs := kind.Triage.Where(`"f"."kind"`)
	err = s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Where(kinds, kindArgs...).
		Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
		Join(`LEFT JOIN "component" AS "uc" ON "uc"."id" = "f"."consumer_id"`).
		// The supplier's statement answering this occurrence on some routes, and
		// the product it answers through.
		Join(`LEFT JOIN "received_vex_statement" AS "sb" ON "sb"."id" = "f"."stated_by"`).
		Join(graph.StatedJoin("sn", `"f"."build_id"`, `"f"."component_id"`)).
		Join(graph.StatedJoin("sun", `"f"."build_id"`, `"f"."consumer_id"`)).
		ColumnExpr(`"f"."occurrence_identity" AS "occurrence_identity"`).
		ColumnExpr(`COALESCE(`+graph.StatedName("sun", `"f"."build_id"`, `"f"."consumer_id"`, "uc")+`, '') AS "consumer"`).
		ColumnExpr(`"f"."consumer_id" AS "consumer_id"`).
		// The package of the fold this occurrence is. A fold covers every
		// binary one source package was built at one version, so an occurrence
		// named only by its consumer would leave a reader unable to tell curl's
		// from libcurl4t64's.
		ColumnExpr(graph.StatedName("sn", `"f"."build_id"`, `"f"."component_id"`, "c")+` AS "component"`).
		ColumnExpr(`"f"."component_id" AS "component_id"`).
		ColumnExpr(`"f"."visibility" AS "visibility"`).
		ColumnExpr(`"f"."disclose_at" AS "disclose_at"`).
		// The moment it runs out, and the reason it does not where it has
		// none. The list carries both and the finding's own screen carried
		// neither, so somebody looking at the one row that matters had to go
		// back to the list to find out when it was due.
		ColumnExpr(`"f"."due_at" AS "due_at"`).
		// A live decision standing at this occurrence, whatever its state.
		// Proposed and waiting counts: it is answered as far as the person
		// looking at it is concerned, and showing it as untouched invites a
		// second decision about the same code.
		//
		// This product's, at the versions shipping here. An occurrence identity
		// carries no product, so without the first a decision in another product
		// that ships the same component reads as standing on this screen; and
		// a live decision is about the versions it was keyed on, so without the
		// second a decision about last release's version answers for this one.
		//
		// One row, chosen the same way in both columns. A decision that the
		// match is wrong covers the occurrence at whatever version it holds, so
		// it can stand beside a decision keyed on this one — and there it is
		// the answer, because a decision about risk at an occurrence the match
		// does not describe is a decision about something that is not there.
		// Taken as two independent minimums the two columns could name
		// different rows, which is a decision identifier that belongs to
		// another occurrence.
		ColumnExpr(`(SELECT "de"."id" `+standingHere+`) AS "decision"`, productID).
		ColumnExpr(`(SELECT "de"."decision_id" `+standingHere+`) AS "claim"`, productID).
		ColumnExpr(`CASE WHEN "f"."suppressed_by" IS NULL THEN ? ELSE ? END AS "suppressed"`, false, true).
		ColumnExpr(`"f"."claimed_by" AS "claimed_by"`).
		ColumnExpr(`COALESCE("sb"."publisher", '') AS "answered_by"`).
		ColumnExpr(`COALESCE("sb"."within", "sb"."component", '') AS "answered_in"`).
		ColumnExpr(`"f"."urgency" AS "urgency"`).
		ColumnExpr(`"f"."urgency_incident" AS "incident"`).
		ColumnExpr(`"f"."fix_state" AS "fix_state"`).
		ColumnExpr(`"f"."fixed_in" AS "fixed_in"`).
		ColumnExpr(`COALESCE("f"."fixed_package", '') AS "fixed_package"`).
		ColumnExpr(`"f"."fixed_at" AS "fixed_at"`).
		ColumnExpr(`COALESCE("f"."matched", '') AS "matched"`).
		ColumnExpr(`COALESCE("f"."matched_from", '') AS "matched_from"`).
		ColumnExpr(`COALESCE("f"."matched_in", '') AS "matched_in"`).
		ColumnExpr(`COALESCE("f"."matched_range", '') AS "matched_range"`).
		ColumnExpr(`COALESCE("f"."matched_through", '') AS "matched_through"`).
		ColumnExpr(`COALESCE("f"."matched_names", '') AS "matched_names"`).
		ColumnExpr(`COALESCE("f"."arrived_from", '') AS "arrived_from"`).
		ColumnExpr(`"f"."kind" AS "kind"`).
		// The first appearance of this occurrence here, and the run that put it
		// there . The run is the provenance of the finding, and it is
		// the only thing that can answer which vulnerability database
		// produced it.
		ColumnExpr(`"f"."opened_at" AS "opened_at"`).
		ColumnExpr(`"f"."opened_run_id" AS "opened_run_id"`).
		// The occurrences one decision covers, so the screen a decision is made
		// from shows the whole of what it would answer: a form that recorded
		// twelve occurrences having shown six is a form nobody can trust.
		Apply(inFoldOf(buildID, vulnerabilityID, componentID, visible)).
		OrderExpr(`"f"."urgency" DESC, "component", "consumer"`).
		Scan(ctx, &rows)
	if err != nil {
		return nil, fmt.Errorf("read where this sits: %w", err)
	}
	if len(rows) == 0 {
		return nil, ErrNoOpenFinding
	}

	var issue Vulnerability
	if err := s.db.NewSelect().Model(&issue).Where(`"id" = ?`, vulnerabilityID).Scan(ctx); err != nil {
		return nil, fmt.Errorf("read what this issue is: %w", err)
	}
	// This product's own rating, where somebody here has rated it. The screen
	// is inside one product, so it shows that product's rating and not another
	// team's.
	rated, err := RatingIn(ctx, s.db, productID, vulnerabilityID)
	if err != nil {
		return nil, err
	}
	issue = issue.RatedIn(rated)
	var component graph.Component
	if err := s.db.NewSelect().Model(&component).Where(`"id" = ?`, componentID).Scan(ctx); err != nil {
		return nil, fmt.Errorf("read what this component is: %w", err)
	}
	// The row holds what the first product to describe it stated; the build
	// is shown as it stated itself.
	if err := s.db.NewSelect().TableExpr(`"component" AS "c"`).
		ColumnExpr(graph.BuildName("?", `"c"."id"`, "c")+` AS "name"`, buildID).
		ColumnExpr(graph.BuildVersion("?", `"c"."id"`, "c")+` AS "version"`, buildID).
		Where(`"c"."id" = ?`, componentID).
		Scan(ctx, &component.Name, &component.Version); err != nil {
		return nil, fmt.Errorf("read what this build calls this component: %w", err)
	}

	var aliases []Alias
	if err := s.db.NewSelect().Model(&aliases).
		Where(`"vulnerability_id" = ?`, vulnerabilityID).
		Order("identifier").Scan(ctx); err != nil {
		return nil, fmt.Errorf("read what else this issue is called: %w", err)
	}
	var references []Reference
	if err := s.db.NewSelect().Model(&references).
		Where(`"vulnerability_id" = ?`, vulnerabilityID).
		// Patches first: for somebody deciding whether to backport, the change
		// itself is the answer and everything else is background.
		OrderExpr(`CASE WHEN "kind" = ? THEN 0 ELSE 1 END, "url"`, Patch).
		Scan(ctx); err != nil {
		return nil, fmt.Errorf("read where this is written up: %w", err)
	}

	var weaknesses []Weakness
	if err := s.db.NewSelect().Model(&weaknesses).
		Where(`"vulnerability_id" = ?`, vulnerabilityID).
		// The root cause first, the same order the advisory states from. Two
		// readers of one table answering differently is a screen and a
		// published document disagreeing about the same issue.
		OrderExpr(`"is_primary" DESC, "cwe"`).Scan(ctx); err != nil {
		return nil, fmt.Errorf("read what kind of flaw this is: %w", err)
	}

	// The summary, other names, addresses and kinds a flaw recorded here
	// wrote onto the shared issue row, where that record sits out of this
	// reader's reach.
	withheld, err := recordedOutOfReach(ctx, s.db, subject, vulnerabilityID)
	if err != nil {
		return nil, err
	}
	if withheld {
		issue.WithholdRecorded()
		aliases, references, weaknesses = nil, nil, nil
	} else if issue.ScoreCenti == nil {
		// This product's own record of the flaw, where it worked out a
		// vector: the score and its scheme are this product's, held off the
		// issue row.
		recorded, err := recordedIn(ctx, s.db, productID, vulnerabilityID)
		if err != nil {
			return nil, err
		}
		if recorded != nil && recorded.ScoreCenti != nil {
			issue.ScoreCenti = recorded.ScoreCenti
			issue.Vector, issue.ScoreVersion = deref(recorded.Vector), deref(recorded.ScoreVersion)
		}
	}

	evidence := evidenceFrom(rows, issue, component, aliases, references, weaknesses)
	claimed := map[int64]bool{}
	var decisions []int64
	for _, row := range rows {
		if row.ClaimedBy != nil && !claimed[*row.ClaimedBy] {
			claimed[*row.ClaimedBy] = true
			decisions = append(decisions, *row.ClaimedBy)
		}
	}
	if evidence.Claimed, err = claimedOn(ctx, s.db, decisions); err != nil {
		return nil, err
	}
	if evidence.Ratings, err = NewVulnerabilities(s.db).Ratings(ctx, vulnerabilityID); err != nil {
		return nil, err
	}
	files, err := ProgramFiles(ctx, s.db, []int64{vulnerabilityID})
	if err != nil {
		return nil, err
	}
	evidence.RecordFiles = files[vulnerabilityID]

	// opened is when this first appeared here and what produced it. The
	// earliest occurrence, because that is the age the deadline relates to, and
	// the run that opened *that* occurrence is the one that first said this.
	var opened *int64
	for _, row := range rows {
		if evidence.OpenedAt.IsZero() || row.OpenedAt.Before(evidence.OpenedAt) {
			evidence.OpenedAt = row.OpenedAt
			opened = row.OpenedRunID
		}
		// The earliest deadline among the occurrences, because that is the one
		// that makes the whole finding late — the same rule the running-out
		// list and the commitment gate hold.
		if row.DueAt != nil && (evidence.DueAt == nil || row.DueAt.Before(*evidence.DueAt)) {
			evidence.DueAt = row.DueAt
		}
	}
	// The reason there is none, where there is none — derived the way the list
	// derives it, narrowest first: the line is a statement about this
	// issue's rating, upstream having nothing to take is one about this
	// finding, and anything else without a deadline is in a release nothing
	// is going to be fixed in. Where more than one holds it says the
	// narrower, because a reader told the release is retired learns nothing
	// they could act on if the rating is what actually put it off the clock.
	if evidence.DueAt == nil {
		line, err := MinimumSeverityFor(ctx, s.db, productID)
		if err != nil {
			return nil, err
		}
		switch {
		case evidence.unrated:
			evidence.NoDeadline = NotRated
		case !line.Admits(evidence.Exploited || evidence.Incident, issue.InForce()):
			evidence.NoDeadline = BelowMinimumSeverity
		case evidence.nothingToTake:
			evidence.NoDeadline = NothingToTake
		default:
			evidence.NoDeadline = OutOfSupport
		}
	}
	if opened != nil {
		if evidence.FoundBy, err = s.measured(ctx, *opened); err != nil {
			return nil, err
		}
	}
	// The way down to each occurrence, read in one pass. An occurrence whose
	// consumer is the build itself is asked about by the component, which lands
	// on the same answer with one step in it.
	wanted := make([]int64, 0, 2*len(rows))
	for _, row := range rows {
		wanted = append(wanted, row.ComponentID)
		if row.ConsumerID != nil {
			wanted = append(wanted, *row.ConsumerID)
		}
	}
	chains, err := graph.NewStore(s.db).Chains(ctx, subject, buildID, wanted)
	if err != nil {
		return nil, err
	}
	// The last step of a way down is the package the occurrence is, which now
	// varies within a fold: a chain ending in curl and one ending in
	// libcurl4t64 are two ways to two different packages of one bump.
	shipped, err := s.versionsOf(ctx, buildID, wanted)
	if err != nil {
		return nil, err
	}

	// The producer's word for each of these dependencies, where it said
	// anything. Read here rather than joined into the statement above: three
	// more joins on a query already reaching five tables, for a word most
	// inventories never state.
	components := make([]int64, 0, len(rows))
	for _, row := range rows {
		components = append(components, row.ComponentID)
	}
	scopes, err := graph.NewStore(s.db).DeclaredScopes(ctx, buildID, components)
	if err != nil {
		return nil, err
	}

	evidence.Occurrences = occurrencesOf(rows, chains, shipped, scopes)

	// The party dealing with it. Read here rather than left to a caller, so
	// that the screen somebody reads a finding on is the screen they can hand
	// it over from — being able to record a decision about something and not
	// to say who is dealing with it is a strange half of the same job.
	//
	// One name for the whole finding, and empty where the occurrences disagree:
	// the assignment is set for a group at once, so a disagreement is a state
	// nobody chose and naming one of them would hide it.
	held, err := s.heldBy(ctx, buildID, vulnerabilityID, componentID, visible)
	if err != nil {
		return nil, err
	}
	evidence.AssignedTo = held
	// And which assignment rule put it there, where one did. Read here rather
	// than left to a caller for the same reason the holder is: the screen
	// somebody reads a finding on is where "why is this mine" gets asked.
	placed, err := s.assignedByRule(ctx, buildID, vulnerabilityID, componentID, visible)
	if err != nil {
		return nil, err
	}
	evidence.AssignedByRule = placed
	// The words somebody put on it.
	marks, err := s.LabelsOn(ctx, productID, vulnerabilityID, componentID, visible)
	if err != nil {
		return nil, err
	}
	evidence.Labels = marks
	return evidence, nil
}

// heldBy is the sign-in identity of whoever is dealing with a finding, or
// empty where nobody is or the occurrences do not agree.
//
// Over the fold, which is the unit the rows beside it use and the unit a
// decision covers. Over one component it answered about a third of what the
// screen was showing.
//
// Over the occurrences the reader may read, which are the rows beside it: a
// holder read off an occurrence they may not read names who is working
// undisclosed work.
func (s *Store) heldBy(ctx context.Context, buildID, vulnerabilityID, componentID int64,
	visible []access.Visibility) (string, error) {

	// Joined on the party a person is assignable as, which is what the
	// assignment column holds. A team's queue names no person and answers
	// empty here, which is what a queue is.
	held, err := s.oneAcrossFold(ctx, buildID, vulnerabilityID, componentID, visible,
		`LEFT JOIN "person" AS "p" ON "p"."party_id" = "f"."assigned_to"`, `"p"."identity"`)
	if err != nil {
		return "", fmt.Errorf("read who is dealing with this: %w", err)
	}
	return held, nil
}

// oneAcrossFold is the one value a joined column holds across the open
// occurrences of an issue in a fold the reader may read, or empty where they
// hold several or none.
func (s *Store) oneAcrossFold(ctx context.Context, buildID, vulnerabilityID, componentID int64,
	visible []access.Visibility, join, column string) (string, error) {

	var values []struct {
		Value *string `bun:"value"`
	}
	kinds, kindArgs := kind.Triage.Where(`"f"."kind"`)
	if err := InTheFoldOf(s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Where(kinds, kindArgs...).
		Join(join).
		ColumnExpr(column+` AS "value"`).
		Where(`"f"."build_id" = ?`, buildID).
		Where(`"f"."vulnerability_id" = ?`, vulnerabilityID).
		Where(`"f"."closed_at" IS NULL`).
		Where(`"f"."visibility" IN (?)`, bun.List(visible)).
		GroupExpr(column), componentID).
		Scan(ctx, &values); err != nil {
		return "", err
	}
	if len(values) != 1 || values[0].Value == nil {
		return "", nil
	}
	return *values[0].Value, nil
}

// assignedByRule is the name of the rule that placed this finding, or empty where a
// person did or nobody has.
//
// One name for the whole group, and empty where its occurrences disagree: the
// same rule the holder follows, because a group placed two ways is a state
// nobody chose and naming one of them would hide it. The group is the fold, and
// assignment by rule places findings one at a time — so asked about one component this
// reported no rule where a rule had placed part of the fold, and the whole
// thing where the name given happened to be the part it placed.
//
// Over the occurrences the reader may read, for the reason the holder is.
func (s *Store) assignedByRule(ctx context.Context, buildID, vulnerabilityID,
	componentID int64, visible []access.Visibility) (string, error) {

	name, err := s.oneAcrossFold(ctx, buildID, vulnerabilityID, componentID, visible,
		`LEFT JOIN "assignment_rule" AS "rr" ON "rr"."id" = "f"."assigned_by_rule"`, `"rr"."name"`)
	if err != nil {
		return "", fmt.Errorf("read what placed this: %w", err)
	}
	return name, nil
}

// measured reads what one run was made with.
//
// Nil where the run is gone rather than an error: a finding a person recorded
// has no run at all, and one whose run was pruned is still a finding. What it
// must not do is invent a scanner nobody used.
func (s *Store) measured(ctx context.Context, runID int64) (*Measured, error) {
	var run Run
	if err := s.db.NewSelect().Model(&run).Where(`"id" = ?`, runID).Scan(ctx); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("read what produced this: %w", err)
	}
	return &Measured{
		Scanner: run.Scanner, ScannerVersion: run.ScannerVersion,
		DatabaseVersion: run.DatabaseVersion, RecordsVersion: run.RecordsVersion,
		RanHere: run.RanHere, RanAt: run.FinishedAt,
	}, nil
}
