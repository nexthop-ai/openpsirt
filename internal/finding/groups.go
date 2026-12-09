// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/bound"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/rating"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// The page a person reads.
//
// One row per issue and component, however many occurrences it has, with the
// numbers a reader is shown and the one word for how far it has been decided.
// The page and its decorations are two statements — the first reads the
// covering index and nothing else, the second asks only about the rows that
// came back — because a page that joins everything it wants to show cannot use
// that index.
//
// Its own test file is page_test.go.

// Group is one issue in one component, with the occurrences it has.
//
// This is the unit somebody decides about. The occurrences are what the
// decision is recorded against — one real image produced 335,021 findings and
// 305,487 of them were a single kernel across the modules built against it, so
// a list of occurrences is six thousand screens of rows differing in a column
// nobody reads.
type Group struct {
	// Product and ProductName are filled only where the list spans
	// products . Inside one product every row would repeat it, and a
	// column every row agrees about is width the parts that differ need.
	Product     string
	ProductName string

	Vulnerability string
	Severity      string
	// Summary is the first line of what the issue says about itself, for a
	// list where fifty rows otherwise read "CVE-2026-74280 · linux-image"
	// fifty times. Somebody scanning for the one they care about is reading
	// the words, and without them telling two rows apart cost a click each.
	Summary   string
	Component string
	Version   string
	// Upstream is what a fork was made from, where it is one. A version nobody
	// recognizes needs it to be explainable.
	Upstream string
	// Source is the package this binary was built from, where the two differ.
	// The same issue at two binaries of one source is two rows here and one
	// piece of work everywhere else — it is decided once, upgraded once and
	// assigned by one rule — and a reader with no way to see that is reading a
	// list a third of which is the same work said again.
	Source string
	// Ecosystem is the kind of package this is, as its identifier spells it.
	// Part of what tells one row from another: a name at a version is not
	// unique within a build, which can hold a source repository and the
	// package built from it under one name at one version.
	Ecosystem string
	// Namespace is the rest of what tells one row from another where the
	// ecosystem agrees: one package a producer described twice, once under a
	// distribution's namespace and once under its own.
	Namespace string
	FixState  FixState
	FixedIn   string
	// FixedPackage is the operating system package FixedIn is a version of,
	// where the fix to take is a newer version of the package that installed
	// the component; empty where FixedIn is the component's own.
	FixedPackage string
	// Fold is what the row is about: the source package at the version it was
	// built at, in the ecosystem and distribution it came from. It is what a
	// decision, an assignment and an upgrade all name.
	Fold string
	// Packages is how many binaries of the fold sit here, and Consumers how
	// many things pull them in. These are the numbers a reader is shown,
	// counted in the units they act in: deciding on this row decides about
	// every package and every consumer under it, and a row that hid its size
	// would invite a decision made about one being applied to sixty unseen.
	Packages  int
	Consumers int
	// Occurrences is the number of findings under it: the unit the bulk cap is
	// measured in and the unit the disposition register expands to, rather
	// than a number a reader is asked to reconcile with the two above.
	Occurrences int
	// Answered counts the occurrences the build or a supplier has already argued
	// about.
	Answered int
	// State is how far we have decided this group, in the same four words
	// the state filter takes and by the same definition: undecided when no
	// occurrence has a decision of any kind, waiting when a decision stands
	// proposed and nobody has agreed, agreed when every occurrence is answered
	// by a standing decision, lapsed when a decision here stopped applying and
	// nothing replaced it. Empty where none of the four holds — some occurrences
	// approved and the rest never decided, with nothing waiting or lapsed.
	State DecisionStanding
	// SentBack says a live decision at one of the occurrences is currently with
	// its author, which is the row the proposer is looking for in the list.
	SentBack bool
	// Undisclosed says nothing here has been announced, and DiscloseAt
	// when the embargo ends, so an undisclosed recorded flaw does not render
	// identically to any other row.
	Undisclosed bool
	DiscloseAt  *time.Time
	// PublicationUnknown says an occurrence a replaced inventory's check
	// recorded opens over the widest stretch, because OSV gave the issue no
	// date. Only on a list read on a day.
	PublicationUnknown bool
	// Labels are the words somebody put on this, as they were typed.
	Labels []string
	// OpenedAt is when the earliest of these occurrences opened here, which is
	// the age a deadline relates to. Not the year in the identifier: an
	// issue assigned in 2019 that first appeared in this product last week
	// has been somebody's problem for a week.
	OpenedAt time.Time
	// DueAt is the earliest deadline across these occurrences, and NoDeadline
	// says why there is none where there is none. Every reason is
	// deliberate, and a blank cell would mean any of them.
	DueAt      *time.Time
	NoDeadline NoDeadline
	// Urgency is how far up the list this belongs, and the two flags say
	// whether it is there because somebody is using it. Exploited is a feed's
	// word about the world; Incident is somebody here recording that this
	// product was attacked through it, which is the signal that outranks
	// everything.
	//
	// Both are carried rather than left to be inferred from the number: a
	// position nobody can explain is one people stop trusting and then work
	// around, and the number cannot tell the two apart in any case.
	Urgency   int64
	Exploited bool
	Incident  bool
	// LikelihoodPPM is the published estimate that this will be exploited, in
	// parts per million. Carried because it ranks *above* severity: without it
	// on the row, a medium sitting above a high looks like the list is
	// unsorted, when it is sorted by something the list never showed.
	LikelihoodPPM int
	// ScoreCenti is the number a severity order compares inside one band,
	// the recording product's own for a recorded flaw the issue holds no score
	// for. The order reads only the published score, so that one orders nothing.
	//
	// Scored says whether there is one at all, because the column is nullable
	// and zero is a real score. Published as a zero, an unscored finding sorted
	// with the genuinely 0.0-rated ones at the bottom of a spreadsheet and was
	// included by every filter asking for a score below anything.
	ScoreCenti int
	Scored     bool
	// ScoreVersion is the scheme the number is on. Two schemes are scorable
	// and their numbers are not comparable, so a list showing one without the
	// other invites a reader to compare them.
	ScoreVersion string
	// Owner and Parent are the two ends of the way down to this component:
	// the part of the product it belongs to, and what directly pulls it in
	// . Those two are what differ between sibling rows — the top says
	// which part of the product this is, the bottom is what a decision is
	// about — and the steps between them rarely distinguish anything, so
	// Middle counts them rather than naming them.
	//
	// A group covers every occurrence the component has, and those occurrences
	// can come down different ways. Chains says how many distinct ways
	// there are, so a row can say "one of 4" rather than presenting one
	// route as though it were the only one.
	//
	// All four are empty where the selection spans more than one build . A
	// chain belongs to one build's graph, and a group that sits in three
	// builds is reached three ways, so filling these from whichever build
	// the row happened to name would present one route as the answer — the
	// thing the paragraph above says not to do, one level up.
	Owner  string
	Parent string
	Middle int
	Chains int
	// Builds is how many builds in the selection hold this group, and Branch or tag
	// and Variant name one of them — not the only one. A screen needs
	// somewhere to link to and an action needs a build to name; what says
	// there are others is the count, so a screen can show that instead of
	// reading the named one as the whole answer. Both are empty where the
	// selection is a single build, since the row would only be repeating it.
	Builds      int
	BranchOrTag string
	Variant     string
	// BranchOrTagName and VariantName are the spellings shown, beside the names
	// above that a path addresses them by.
	BranchOrTagName, VariantName string
	// Matched says how the scanner reached this. One answer for the whole
	// group: every occurrence of it comes from the same line of a report. Empty
	// where the scanner said nothing.
	Matched Matched `bun:"matched"`
}

// DecisionStanding is how far a group, or one occurrence, has been decided: the
// word the findings list, the register and every row that reports one say.
type DecisionStanding string

const (
	// StandingUndecided is nothing standing: nobody decided, or every decision
	// was withdrawn.
	StandingUndecided DecisionStanding = "undecided"
	// StandingWaiting is a decision waiting for a second person.
	StandingWaiting DecisionStanding = "waiting"
	// StandingAgreed is every occurrence answered by a decision that stands.
	StandingAgreed DecisionStanding = "agreed"
	// StandingLapsed is a decision that stopped applying when the code moved,
	// with nothing standing in its place.
	StandingLapsed DecisionStanding = "lapsed"
)

// Unsettled reports whether a standing leaves work to do: anything but agreed.
func (s DecisionStanding) Unsettled() bool { return s != StandingAgreed }

// DecisionStandings is every standing, in the order the list offers them.
func DecisionStandings() []DecisionStanding {
	return []DecisionStanding{StandingUndecided, StandingWaiting, StandingAgreed, StandingLapsed}
}

// stateWord says how far a group has been decided, from the same counts the
// state filter uses. The order is the filter's: a group every occurrence of
// which is answered is agreed whatever else its history holds; one with a
// decision waiting is waiting; one where a decision lapsed and nothing stands
// is lapsed; one nobody ever decided about is undecided. Some occurrences
// approved and the rest never decided, with nothing waiting or lapsed, is none
// of the four, and says so by saying nothing.
func stateWord(occurrences, waiting, approved, lapsed int) DecisionStanding {
	switch {
	case occurrences > 0 && approved == occurrences:
		return StandingAgreed
	case waiting > 0:
		return StandingWaiting
	case lapsed > 0 && approved == 0:
		return StandingLapsed
	case waiting == 0 && approved == 0 && lapsed == 0:
		// Nothing stands, rather than nothing was ever said — the same
		// predicate the filter's own undecided uses. An occurrence whose only
		// decision was withdrawn has a decision row and nothing standing, and
		// the row and the filter answer it from one rule, which is why no count
		// of decisions-of-any-kind is read here or taken from the statement.
		return StandingUndecided
	default:
		return ""
	}
}

// worstBand is the highest severity among a set of counts, or empty where
// nothing was rated.
//
// Named rather than derived on the screen because two screens deriving it is
// two places for "worst" to come to mean different things — and because the
// order of these words is a fact about the domain, not a display choice.
func worstBand(counts map[string]int) string {
	for _, band := range Bands() {
		if counts[band] > 0 {
			return band
		}
	}
	return ""
}

// inScope authorizes a selection and resolves it to the builds it covers.
//
// The three things every list over findings needs before it can read one:
// which product it is narrowing inside, what the reader may see there, and
// which builds the selection holds. Done once because two lists resolving them
// slightly differently would answer slightly different questions side by side.
func (s *Store) inScope(ctx context.Context, subject access.Subject, scope Scope,
	filter *Filter) (int64, []access.Visibility, []int64, error) {

	if scope.ProductID == nil {
		// Every list here correlates a decision by product and an occurrence
		// identity carries none, so a selection without one would reach
		// decisions made in every product in the deployment.
		return 0, nil, nil, refusal.Errorf("read findings: the selection names no product")
	}
	productID := *scope.ProductID
	visible, err := access.Readable(subject, productID)
	if err != nil {
		return 0, nil, nil, err
	}
	buildIDs, err := s.buildsWorking(ctx, scope, filter.Workable)
	if err != nil {
		return 0, nil, nil, err
	}
	// Set here rather than trusted from the caller, for the reason above.
	filter.ProductID = productID
	// And the line's, which is the same identifier for the same reason: the
	// word a line states and the rating it compares against are both this
	// product's decisions, and a caller free to state either would be choosing
	// whose rating its findings are judged by.
	filter.MinimumSeverity.ProductID = productID
	// The person "mine" means, from the subject rather than from the request,
	// and their teams with them: the column holds a party.
	filter.HeldBy = subject.Mine()
	filter.reader = subject
	// The store's clock, so the deadline filters compare against the same
	// moment everything else here does — and so a frozen clock reaches them,
	// which is what makes the overdue filter testable.
	filter.now = s.now
	// The number of builds the selection holds, which is what "differs between
	// builds" is measured against. The filter cannot see it. The builds
	// themselves, the variant named and what the reader may see, for the
	// comparison across variants, which reaches builds outside the selection.
	filter.Builds = len(buildIDs)
	filter.BuildIDs = buildIDs
	filter.VariantID = scope.VariantID
	filter.Visible = visible
	// A subtree is a walk over one build's edges, so it is answerable only
	// where the selection is one build. Asked across several it is refused
	// rather than answered from whichever build sorted first — which is what
	// leaving the identifier at zero would have done, silently and emptily.
	switch {
	case len(buildIDs) == 1:
		filter.BuildID = buildIDs[0]
		if len(filter.Beneath) > 0 {
			replaced, err := graph.Replaced(ctx, s.db, filter.BuildID)
			if err != nil {
				return 0, nil, nil, err
			}
			under, err := graph.ReplacedWithin(ctx, s.db, filter.BuildID, filter.Beneath, replaced)
			if err != nil {
				return 0, nil, nil, err
			}
			fromRoot, err := graph.RootAmong(ctx, s.db, filter.BuildID, filter.Beneath)
			if err != nil {
				return 0, nil, nil, err
			}
			filter.belowRoot = !fromRoot
			// Over the rows the read lists: open now, or on the day asked.
			held, heldArgs := openOn("f", filter.OpenOn)
			if filter.replaced, err = holding(ctx, s.db, filter.BuildID, under,
				held, heldArgs...); err != nil {
				return 0, nil, nil, err
			}
		}
	case len(filter.Beneath) > 0:
		return 0, nil, nil, refusal.Errorf("read findings beneath a component: a subtree is a walk"+
			" over one build's edges, and %d builds are in scope", len(buildIDs))
	}
	return productID, visible, buildIDs, nil
}

// holding is the components of ids holding a finding in the build that where
// keeps, as "f".
//
// A replaced component holds the history of every scan that reached it, and
// a read names it only where it holds a row the read can keep. Named beside a
// walk, MariaDB 11.4 reads such a component's findings on the index of the
// component alone, every closed row with it: 374 ms for the list beneath a
// kernel a year of rescans replaced, against 17 ms naming only the components
// holding an open row (`design-docs/analytics-measurements.md` § Trend beneath
// a replaced version). Asked with the components as values, each engine answers
// from the index the build, the component and the closing lead.
func holding(ctx context.Context, db bun.IDB, buildID int64, ids []int64, where string,
	args ...any) ([]int64, error) {

	if len(ids) == 0 {
		return nil, nil
	}
	var out []int64
	if err := db.NewSelect().TableExpr(`"finding" AS "f"`).
		ColumnExpr(`DISTINCT "f"."component_id"`).
		Where(`"f"."build_id" = ?`, buildID).
		Where(`"f"."component_id" IN (?)`, bun.List(ids)).
		Where(where, args...).
		OrderExpr(`"f"."component_id"`).
		Scan(ctx, &out); err != nil {
		return nil, fmt.Errorf("read which replaced components of build %d hold a finding: %w", buildID, err)
	}
	return out, nil
}

// Groups returns what is open in a selection, as the things somebody decides
// about rather than as one row per occurrence.
//
// The selection is not always one build. With the branch or the variant left at
// "all" the page answers for every build under the product: a row is one issue
// at one component still, and its occurrences are counted across every build
// the group is in. What a row cannot carry there is the way down, because a
// chain belongs to one build's graph — so those columns are filled only where
// the selection is a single build, and across several the row names one of them
// and says how many hold it instead. Naming one as though it were the answer is
// the thing being avoided.
func (s *Store) Groups(ctx context.Context, subject access.Subject, scope Scope, limit, offset int,
	filter Filter) ([]Group, int, error) {
	productID, visible, buildIDs, err := s.inScope(ctx, subject, scope, &filter)
	if err != nil {
		return nil, 0, err
	}
	if len(buildIDs) == 0 {
		return nil, 0, nil
	}
	if err := s.prepare(ctx, &filter, []int64{productID}, false); err != nil {
		return nil, 0, err
	}

	limit = database.AList.Of(limit)

	// The page in two statements: which groups, then what is known about
	// them.
	//
	// The first groups every open finding in the build by issue and component
	// and keeps the fifty most urgent. It reads four columns, all of them in
	// finding's covering index, so however large the build is this is one
	// walk of one index with nothing looked up. Everything else the row shows
	// — likelihood and score, how far it has been decided, how many ways
	// down there are, the fix — is read in a second statement over the fifty
	// groups on the page. Asked in one statement, the five correlated
	// decision lookups per row would run against every one of a build's
	// 240,945 open rows to produce fifty answers.
	heads, total, err := s.heads(ctx, buildIDs, visible, limit, offset, filter)
	if err != nil {
		return nil, 0, err
	}

	known, err := s.decorate(ctx, buildIDs, productID, visible, heads, filter)
	if err != nil {
		return nil, 0, err
	}
	rows := make([]decorated, 0, len(heads))
	for _, head := range heads {
		row := known[groupKey{head.VulnerabilityID, head.Fold}]
		row.groupHead = head
		rows = append(rows, row)
	}

	// Named in two more queries rather than two per row. A page of fifty was
	// a hundred and one round trips, every one of them a primary-key lookup —
	// and this is the screen somebody opens first, against the largest product
	// they have.
	//
	// The failures are reported rather than skipped. Ignored, a database in
	// trouble produces a findings list with blank component names in it: a
	// page that looks like data and is not.
	issues := make([]int64, 0, len(rows))
	components := make([]int64, 0, len(rows))
	for _, row := range rows {
		issues = append(issues, row.VulnerabilityID)
		components = append(components, row.ComponentID)
		// The consumer too, so a row whose way down could not be walked can
		// still name what pulls it in.
		if row.ConsumerID != nil {
			components = append(components, *row.ConsumerID)
		}
	}
	named, err := issuesNamed(ctx, s.db, subject, issues)
	if err != nil {
		return nil, 0, err
	}
	// This product's own ratings, where it rates them anything. One
	// statement for the page, like the two lookups above: the rating belongs
	// to the product and the page is inside one, so the pair is known here.
	rated, err := RatingsIn(ctx, s.db, []int64{productID}, issues)
	if err != nil {
		return nil, 0, err
	}
	// Each row is named as the build it links to stated it.
	pageBuilds := make([]int64, 0, len(rows))
	for _, row := range rows {
		pageBuilds = append(pageBuilds, row.BuildID)
	}
	shipped, err := componentsNamed(ctx, s.db, components, pageBuilds)
	if err != nil {
		return nil, 0, err
	}

	// Both ends of the way down to each row, in one pass over the page rather
	// than a walk per row. A row whose occurrences are pulled in directly by the
	// build is asked about by the component itself, which lands on the same
	// answer with one step in it.
	oneBuild := len(buildIDs) == 1
	var chains map[int64][]graph.Step
	var where map[int64]build
	if oneBuild {
		wanted := make([]int64, 0, len(rows))
		for _, row := range rows {
			if row.ConsumerID != nil {
				wanted = append(wanted, *row.ConsumerID)
			} else {
				wanted = append(wanted, row.ComponentID)
			}
		}
		if chains, err = graph.NewStore(s.db).Chains(ctx, subject, buildIDs[0], wanted); err != nil {
			return nil, 0, err
		}
	} else {
		// Across builds a row names one of them, so that a screen has
		// somewhere to link to and an action has a build to name. Read for the
		// page's builds in one statement rather than per row.
		at := make([]int64, 0, len(rows))
		for _, row := range rows {
			at = append(at, row.BuildID)
		}
		if where, err = buildsNamed(ctx, s.db, at); err != nil {
			return nil, 0, err
		}
	}

	// The words somebody put on the page's rows, read in one statement
	// rather than per row: a label is worth showing where the filter that
	// finds it lives, and a query per row is fifty queries for a page.
	marks, err := s.labelsFor(ctx, filter.ProductID, rows, visible)
	if err != nil {
		return nil, 0, err
	}

	groups := make([]Group, 0, len(rows))
	for _, row := range rows {
		group := groupFrom(row, named, rated, shipped, filter.MinimumSeverity)
		group.Labels = marks[markKey{row.VulnerabilityID, row.Fold}]
		if oneBuild {
			// The number of distinct ways down: the consumers this
			// component has here, plus one for the build pulling it in
			// directly.
			group.Chains = row.Consumers
			if row.Direct > 0 {
				group.Chains++
			}
			down := chains[row.ComponentID]
			if row.ConsumerID != nil {
				down = chains[*row.ConsumerID]
			}
			group.Owner, group.Parent, group.Middle = Ends(down)
			// A way down that could not be walked is not the same as nothing
			// pulling this in, and the row said the second when it meant the
			// first. The finding records its consumer whatever the graph did,
			// so name it: what is unknown is the route up to the build, not
			// what sits directly above.
			//
			// It happens where every way up runs past the bound, and the
			// honest answer is the half we hold rather than none of it.
			if group.Owner == "" && group.Parent == "" && row.ConsumerID != nil {
				if consumer, held := shipped.at(*row.ConsumerID, row.BuildID); held {
					group.Parent = consumer.Name
				}
			}
		} else if at, held := where[row.BuildID]; held {
			group.Builds = row.Builds
			// The way down is left empty rather than filled from this one
			// build: the group sits in every build the count names, and each
			// of them reaches it its own way.
			group.BranchOrTag, group.Variant = at.BranchOrTag, at.Variant
			group.BranchOrTagName, group.VariantName = at.BranchOrTagName, at.VariantName
		}
		groups = append(groups, group)
	}
	return groups, total, nil
}

// groupFrom is the row a person reads, from what the page read about it.
//
// The part both lists share, so the severity a row reads is the rating in
// force on each: an issue reassessed here reads the same way on both lists,
// which is the whole point of reassessing it.
//
// Each list's own additions are what differ between them: the way down, for a
// list of one build; the product and the build to link to, for a list that
// spans them. The rating a row reads is the line's product's, because the two
// are one product's: the word the line states and the word it is compared
// against are both decisions that team made.
func groupFrom(row decorated, named map[int64]Vulnerability, rated map[RatedKey]string,
	shipped namedComponents, floor MinimumSeverity) Group {

	group := Group{
		Fold: row.Fold, Packages: row.Packages, Consumers: row.pullers(),
		Occurrences: row.Occurrences, Answered: row.Answered,
		Urgency: row.Urgency, Exploited: row.Exploited == 1,
		Incident:      row.Incident == 1,
		LikelihoodPPM: row.LikelihoodPPM, ScoreCenti: row.ScoreCenti,
		Scored:       row.Scored == 1,
		ScoreVersion: row.ScoreVersion,
		FixState:     agreedFixState(row.FixStateLeast, row.FixStateMost),
		FixedIn:      agreedFixedIn(row.FixStateLeast, row.FixStateMost, row.FixedIn),
		FixedPackage: agreedFixedIn(row.FixStateLeast, row.FixStateMost, row.FixedPackage),
		Matched:      Matched(row.Matched),
		State:        stateWord(row.Occurrences, row.Waiting, row.Approved, row.Lapsed),
		SentBack:     row.SentBack > 0,
		OpenedAt:     row.OpenedAt, DueAt: row.DueAt,
		Undisclosed:        row.Undisclosed,
		DiscloseAt:         row.DiscloseAt,
		PublicationUnknown: row.PublicationUnknown > 0,
	}
	if issue, held := named[row.VulnerabilityID]; held {
		issue = issue.RatedIn(rated[RatedKey{floor.ProductID, row.VulnerabilityID}])
		group.Vulnerability, group.Severity = issue.Identifier, issue.InForce()
		// The one line of the issue's own words the row shows. Two lists of
		// the same rows, one of which says what the issue is: fifty rows
		// otherwise read "CVE-2026-74280 · linux-image" fifty times.
		group.Summary = firstLineOf(issue.Description)
	}
	if component, held := shipped.at(row.ComponentID, row.BuildID); held {
		group.Component, group.Version = component.Name, component.Version
		group.Ecosystem = graph.EcosystemOf(component.Purl)
		group.Namespace = graph.NamespaceOf(component.Purl)
		if component.UpstreamVersion != "" {
			group.Upstream = component.UpstreamName + " " + component.UpstreamVersion
		}
		// The source package it was built from, where that is not the name
		// itself. Two rows that are one bump say so on both lists.
		if component.UpstreamName != "" && component.UpstreamName != component.Name {
			group.Source = component.UpstreamName
		}
	}
	// The reason there is no deadline, stated rather than left as a blank
	// cell. The reasons are asked narrowest first and the last is what is
	// left: the line is a statement about this issue's rating, upstream having
	// nothing to take is one about this finding, and anything else without a
	// deadline is in a release nothing is going to be fixed in.
	//
	// The line itself belongs to the caller: per product it is the
	// product's own, and across products it is the deployment's, because one
	// word chosen for a page that spans them would answer for none of them.
	if group.DueAt == nil {
		switch {
		case row.Recorded > 0 && group.Severity == "":
			group.NoDeadline = NotRated
		case !floor.Admits(group.Exploited || group.Incident, group.Severity):
			group.NoDeadline = BelowMinimumSeverity
		// Asked of every occurrence rather than of the word they agree on. A
		// group whose occurrences disagree reports "mixed", which is not a
		// state upstream is ever in — and reading it as one tells a reader
		// that a supported release is past its end of life, on the ordinary
		// shape where a scanner says one thing in one build and another in
		// the next.
		case row.ClosableAny == 0 && (row.UnscheduledAny == 0 || (!group.Exploited && !group.Incident)):
			group.NoDeadline = NothingToTake
		default:
			group.NoDeadline = OutOfSupport
		}
	}
	return group
}

// build names one of the builds a group sits in, for a row that spans several.
type build struct {
	ID              int64  `bun:"id"`
	BranchOrTag     string `bun:"branch_or_tag"`
	BranchOrTagName string `bun:"branch_or_tag_name"`
	Variant         string `bun:"variant"`
	VariantName     string `bun:"variant_name"`
}

// buildsNamed names the builds a page's rows point at.
//
// One statement for the page rather than one per row. Each name is the one a
// path addresses the build by, with the spelling somebody declared beside it.
func buildsNamed(ctx context.Context, db bun.IDB, ids []int64) (map[int64]build, error) {
	named := make(map[int64]build, len(ids))
	if len(ids) == 0 {
		return named, nil
	}
	var rows []build
	if err := db.NewSelect().
		TableExpr(`"build" AS "b"`).
		Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
		Join(`JOIN "variant" AS "va" ON "va"."id" = "b"."variant_id"`).
		ColumnExpr(`"b"."id" AS "id"`).
		ColumnExpr(`"st"."name" AS "branch_or_tag"`).
		ColumnExpr(catalog.ShownExpr("st")+` AS "branch_or_tag_name"`).
		ColumnExpr(`"va"."name" AS "variant"`).
		ColumnExpr(catalog.ShownExpr("va")+` AS "variant_name"`).
		Where(`"b"."id" IN (?)`, bun.List(ids)).
		Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("name the builds a page sits in: %w", err)
	}
	for _, row := range rows {
		named[row.ID] = row
	}
	return named, nil
}

// groupHead is one group of the findings list as the covering index knows it:
// which issue in which component, at how many occurrences, and the worst urgency
// among them. Everything the list is filtered, ordered and paged by.
type groupHead struct {
	VulnerabilityID int64 `bun:"vulnerability_id"`
	// Fold is what the row is about: the source package at the version it was
	// built at. Two binaries of one source are one row, because they are one
	// thing to decide about, one thing to upgrade and one rule to route.
	Fold string `bun:"fold"`
	// ComponentID is a representative of the fold — the lowest identifier —
	// so that everything read per row has a component to hang off. Which one
	// it is decides nothing a reader sees.
	ComponentID int64 `bun:"component_id"`
	// Occurrences is the number of findings under the row: the unit the cap is
	// measured in and the unit the disposition register expands to.
	//
	// The packages and the consumers — the numbers a reader is
	// shown — are counted in the second statement rather than here, over the
	// page's groups alone rather than over every group the filter admits.
	Occurrences int   `bun:"places"`
	Urgency     int64 `bun:"urgency"`
	// The two exploitation signals, each read from its own flag. The urgency
	// cannot tell them apart — both lift it into a band above everything
	// else — and a list that showed one where the other holds would be the
	// confusion the two columns exist to prevent.
	Exploited int `bun:"exploited"`
	Incident  int `bun:"incident"`
	// Total is how many groups the filter admits, the same on every row.
	Total int `bun:"total"`
}

// NoDeadline is why a finding carries no deadline.
//
// Every reason is deliberate — a deadline is worked out at ingest for
// everything else — so an empty cell would mean several intended things at
// once, on the one screen whose purpose is noticing what is running out.
//
// Narrowest first, where more than one holds. The most useful sentence is
// the one about this finding rather than about its release, and a reader who
// is told the release is retired learns nothing they could act on if the real
// answer is that the rating puts it below the line.
type NoDeadline string

const (
	// BelowMinimumSeverity is a finding its product does not consider worth
	// triaging . Still recorded, still counted, and off the clock.
	BelowMinimumSeverity NoDeadline = "below-minimum-severity"
	// NothingToTake is a finding upstream has released no fix for, or has
	// scheduled none for on an issue nobody is using. There is no version that
	// would close it, so a deadline on it is unmeetable by construction — the
	// same statement the two either side of it make, from a third direction.
	// No fix scheduled on an exploited issue carries a deadline (Clocked).
	NothingToTake NoDeadline = "nothing-to-take"
	// OutOfSupport is a finding in a release that is past its end of life
	// . Nothing is going to be fixed there, so nothing is late.
	OutOfSupport NoDeadline = "out-of-support"
	// NotRated is a flaw recorded here that nobody has given a severity. Its
	// clock starts when somebody does (REQ-33). The narrowest of the four,
	// being about what this finding lacks rather than about anything around
	// it.
	NotRated NoDeadline = "not-rated"
)

// NoDeadlines is every reason a finding carries no deadline, narrowest first.
func NoDeadlines() []NoDeadline {
	return []NoDeadline{NotRated, BelowMinimumSeverity, NothingToTake, OutOfSupport}
}

// groupKey names one group of the list.
type groupKey struct {
	vulnerabilityID int64
	fold            string
}

// pullers is how many things pull this fold's packages in here.
//
// The distinct consumers, plus the build itself where anything is pulled in
// directly: a null consumer is the product, which is one thing however many
// packages hang off it, and COUNT(DISTINCT) passes over nulls.
func (d decorated) pullers() int {
	return pullersOf(d.Consumers, d.Direct)
}

// decorated is a group of the list with what the page shows about it read in.
type decorated struct {
	groupHead
	Answered      int        `bun:"answered"`
	OpenedAt      time.Time  `bun:"opened_at"`
	DueAt         *time.Time `bun:"due_at"`
	Undisclosed   bool       `bun:"undisclosed"`
	DiscloseAt    *time.Time `bun:"disclose_at"`
	LikelihoodPPM int        `bun:"likelihood_ppm"`
	ScoreCenti    int        `bun:"score_centi"`
	Scored        int        `bun:"scored"`
	ScoreVersion  string     `bun:"score_version"`
	FixStateLeast string     `bun:"fix_state_least"`
	// Recorded is how many of the occurrences are a flaw recorded here rather
	// than scanned, which is the one kind a missing severity leaves off the
	// clock.
	Recorded     int    `bun:"recorded"`
	FixStateMost string `bun:"fix_state_most"`
	// ClosableAny and UnscheduledAny say whether any occurrence is in a state
	// with a clock, and any in the state exploitation puts back on it.
	ClosableAny    int    `bun:"closable_any"`
	UnscheduledAny int    `bun:"unscheduled_any"`
	FixedIn        string `bun:"fixed_in"`
	FixedPackage   string `bun:"fixed_package"`
	Matched        string `bun:"matched"`
	ConsumerID     *int64 `bun:"consumer_id"`
	Consumers      int    `bun:"consumers"`
	Direct         int    `bun:"direct"`
	// Packages is how many binaries of the fold sit here and ConsumerOccurrences
	// how many things pull them in — the two numbers a reader is shown.
	Packages            int   `bun:"packages"`
	ConsumerOccurrences int   `bun:"consumer_places"`
	Builds              int   `bun:"builds"`
	BuildID             int64 `bun:"build_id"`
	Waiting             int   `bun:"waiting_here"`
	Approved            int   `bun:"approved_here"`
	Lapsed              int   `bun:"lapsed_here"`
	SentBack            int   `bun:"sent_back_here"`
	// PublicationUnknown is how many occurrences open over the widest
	// stretch because no date was known for the issue.
	PublicationUnknown int `bun:"publication_unknown"`
}

// groupDecorations adds what a list row shows about a group to a query over
// finding AS "f", joined to the issue as "v", the component as "c" and its
// consumer as "uc", and grouped by issue and fold. Every list reading groups
// adds them through here, so a row answers alike on each.
func groupDecorations(q *bun.SelectQuery) *bun.SelectQuery {
	return q.
		ColumnExpr(`MIN("f"."component_id") AS "component_id"`).
		ColumnExpr(`MAX(COALESCE("v"."likelihood_ppm", 0)) AS "likelihood_ppm"`).
		ColumnExpr(`MAX(COALESCE(`+ScoreHere+`, 0)) AS "score_centi"`).
		// Any of the issues folded here carrying a score at all.
		// Written as a number rather than as a boolean, because the four
		// engines do not agree about what a boolean out of an aggregate is.
		ColumnExpr(`MAX(CASE WHEN `+ScoreHere+` IS NULL THEN 0 ELSE 1 END) AS "scored"`).
		// The scheme that score is on. A group is one issue, so every row it
		// folds carries the same one and the aggregate is that value.
		ColumnExpr(`MAX(COALESCE(`+ScoreVersionHere+`, '')) AS "score_version"`).
		ColumnExpr(`SUM(CASE WHEN `+NotArguedAway+` THEN 0 ELSE 1 END) AS "answered"`).
		// The earliest opening among these occurrences, and the earliest deadline
		// any of them carries. The age a deadline relates to is this one, not
		// the year in the identifier.
		ColumnExpr(`MIN("f"."opened_at") AS "opened_at"`).
		ColumnExpr(openDue+` AS "due_at"`).
		// Anything here undisclosed, and the earliest embargo
		// ends. One undisclosed occurrence among fifty makes the group
		// undisclosed, which is what it is for anybody deciding what may be
		// said about it.
		//
		// Counted rather than aggregated over the word. "private" does not
		// sort after "public", so a maximum of the word answers "public" for
		// a mixed group. The four engines do not agree on a boolean aggregate
		// either, and counting is the same question asked portably.
		ColumnExpr(access.AnyPrivateAs(access.FindingVisibility(), "undisclosed")).
		ColumnExpr(`MIN("f"."disclose_at") AS "disclose_at"`).
		// Both ends of what the occurrences say, because a group whose
		// occurrences disagree is what FixMixed is for and a minimum alone
		// cannot say it: the filter selected exactly that set and every row
		// came back claiming one definite state, with a version taken from
		// whichever of the disagreeing rows sorted first.
		ColumnExpr(`MIN("f"."fix_state") AS "fix_state_least"`).
		// Whether any occurrence is in a state with a clock, and any in the
		// one state exploitation puts back on it (Clocked), so a reason for
		// no deadline is asked of every occurrence rather than of the ends
		// of an order the words happen to sort in.
		ColumnExpr(`MAX(CASE WHEN "f"."fix_state" IN (?) THEN 0 ELSE 1 END) AS "closable_any"`,
			bun.List(noVersionToTake)).
		ColumnExpr(`MAX(CASE WHEN "f"."fix_state" = ? THEN 1 ELSE 0 END) AS "unscheduled_any"`, Unscheduled).
		ColumnExpr(`SUM(CASE WHEN "f"."kind" = ? THEN 1 ELSE 0 END) AS "recorded"`, Entered).
		ColumnExpr(`MAX("f"."fix_state") AS "fix_state_most"`).
		ColumnExpr(`MIN("f"."fixed_in") AS "fixed_in"`).
		// The package that version is of, where it is one: every occurrence
		// of an issue at a component judged through a package names the
		// package installing it.
		ColumnExpr(`MIN(COALESCE("f"."fixed_package", '')) AS "fixed_package"`).
		// Any of them: a group is an issue at a component, every occurrence of it
		// comes from one line of a scanner's report, and the applier writes
		// that line to all of them.
		ColumnExpr(`MIN(COALESCE("f"."matched", '')) AS "matched"`).
		// One of the ways down, and how many there are. MIN passes over the
		// occurrences the build pulls in directly, whose consumer is null, so
		// those are counted separately rather than being read as "no route at
		// all".
		ColumnExpr(`MIN("f"."consumer_id") AS "consumer_id"`).
		ColumnExpr(`COUNT(DISTINCT "f"."consumer_id") AS "consumers"`).
		// The other number a reader is shown, counted here rather than beside
		// the window function that pages the list — see groupHead. The
		// consumers are already counted just above, and a distinct count of
		// occurrence identities would not do: an occurrence is a package under
		// a consumer, so across a fold of three packages that is the occurrence
		// count with a different word on it.
		ColumnExpr(`COUNT(DISTINCT "f"."component_id") AS "packages"`).
		ColumnExpr(`SUM(CASE WHEN "f"."consumer_id" IS NULL THEN 1 ELSE 0 END) AS "direct"`).
		// The number of builds in the selection holding this group, and one of
		// them to name. Both are one where the selection is a single build,
		// which is why the row says nothing about either there.
		ColumnExpr(`COUNT(DISTINCT "f"."build_id") AS "builds"`).
		ColumnExpr(`MIN("f"."build_id") AS "build_id"`)
}

// heads reads one page of the findings list's groups, most urgent first, from
// finding's covering index and nothing else, and how many groups there are.
//
// The total rides on the page. It is counted through the same filter as the
// page — a total that ignores the narrowing is worse than no total: it reports
// how much there is to decide about, which is the figure people quote, while
// the list beside it shows something else. The page is read through paged,
// whose window count is the number of groups the HAVING clauses admit, before
// the limit. Where the page comes back empty — an offset past the end — there
// is no row to carry it and it is counted separately.
func (s *Store) heads(ctx context.Context, buildIDs []int64, visible []access.Visibility,
	limit, offset int, filter Filter) ([]groupHead, int, error) {

	var heads []groupHead
	key, sorted := pagedOrder(filter, "vulnerability_id", "fold")
	grouped := s.foldGroups(buildIDs, visible, filter).
		ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(FoldedOn + ` AS "fold"`).
		ColumnExpr(`MIN("f"."component_id") AS "component_id"`).
		ColumnExpr(overParts.occurrences() + ` AS "places"`).
		// The most urgent occurrence this issue has. A group is one decision
		// about one issue at one fold, so what should decide where that
		// decision appears is the worst of what it covers.
		ColumnExpr(overParts.peak() + ` AS "urgency"`).
		ColumnExpr(overParts.exploited() + ` AS "exploited"`).
		ColumnExpr(overParts.incident() + ` AS "incident"`)
	if key != "" {
		grouped = grouped.ColumnExpr(key + ` AS "sort_key"`)
	}
	// The issue and this product's rating of it are joined only where the
	// order needs them, and after the grouping: one row per issue and
	// component, rather than a lookup behind every open occurrence in the
	// selection for a sort almost nobody asks for.
	if by, known := order[filter.SortBy]; known && by.issue {
		grouped = grouped.Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`).
			Join(rating.Here, filter.ProductID)
	}
	page := paged(s.db, grouped, "vulnerability_id", "fold", "component_id", "places",
		"urgency", "exploited", "incident").
		// Ordered by urgency unless somebody asked otherwise. Urgency
		// rather than how widespread something is: sorting by occurrence
		// count puts whatever ships in the most occurrences at the top,
		// which on a real image is the kernel — everywhere, and not
		// therefore the thing to look at first. What somebody with an
		// hour needs at the top is what is being exploited.
		OrderExpr(sorted).
		Limit(int64(limit)).Offset(int64(offset))
	if err := page.Scan(ctx, &heads); err != nil {
		return nil, 0, fmt.Errorf("read what is open: %w", err)
	}
	if len(heads) > 0 {
		return heads, heads[0].Total, nil
	}
	// Grouped the way the page groups, which is by the fold rather than by
	// the component. Two binaries of one source are one row on a page, so
	// counting them as two here changes the figure above the list depending
	// on which page is being looked at — and this is the one somebody quotes,
	// because it is what a deep link or the last page shows.
	total, err := s.countGroups(ctx, s.foldGroups(buildIDs, visible, filter))
	if err != nil {
		return nil, 0, fmt.Errorf("count what is open: %w", err)
	}
	return heads, total, nil
}

// foldGroups is the statement every reading of the findings list's groups
// starts from: open findings in these builds that the reader may see, narrowed
// by the filter and grouped one issue at one fold, in the two-level form (see
// twolevel.go). The page, its count and the hidden count each add their
// columns to this, so a condition added here reaches all of them.
//
// The fold is the unit a person acts in: two binaries of one source package
// are one row, because upgrading them is one act, deciding about them is one
// decision and assigning them is one rule.
func (s *Store) foldGroups(buildIDs []int64, visible []access.Visibility, filter Filter) *bun.SelectQuery {
	return filter.folded(s.db, rowsOn(s.db, buildIDs, visible, filter.OpenOn), issueAndComponent).
		GroupExpr(GroupedOn)
}

// countGroups counts the groups a grouped statement produces.
func (s *Store) countGroups(ctx context.Context, grouped *bun.SelectQuery) (int, error) {
	n, err := s.db.NewSelect().
		TableExpr(`(?) AS "grouped"`, grouped.ColumnExpr(`"f"."vulnerability_id"`)).
		Count(ctx)
	return int(n), err
}

// paged reads a grouped statement as a page, each row carrying as "total"
// the number of rows the grouping produces after its HAVING clauses and
// before the caller's limit. columns are the grouped statement's own column
// names, read through the derived table; the caller orders, limits and
// offsets the result over those names.
//
// The window count sits in the statement over the grouping rather than in the
// grouping itself. MariaDB evaluates a HAVING clause wrongly in a grouped
// statement over a join that also carries a window function and a
// COUNT(DISTINCT): it drops groups the clause admits and keeps groups it
// refuses, with no error (design-docs/database-queries.md § Silently wrong query shapes).
// The findings filter decides what the HAVING holds, so a page it narrows is
// never read with the window beside it.
func paged(db bun.IDB, grouped *bun.SelectQuery, columns ...string) *bun.SelectQuery {
	q := db.NewSelect().TableExpr(`(?) AS "paged"`, grouped)
	for _, name := range columns {
		q = q.ColumnExpr(`"paged"."` + name + `"`)
	}
	return q.ColumnExpr(`COUNT(*) OVER () AS "total"`)
}

// rowsOn is open findings in these builds that the reader may see, read as
// "f" and not yet grouped: open now, or at any moment of a day where one is
// given, closed since or not.
func rowsOn(db bun.IDB, buildIDs []int64, visible []access.Visibility, on *time.Time) *bun.SelectQuery {
	kinds, args := kind.Triage.Where(`"f"."kind"`)
	held, heldArgs := openOn("f", on)
	return db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Where(`"f"."build_id" IN (?)`, bun.List(buildIDs)).
		Where(held, heldArgs...).
		Where(`"f"."visibility" IN (?)`, bun.List(visible)).
		Where(kinds, args...)
}

// openGroups is open findings in these builds that the reader may see, grouped
// one issue at one fold in one level, for an act over every row the list holds
// and for the groups another view keeps (see Filter.asListed). The page and its
// count read the same groups through foldGroups.
//
// The fold is the unit a person acts in: two binaries of one source package
// are one row, because upgrading them is one act, deciding about them is one
// decision and assigning them is one rule.
func openGroups(db bun.IDB, buildIDs []int64, visible []access.Visibility, on *time.Time) *bun.SelectQuery {
	return rowsOn(db, buildIDs, visible, on).
		Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
		GroupExpr(GroupedOn)
}

// decorate reads what the page shows about each of its groups, in one
// statement over the groups named and no other.
//
// Narrowed by the same conditions on an occurrence as the groups were chosen by
// (see Filter.ofPage), so every number here is over exactly the occurrences the
// group was counted over: a list narrowed to what sits inside one container
// reports how many of *those* occurrences are answered, not how many
// occurrences there are anywhere.
func (s *Store) decorate(ctx context.Context, buildIDs []int64, productID int64,
	visible []access.Visibility, heads []groupHead, filter Filter) (map[groupKey]decorated, error) {

	known := make(map[groupKey]decorated, len(heads))
	if len(heads) == 0 {
		return known, nil
	}
	issues := make([]int64, 0, len(heads))
	folds := make([]string, 0, len(heads))
	for _, head := range heads {
		issues = append(issues, head.VulnerabilityID)
		folds = append(folds, head.Fold)
	}

	// rows is how far each group has been decided, counted the way the
	// state filter counts it, so the row and the filter cannot disagree.
	// Four correlated counts over our decision occurrences in this product at
	// each occurrence and at the versions the occurrence holds, plus whether
	// any live decision is with its author.
	kinds, kindArgs := kind.Triage.Where(`"f"."kind"`)
	var rows []decorated
	q := s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		// Joined for the likelihood and the score. Likelihood ranks above
		// severity, so a list that orders by it and does not show it looks
		// unsorted.
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`).
		// And for the versions a decision is keyed on. Two primary-key
		// lookups per occurrence on the page, so the correlated counts can ask
		// whether a decision is about the versions shipping here rather than
		// about the occurrence at whatever versions it once held.
		Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
		Join(`LEFT JOIN "component" AS "uc" ON "uc"."id" = "f"."consumer_id"`).
		ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(FoldedOn + ` AS "fold"`)
	q = groupDecorations(q)
	// The decision state of each group, counted the way the state filter
	// counts it, so the row and the filter cannot disagree. One spelling of
	// each state, in decided.go.
	if filter.OpenOn != nil {
		// Only on a day: a row open now was never a check's match.
		q = q.ColumnExpr(`SUM(CASE WHEN ` + PublicationUnknown("f") + ` THEN 1 ELSE 0 END) AS "publication_unknown"`)
	}
	held, heldArgs := openOn("f", filter.OpenOn)
	q = decisionCounts(q, "?", []any{productID},
		decisionWaiting, decisionApproved, decisionLapsed, decisionSentBack).
		Where(`"f"."build_id" IN (?)`, bun.List(buildIDs)).
		Where(held, heldArgs...).
		Where(`"f"."visibility" IN (?)`, bun.List(visible)).
		Where(kinds, kindArgs...).
		// The page's issues and the page's folds, as two lists. That admits an
		// issue from one row at the fold of another, and those groups are read
		// and dropped; what it buys is the index. As fifty
		// `(issue = ? AND fold = ?)` pairs joined by OR, SQLite walked every
		// open row in the build against the fifty — 150 ms, half the page —
		// where two lists are fifty index seeks, 2 ms. A page is mostly one
		// package's issues, so the extra groups are few, and each is one seek
		// too.
		Where(`"f"."vulnerability_id" IN (?)`, bun.List(issues)).
		Where(FoldedOn+" IN (?)", bun.List(folds)).
		GroupExpr(GroupedOn)
	if err := filter.ofPage(q).Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("read about what is open: %w", err)
	}
	for _, row := range rows {
		known[groupKey{row.VulnerabilityID, row.Fold}] = row
	}
	return known, nil
}

// Ends returns the two ends of a way down and how many steps sit between
// them: the part of the product a component belongs to, and what directly
// pulls it in.
//
// Exported because a decision is described the same way wherever it is
// listed, and a second spelling of which step is which is how two screens
// disagree about where a component sits.
//
// The chain arrives build-first. The build itself is not one of the two: every
// row in a list scoped to one build shares it, so naming it in every row says
// nothing and costs the width that the parts which differ need.
func Ends(down []graph.Step) (owner, parent string, middle int) {
	switch len(down) {
	case 0:
		// No way up reaches the root within the bound. Saying so is the
		// honest answer; claiming the product itself pulls it in is a
		// comfortable sentence and not a true one.
		return "", "", 0
	case 1:
		// The build pulls it in directly, so both ends are the build.
		return down[0].Name, down[0].Name, 0
	}
	owner = down[1].Name
	parent = down[len(down)-1].Name
	// Everything between the two named steps.
	if middle = len(down) - 3; middle < 0 {
		middle = 0
	}
	return owner, parent, middle
}

// firstLineOf is as much of a description as a row can carry: the first line
// or the first sentence, whichever ends sooner, and nothing where there is
// none.
//
// Cut here rather than on the screen, so that every reader of the list gets
// the same summary — an export and a row disagreeing about what an issue says
// would be two answers to one question — and so that a page of fifty does not
// carry fifty paragraphs in order to render one line each.
func firstLineOf(description string) string {
	said := strings.TrimSpace(description)
	if said == "" {
		return ""
	}
	if cut := strings.IndexAny(said, "\n\r"); cut > 0 {
		said = said[:cut]
	}
	// The stop and the space after it, rather than the stop alone: a version
	// number in the middle of a sentence is not the end of one.
	if stop := strings.Index(said, ". "); stop > 0 {
		said = said[:stop+1]
	}
	// Measured in characters, which is what a reader sees. Measured in bytes,
	// a summary written in a script taking three bytes a character would be
	// cut to a third of the line, and a byte index for the space to break at
	// would cut a line with no space in its first 160 bytes inside a
	// character.
	const most = 160
	if utf8.RuneCountInString(said) > most {
		cut := bound.HeadRunes(said, most)
		if space := strings.LastIndex(cut, " "); space > 0 {
			return strings.TrimSpace(cut[:space]) + "…"
		}
		return cut + "…"
	}
	return strings.TrimSpace(said)
}

// openDue is the earliest deadline among a group's open rows. A row closed
// since keeps its deadline, which no longer stands, so a list read on a day
// judges what was due by the rows still open.
const openDue = `MIN(CASE WHEN "f"."closed_at" IS NULL THEN "f"."due_at" END)`

// openOn is the condition that a finding under this alias is open: now, or at
// any moment of a day, in UTC, where one is given.
//
// On a day, a row never present is left out, as every trend step leaves it
// out, and so is a row one run recorded already closed, which was never open,
// unless a check recorded it.
func openOn(alias string, on *time.Time) (string, []any) {
	if on == nil {
		return fmt.Sprintf(`"%s"."closed_at" IS NULL`, alias), nil
	}
	return fmt.Sprintf(`"%[1]s"."opened_at" < ? AND ("%[1]s"."closed_at" IS NULL OR "%[1]s"."closed_at" > ?)
	AND COALESCE("%[1]s"."closed_because", '') NOT IN (?)
	AND ("%[1]s"."opened_run_id" IS NULL OR "%[1]s"."closed_run_id" IS NULL
		OR "%[1]s"."opened_run_id" <> "%[1]s"."closed_run_id" OR (%[2]s))`, alias, checkRecorded(alias)),
		[]any{on.Add(24 * time.Hour), *on, bun.List(NeverPresent())}
}
