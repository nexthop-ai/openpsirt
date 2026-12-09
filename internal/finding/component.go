// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
)

// Everything open at one component.
//
// Not the findings list narrowed to one name: this answers per occurrence rather
// than per group, because somebody standing on a component in the dependency
// tree is looking at where it sits.

// AtComponent lists the open issues against one component of a build, with
// every occurrence each one has.
//
// Every occurrence, because a decision is recorded per occurrence — so a
// decision built from a single arbitrary occurrence would silence one consumer
// and leave the others open while reporting that it had covered them.
//
// The set somebody narrows before deciding something about all of it. What
// narrows it is theirs — a text match on what a report says is how a candidate
// is found, never why a decision is true.
// It answers with how many findings the whole narrowed set covers as well as
// the page, because it has already counted them: the caller asked for both and
// was running the whole narrowing twice for the second — on a set the store's
// own comment sizes at 222,435 of 272,539 open rows.
func (s *Store) AtComponent(ctx context.Context, subject access.Subject, buildID,
	componentID int64, contains string, limit, offset int) ([]Deciding, int, int, error) {

	return s.atComponent(ctx, subject, buildID, componentID, contains, limit, offset)
}

func (s *Store) atComponent(ctx context.Context, subject access.Subject, buildID,
	componentID int64, contains string, limit, offset int) ([]Deciding, int, int, error) {

	productID, visible, err := readableIn(ctx, s.db, subject, buildID)
	if err != nil {
		return nil, 0, 0, err
	}
	limit = database.AComponentsWorth.Of(limit)

	// Every package of the fold, not the one binary that was named. The
	// by-issue list folds the same way, so the single vim row somebody picks
	// from is four packages at sixty-one occurrences — and keyed on one of them,
	// this asked for a quarter of what the screen showed and the decision
	// covered a quarter of what the person meant, four times over.
	fold, err := InTheFold(ctx, s.db, componentID)
	if err != nil {
		return nil, 0, 0, err
	}

	kinds, kindArgs := kind.Triage.Where(`"f"."kind"`)
	narrow := func(q *bun.SelectQuery) *bun.SelectQuery {
		q = q.TableExpr(`"finding" AS "f"`).
			Where(kinds, kindArgs...).
			Where(`"f"."build_id" = ?`, buildID).
			Where(`"f"."component_id" IN (?)`, bun.List(fold)).
			Where(`"f"."closed_at" IS NULL`).
			Where(`"f"."visibility" IN (?)`, bun.List(visible))
		if contains != "" {
			// Matched against what a report says, which is all that is held
			// about where a flaw lives. Nothing here knows a kernel from a
			// font library. Asked as a membership test rather than a join so
			// the grouping stays on finding's covering index.
			// Escaped, and the escape character stated. Spliced raw, a term
			// holding a percent or an underscore selected far more issues
			// than the box said — and this is the set a bulk decision is
			// then recorded against, so one justification landed on issues
			// nobody saw. A backslash matched differently on each engine
			// besides.
			q = q.Where(`"f"."vulnerability_id" IN (?)`, describedAs(q, subject, contains))
		}
		return q
	}

	// The page in two statements, as the findings list is read: which issues,
	// off the covering index, and then what is shown about each. On a real
	// image one component holds most of the build's open rows — the kernel,
	// 222,435 of 272,539 — and grouping them with three joins under the
	// aggregate cost 0.35 s where the index alone answers in 0.04 s. The
	// total rides on the page, as the findings list's does.
	var heads []struct {
		VulnerabilityID int64 `bun:"vulnerability_id"`
		Occurrences     int   `bun:"places"`
		Total           int   `bun:"total"`
	}
	// The number of findings the whole narrowed set holds, which is what a bulk
	// action is bounded against and what a screen counting issues
	// cannot say. Counted over the same narrowing rather than summed from the
	// page: a page is fifty of eight hundred.
	reaching, err := narrow(s.db.NewSelect()).ColumnExpr(`"f"."id"`).Count(ctx)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("count how far these reach: %w", err)
	}
	err = narrow(s.db.NewSelect()).
		ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`COUNT(*) AS "places"`).
		ColumnExpr(`COUNT(*) OVER () AS "total"`).
		GroupExpr(`"f"."vulnerability_id"`).
		OrderExpr(`MAX("f"."urgency") DESC, "f"."vulnerability_id"`).
		Limit(int64(limit)).Offset(int64(offset)).
		Scan(ctx, &heads)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("read what is open against this component: %w", err)
	}
	total := 0
	if len(heads) > 0 {
		total = heads[0].Total
	} else {
		// Grouped and counted, not COUNT DISTINCT: with no GROUP BY, Count()
		// emits its own count(*) and the expression never reaches the
		// statement, so the total counted occurrences while the list counts
		// issues.
		counted, err := s.db.NewSelect().
			TableExpr(`(?) AS "grouped"`, narrow(s.db.NewSelect()).
				ColumnExpr(`"f"."vulnerability_id"`).GroupExpr(`"f"."vulnerability_id"`)).
			Count(ctx)
		if err != nil {
			return nil, 0, 0, fmt.Errorf("count what is open against this component: %w", err)
		}
		total = int(counted)
	}
	issues := make([]int64, 0, len(heads))
	for _, head := range heads {
		issues = append(issues, head.VulnerabilityID)
	}

	type shown struct {
		VulnerabilityID int64      `bun:"vulnerability_id"`
		Severity        int        `bun:"severity_centi"`
		FixedIn         string     `bun:"fixed_in"`
		FixedPackage    string     `bun:"fixed_package"`
		Description     string     `bun:"description"`
		Exploited       int        `bun:"exploited"`
		Incident        int        `bun:"incident"`
		LikelihoodPPM   int        `bun:"likelihood_ppm"`
		DueAt           *time.Time `bun:"due_at"`
	}
	about := map[int64]shown{}
	if len(issues) > 0 {
		var rows []shown
		err = s.db.NewSelect().
			TableExpr(`"finding" AS "f"`).
			Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`).
			ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
			// The recording product's own score for a recorded flaw.
			ColumnExpr(`MAX(COALESCE(`+ScoreHere+`, 0)) AS "severity_centi"`).
			ColumnExpr(`COALESCE(`+FixedInAgreed(`MIN(COALESCE("f"."fixed_in", ''))`)+`, '') AS "fixed_in"`).
			ColumnExpr(FixedPackageAgreed+` AS "fixed_package"`).
			// The issue's own account of itself, whether anybody is known to
			// be using it, and the published estimate. One row per issue
			// already, so the aggregate is over one value.
			ColumnExpr(`MIN(COALESCE("v"."description", '')) AS "description"`).
			ColumnExpr(`MAX(COALESCE("v"."likelihood_ppm", 0)) AS "likelihood_ppm"`).
			// Counted rather than compared. A boolean expression in a
			// select list comes back as a boolean on two engines and as a
			// number on the other two; a number comes back as a number on
			// all four.
			ColumnExpr(`MAX(CASE WHEN "v"."exploited" THEN 1 ELSE 0 END) AS "exploited"`).
			// Read off the finding, where a standing record of this product
			// being attacked is already written for ranking.
			ColumnExpr(`MAX(CASE WHEN "f"."urgency_incident" THEN 1 ELSE 0 END) AS "incident"`).
			// The earliest deadline among this issue's occurrences here, which
			// is the one that makes it late. Read with the rest of what a row
			// shows rather than off the occurrences: the occurrences are read
			// for what a decision is keyed on, and that read carries no clock.
			ColumnExpr(`MIN("f"."due_at") AS "due_at"`).
			Where(kinds, kindArgs...).
			Where(`"f"."build_id" = ?`, buildID).
			Where(`"f"."component_id" IN (?)`, bun.List(fold)).
			Where(`"f"."closed_at" IS NULL`).
			Where(`"f"."visibility" IN (?)`, bun.List(visible)).
			Where(`"f"."vulnerability_id" IN (?)`, bun.List(issues)).
			GroupExpr(`"f"."vulnerability_id"`).
			Scan(ctx, &rows)
		if err != nil {
			return nil, 0, 0, fmt.Errorf("read about what is open against this component: %w", err)
		}
		withheld, err := RecordedOutOfReach(ctx, s.db, subject, issues)
		if err != nil {
			return nil, 0, 0, err
		}
		for _, row := range rows {
			if withheld[row.VulnerabilityID] {
				row.Description = ""
			}
			about[row.VulnerabilityID] = row
		}
	}

	// Every occurrence, fetched for the page of issues rather than one
	// arbitrary occurrence per issue. A decision is recorded per occurrence, so
	// one built from MIN(occurrence_identity) covers one consumer and leaves
	// the rest open while reporting that it covered them.
	everywhere, err := s.occurrencesOf(ctx, buildID, fold, issues, visible)
	if err != nil {
		return nil, 0, 0, err
	}

	at := make([]Deciding, 0, len(heads))
	for _, head := range heads {
		row := about[head.VulnerabilityID]
		for _, occurrence := range everywhere[head.VulnerabilityID] {
			occurrence.ProductID = productID
			occurrence.VulnerabilityID = head.VulnerabilityID
			occurrence.SeverityCenti = row.Severity
			occurrence.FixedIn = row.FixedIn
			occurrence.FixedPackage = row.FixedPackage
			occurrence.Summary = firstLineOf(row.Description)
			occurrence.Exploited = row.Exploited == 1
			occurrence.Incident = row.Incident == 1
			occurrence.LikelihoodPPM = row.LikelihoodPPM
			occurrence.DueAt = row.DueAt
			occurrence.Occurrences = head.Occurrences
			at = append(at, occurrence)
		}
	}
	return at, total, int(reaching), nil
}

// occurrencesOf reads every occurrence a set of issues has at one component.
func (s *Store) occurrencesOf(ctx context.Context, buildID int64, fold []int64, issues []int64,
	visible []access.Visibility) (map[int64][]Deciding, error) {

	everywhere := map[int64][]Deciding{}
	if len(issues) == 0 {
		return everywhere, nil
	}
	var rows []struct {
		VulnerabilityID    int64  `bun:"vulnerability_id"`
		OccurrenceIdentity string `bun:"occurrence_identity"`
		Visibility         string `bun:"visibility"`
		ComponentUpstream  string `bun:"component_upstream"`
		ConsumerUpstream   string `bun:"consumer_upstream"`
	}
	kinds, kindArgs := kind.Triage.Where(`"f"."kind"`)
	err := s.db.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
		Join(`LEFT JOIN "component" AS "uc" ON "uc"."id" = "f"."consumer_id"`).
		ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`"f"."occurrence_identity" AS "occurrence_identity"`).
		ColumnExpr(`"f"."visibility" AS "visibility"`).
		ColumnExpr(ComponentUpstreamExpr+` AS "component_upstream"`).
		ColumnExpr(ConsumerUpstreamExpr+` AS "consumer_upstream"`).
		Where(kinds, kindArgs...).
		Where(`"f"."build_id" = ?`, buildID).
		Where(`"f"."component_id" IN (?)`, bun.List(fold)).
		Where(`"f"."closed_at" IS NULL`).
		Where(`"f"."vulnerability_id" IN (?)`, bun.List(issues)).
		Where(`"f"."visibility" IN (?)`, bun.List(visible)).
		GroupExpr(`"f"."vulnerability_id", "f"."occurrence_identity", "f"."visibility", "c"."upstream_version", "c"."version", "uc"."upstream_version", "uc"."version"`).
		Scan(ctx, &rows)
	if err != nil {
		return nil, fmt.Errorf("read where these sit: %w", err)
	}
	for _, row := range rows {
		everywhere[row.VulnerabilityID] = append(everywhere[row.VulnerabilityID], Deciding{
			OccurrenceIdentity: row.OccurrenceIdentity,
			Visibility:         access.AsVisibility(row.Visibility),
			ComponentUpstream:  row.ComponentUpstream, ConsumerUpstream: row.ConsumerUpstream,
		})
	}
	return everywhere, nil
}

// Candidate is a version a component could go to, and how much reaching it
// would close.
//
// This is the planned-upgrade grouping read per component rather than as a list of
// its own: a package at a version, and where it could go.
//
// Two counts, because they answer different questions. `FixedHere` is how
// many of what is open name this exact version as their fix, which is that
// release's own security content. `Reached` is how many the upgrade would close
// altogether, counting everything fixed at or before it — which is what
// somebody choosing between two versions is asking, and which needs the
// ecosystem's ordering. Where the ordering is unavailable the two are equal and
// `Ordered` is false, so a list that cannot be ranked is not presented as
// though it were.
type Candidate struct {
	To string
	// Package is the operating system package To is a version of, where the
	// fix to take is a newer version of the package that installed the
	// component; empty where To is the component's own.
	Package string
	// FixedHere is what this release fixed: the issues naming this exact
	// version. Sorted on, this reads backwards — a quiet release late on a
	// maintained line names two of its own while carrying every fix before it.
	FixedHere int
	// Reached is everything the upgrade closes, this release and every earlier
	// one. Equal to FixedHere where nothing could be ordered.
	Reached int
	// Ordered says whether Reached means more than FixedHere, which is whether
	// the candidates can be ranked at all.
	Ordered bool
}

// ComponentGroup is one component at one version, with what is open against it
// counted rather than listed.
//
// The level above a findings list. A list of issues answers "what is wrong";
// this answers "where is the weight", which is the question somebody asks
// before deciding what to read and what to put aside. It is also how a person
// finds the one package worth hiding: on a real image the kernel carried 4,943
// of 6,822 rows, and no list of issues makes that visible — it just looks like
// a long list.
type ComponentGroup struct {
	Component string
	Version   string
	// Upstream is what a fork was cut from, carried for the same reason it is
	// carried on a finding: a version nobody recognizes needs it.
	Upstream string
	// UpstreamName is the source package this was built from, where one is
	// recorded. It is what an assignment rule matches on, and without it a
	// component row cannot say what a rule about it would have to name — so
	// somebody types the binary package's own name into a field matching
	// source packages and is told, truthfully and uselessly, that nothing is
	// called that.
	UpstreamName string
	// Ecosystem is the kind of package, carried for the same reason a
	// finding's row carries it: a name at a version does not tell two rows
	// apart on its own.
	Ecosystem string
	// Namespace is the identifier's namespace, which tells two rows apart
	// where the ecosystem does not.
	Namespace string
	// BySeverity is those issues by how they were rated, and Worst the
	// highest band among them. Ranking by count alone answers the question
	// this view asks with the opposite of what somebody needs: a package with
	// forty-four issues outranks one with three criticals, and the count
	// beside it says nothing about which.
	BySeverity map[string]int
	Worst      string
	// Issues is how many distinct vulnerabilities are open against it, which
	// is how many rows it contributes to the findings list.
	Issues int
	// Occurrences is how many times those sit somewhere in the build. The two
	// differ by orders of magnitude on shared code and the gap is the point:
	// one kernel issue reaching four hundred modules is one decision.
	Occurrences int
	// Upgrades are the versions upstream has released that would close
	// some of what is open here, each with how many issues it would close.
	//
	// Listed, never ordered. Comparing two of these needs an ordering per
	// ecosystem that this does not have, so there is no "nearest"
	// and no "latest" — what there is, is every version the scanner named as
	// carrying a fix, and the count is what makes one of them obviously worth
	// taking. Most components have exactly one.
	Upgrades []Candidate
	// Exploited says whether a feed reports any of them being used in the
	// world, and Incident whether this product was recorded as attacked
	// through one. Either is what stops a component being put aside on the
	// strength of its size alone.
	Exploited bool
	Incident  bool
	Urgency   int64
}

// Narrowing is a bulk selection as something other than the caller's word for
// it: the text the candidate list was narrowed by, how many issues that
// narrowing reaches now, and how many the caller went on to name.
//
// `selected_by` is prose and nothing can check it. A decision reading
// "drivers this image does not build" over a set actually chosen by ticking
// everything is indistinguishable in the record from an honest one, and the
// decision that asks for how a set was chosen asks for something an approver
// can act on. Two numbers make it checkable without turning prose into a
// filter: equal, the decision is exactly what that narrowing returns; far apart,
// the sentence does not describe the set.
type Narrowing struct {
	// Contains is the text the list was narrowed by, empty where it was not.
	Contains string
	// Matched is how many distinct issues that narrowing reaches at this fold
	// in this build, read in the transaction that writes the decision.
	Matched int
	// Named is how many the caller went on to decide about.
	Named int
}

// NarrowedWithin re-runs a bulk selection's narrowing inside the transaction
// that is about to write the decision.
//
// Re-run rather than taken from the caller, for the reason the occurrences are: a
// count sent along with the request is the caller's word twice over. Read with
// the same visibility rule the candidate list used, so the two numbers compare
// against each other rather than against different populations.
func NarrowedWithin(ctx context.Context, tx bun.IDB, subject access.Subject, buildID int64,
	fold []int64, contains string, named int) (Narrowing, error) {

	_, visible, err := readableIn(ctx, tx, subject, buildID)
	if err != nil {
		return Narrowing{}, err
	}

	kinds, kindArgs := kind.Triage.Where(`"f"."kind"`)
	q := tx.NewSelect().
		TableExpr(`"finding" AS "f"`).
		ColumnExpr(`"f"."vulnerability_id"`).
		Where(kinds, kindArgs...).
		Where(`"f"."build_id" = ?`, buildID).
		Where(`"f"."component_id" IN (?)`, bun.List(fold)).
		Where(`"f"."closed_at" IS NULL`).
		Where(`"f"."visibility" IN (?)`, bun.List(visible)).
		GroupExpr(`"f"."vulnerability_id"`)
	if contains != "" {
		// The same escaped match the candidate list makes. Spliced raw, a term
		// holding a percent selects far more than the box said — and this is
		// the number an approver checks the decision against.
		q = q.Where(`"f"."vulnerability_id" IN (?)`, describedAs(q, subject, contains))
	}
	matched, err := tx.NewSelect().TableExpr(`(?) AS "grouped"`, q).Count(ctx)
	if err != nil {
		return Narrowing{}, fmt.Errorf("count what that narrowing reaches: %w", err)
	}
	return Narrowing{Contains: contains, Matched: int(matched), Named: named}, nil
}

// describedAs is the issues whose description this subject may read and holds
// this term.
//
// A description withheld from the reader matches nothing, so the filter is no
// way to ask what an undisclosed summary says.
func describedAs(q *bun.SelectQuery, subject access.Subject, contains string) *bun.SelectQuery {
	withheld, args := recordedOutOfReachOf(subject, `"v"."id"`)
	return q.NewSelect().TableExpr(`"vulnerability" AS "v"`).Column("v.id").
		Where(`LOWER("v"."description") LIKE ?`+database.LikeClause, "%"+containsTerm(contains)+"%").
		Where("NOT ("+withheld+")", args...)
}
