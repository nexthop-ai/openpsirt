// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package notify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/background"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/incident"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/rating"
	"github.com/nexthop-ai/openpsirt/internal/setting"
	"github.com/nexthop-ai/openpsirt/internal/weblink"
)

// betweenSweeps is how often the conditions are re-derived.
//
// They are about a threshold measured in days, so asking every few minutes
// would be answering a question nobody asked more often than the answer can
// change. Long enough to be cheap, short enough that somebody who fixes a
// pipeline sees the alert go while they are still looking at it.
const betweenSweeps = 15 * time.Minute

// Watch derives the conditions that are true and tells the people who should
// know.
//
// Operational alerts are their own category (REQ-49): each goes to somebody
// who may read what it names. Mail carries one as it happens only where its
// kind is something a person must act on (REQ-47); the rest reach mail through
// the digest, and chat carries every kind as it happens.
//
// Everything here is a condition rather than an event. A build that stopped
// being scanned is true until it is scanned again, and then it is not — which
// is a thing the pass discovers rather than a thing anybody dismisses.
type Watch struct {
	db     *bun.DB
	logger *slog.Logger
}

// NewWatch returns a watch over db.
func NewWatch(db *bun.DB, logger *slog.Logger) *Watch {
	return &Watch{db: db, logger: logger}
}

// Run sweeps until the context ends.
func (w *Watch) Run(ctx context.Context, interval time.Duration) {
	background.Every(ctx, interval, betweenSweeps, w.cycle)
}

// cycle is one turn of the sweep: every condition, and then the sessions that
// have run out.
func (w *Watch) cycle(ctx context.Context) {
	if opened, cleared, err := w.Once(ctx); err != nil {
		// Logged and carried on, like every other background pass here: a
		// sweep that cannot run is not a reason to stop the process, and
		// the next one is fifteen minutes away.
		w.logger.Error("working out what is worth saying", "error", err)
	} else if opened > 0 || cleared > 0 {
		w.logger.Info("operational alerts changed",
			"opened", opened, "cleared", cleared)
	}
	if gone, err := w.tidy(ctx); err != nil {
		w.logger.Error("clearing expired sessions", "error", err)
	} else if gone > 0 {
		w.logger.Info("cleared expired sessions", "sessions", gone)
	}
}

// tellAdministrators derives the conditions that go to administrators and to
// nobody else.
//
// The same list to each of them. An alert about the tool's health is not
// somebody's personal work item, and the first administrator to look should
// not be the only one who ever sees it.
//
// Somebody who stops being an administrator is handed an empty list, which
// clears what they were told: these name products and people they may no
// longer read, and nothing else would ever reconcile them.
func (w *sweep) tellAdministrators(ctx context.Context, admins []int64) (opened, cleared int, err error) {
	// Somebody away and still holding work, what has gone quiet, the tool's
	// own health, and the second-person control. Each of the last four is a
	// report that nobody opens unless it has something to say, asked as a
	// condition — see health.go for why that is not the same as mailing the
	// report.
	var derivations []derivation
	for _, each := range []struct {
		kind Kind
		of   func(context.Context) ([]Holds, error)
		what string
	}{
		{BuildQuiet, w.quietBuilds, "what has gone quiet"},
		{HoldingAbsent, w.holdingAbsent, "who is away"},
		{VulnerabilityDataStale, w.dataStale, "that the vulnerability data has stopped moving"},
		{RiskUnagreed, w.riskUnagreed, "what stands with nobody agreeing"},
		{PairsConcentrated, w.pairsConcentrated, "which pairs agree to most of a product's work"},
		{SupplierSilent, w.suppliersSilent, "which suppliers have stopped answering"},
	} {
		derivations = append(derivations, derivation{each.kind, func(ctx context.Context) (map[int64][]Holds, error) {
			// Derived only where somebody will hear it. With no
			// administrator the lists are empty, which clears whatever was
			// being said.
			var holding []Holds
			if len(admins) > 0 {
				var err error
				if holding, err = each.of(ctx); err != nil {
					return nil, err
				}
			}
			out, err := w.everybody(ctx, each.kind)
			if err != nil {
				return nil, err
			}
			for _, admin := range admins {
				// An administrator with nothing to hear and nothing being
				// said to them is left alone: there is nothing to reconcile.
				if _, told := out[admin]; told || len(holding) > 0 {
					out[admin] = holding
				}
			}
			return out, nil
		}, each.what})
	}
	opened, cleared, err = w.derive(ctx, derivations)
	o, c, upErr := w.upstreams(ctx, admins)
	return opened + o, cleared + c, errors.Join(err, upErr)
}

// derivation is one kind of condition and how to work out who holds it.
type derivation struct {
	kind Kind
	of   func(context.Context) (map[int64][]Holds, error)
	what string
}

// derive works out and reconciles each kind in turn.
//
// A kind that fails is reported and left as it stands, and the next kind is
// still worked out: one persistent failure would otherwise silence every
// alert after it. The failing kind is not reconciled, because an empty list
// clears what is still true.
func (w *Watch) derive(ctx context.Context, list []derivation) (opened, cleared int, err error) {
	var errs []error
	for _, each := range list {
		holding, err := each.of(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("work out %s: %w", each.what, err))
			continue
		}
		o, c, err := w.tell(ctx, each.kind, holding, each.what)
		opened, cleared = opened+o, cleared+c
		if err != nil {
			errs = append(errs, err)
		}
	}
	return opened, cleared, errors.Join(errs...)
}

// upstreams tells administrators which upstreams cannot be read, and tells
// whoever heard that one was failing when it is read again.
func (w *sweep) upstreams(ctx context.Context, admins []int64) (opened, cleared int, err error) {
	var failing []Holds
	recovered := map[string]Holds{}
	if len(admins) > 0 {
		if failing, recovered, err = w.upstreamsFailing(ctx); err != nil {
			return 0, 0, err
		}
	}
	out, err := w.everybody(ctx, UpstreamFailing)
	if err != nil {
		return 0, 0, err
	}
	for _, admin := range admins {
		if _, told := out[admin]; told || len(failing) > 0 {
			out[admin] = failing
		}
	}
	ended := func(row Notification) *Telling {
		again, ok := recovered[row.About]
		if !ok {
			return nil
		}
		return &Telling{Kind: UpstreamRecovered, Body: again.Body, Link: again.Link,
			ProductID: again.ProductID, Together: "upstream-recovered " + row.About}
	}
	var errs []error
	for person, told := range out {
		o, c, err := NewStore(w.db).ReconcileTelling(ctx, person, UpstreamFailing, told, ended)
		if err != nil {
			errs = append(errs, fmt.Errorf("tell %d which upstreams cannot be read: %w", person, err))
		}
		opened, cleared = opened+o, cleared+c
	}
	return opened, cleared, errors.Join(errs...)
}

// sweep is one pass over every condition, with everybody and what they hold
// read once at its start for every condition to share.
type sweep struct {
	*Watch
	people []access.Account
	held   map[int64][]access.Grant
	// reach is what each person may do with each product, from the two
	// above.
	reach map[int64]map[int64]acts
	// shelved is the incident shelf once a kind has read it.
	shelved *[]incident.Entry
	// members is each team's members once a kind has read them.
	members map[int64][]int64
}

// tell makes what each person is told of one kind exactly what they are
// handed, and sums what that opened and cleared.
//
// One person's failure is reported and the rest are still told.
func (w *Watch) tell(ctx context.Context, kind Kind, holding map[int64][]Holds,
	what string) (opened, cleared int, err error) {

	var errs []error
	for person, told := range holding {
		o, c, err := NewStore(w.db).Reconcile(ctx, person, kind, told)
		if err != nil {
			errs = append(errs, fmt.Errorf("tell %d %s: %w", person, what, err))
			continue
		}
		opened += o
		cleared += c
	}
	return opened, cleared, errors.Join(errs...)
}

// fanOut hands a condition about a product to everybody who may act on it
// there.
func fanOut(out map[int64][]Holds, acts map[int64]map[int64]acts, productID int64,
	private bool, holds Holds) {

	for personID, per := range acts {
		if per[productID].triages(private) {
			out[personID] = append(out[personID], holds)
		}
	}
}

// Once derives every condition and reconciles it against what is being said.
func (w *Watch) Once(ctx context.Context) (opened, cleared int, err error) {
	people, held, err := access.NewStore(w.db).PeopleReaching(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("read who may hear about this: %w", err)
	}
	people = present(people)
	admins := administrators(people)
	s := &sweep{Watch: w, people: people, held: held, reach: actsOf(people, held)}

	// Run with no administrator too, so the last one to be demoted has what
	// they were told cleared.
	opened, cleared, adminErr := s.tellAdministrators(ctx, admins)

	// Each is per person, because each names something about a product or a
	// finding, so who hears it follows who may read it. Reconcile makes
	// somebody's open set of one kind exactly what it is handed, so each
	// person's whole list of a kind is worked out before any of it is written
	// — an administrator who is also holding an embargo has to be handed both
	// halves at once or the second call would clear the first. And each kind
	// is reconciled on its own, so a person holding two of them keeps both.
	o, c, err := w.derive(ctx, []derivation{
		// An embargo whose date has arrived is not a fact about the tool's
		// health, so it is not the same list to the same people:
		// administrators hear about all of them, and whoever holds one hears
		// about theirs.
		{DisclosureDue, func(ctx context.Context) (map[int64][]Holds, error) {
			return s.pastDisclosure(ctx, admins)
		}, "what is past its date"},
		// An embargo whose date is coming. Before the date, not on it: an
		// approver who touches disclosure a few times a year has no reason to
		// open the screen that would have told them, and an agreement to move
		// a date is worthless without time to arrange it.
		{DisclosureNear, func(ctx context.Context) (map[int64][]Holds, error) {
			return s.approachingDisclosure(ctx, admins)
		}, "what is about to disclose"},
		// A window after an attack on a product, running and then passed,
		// with nobody outside recorded as told.
		{ResponseWindowOpen, s.windowsOpen, "which windows after an attack are running"},
		{ResponseWindowNear, s.windowsNear, "which windows after an attack are about to end"},
		{ResponseWindowPassed, s.windowsPassed, "which windows after an attack have passed"},
		// A VEX publisher changing what they said about something a standing
		// decision cited.
		{StatementRevised, s.statementsRevised, "what a publisher changed"},
		// Work that has stopped moving: different waits with different
		// audiences.
		{DecisionWaiting, s.waitingDecisions, "what is waiting on a second person"},
		{SentBackWaiting, s.sentBackWaiting, "what was sent back and left"},
		{DeferralEnding, s.deferralsEnding, "which deferrals are running out"},
		{QueueUntaken, s.queuesUntaken, "what is sitting in a queue"},
		{Unanswered, s.unanswered, "whose report nobody has answered"},
		// A critical against something already shipped.
		{CriticalOnRelease, s.criticalOnReleases, "what is critical on a release"},
		// An analyzer whose absences are not evidence, or that stopped.
		{SecurityTestingNotComparable, s.analysesNotComparable, "which analyzer runs could not be compared"},
		{SecurityTestingStopped, s.analysesQuiet, "which analyzers have gone quiet"},
		// A suppression rule covering more than was agreed to.
		{SuppressionRuleOutgrown, s.rulesOutgrown, "which suppression rules have outgrown their approval"},
		{SuppressionRuleWaiting, s.rulesWaiting, "which suppression rules are waiting on a second person"},
	})
	return opened + o, cleared + c, errors.Join(adminErr, err)
}

// criticalOnReleases is every critical or actively-exploited issue open and
// undecided against a tag, against the people who should hear about it.
//
// Tags only. A critical on a branch is ordinary work in progress; the same
// issue against something customers are running is the case this alert exists
// for, and the difference between them is the whole signal. Sending both makes
// the alert as common as the findings list and therefore ignorable.
//
// Undecided only, and derived rather than remembered, so it leaves the
// list when the finding closes or when somebody answers it — neither of which
// is a thing to be dismissed. It is a condition rather than an event: nobody
// clears this, the world does.
//
// Whoever may read it and may act on it. Every other operational
// alert goes to administrators because it is about the tool rather than about
// a finding; this one names an issue, a component and a build, which is
// finding content. Administering a deployment grants no reading of a
// product, so sending it to administrators alone would be both a disclosure
// to people who may not read it and silence for the people who can act.
func (w *sweep) criticalOnReleases(ctx context.Context) (map[int64][]Holds, error) {
	standing, args := finding.OffTheClock(`"st"."product_id"`, time.Now().UTC())
	counted, countedArgs := finding.CountedAt("f")

	var rows []struct {
		Product       string `bun:"product"`
		ProductShown  string `bun:"product_shown"`
		BranchOrTag   string `bun:"branch_or_tag"`
		Variant       string `bun:"variant"`
		Component     string `bun:"component"`
		Named         string `bun:"named"`
		Vulnerability string `bun:"vulnerability"`
		ProductID     int64  `bun:"product_id"`
		// Read so that a collaborator brought onto this one case keeps the
		// line after the pass that wrote it: the narrowing is a pair.
		VulnerabilityID int64 `bun:"vulnerability_id"`
		Undisclosed     bool  `bun:"undisclosed"`
		Exploited       bool  `bun:"exploited"`
	}
	undisclosed, private := access.AnyWithheld(access.FindingVisibility())
	err := findingsWith(w.db.NewSelect(), true).
		ColumnExpr(undisclosed+` AS "undisclosed"`, private).
		ColumnExpr(`MAX(CASE WHEN "f"."urgency_exploited" THEN 1 ELSE 0 END) = 1 AS "exploited"`).
		Where(`"st"."kind" = ?`, catalog.Tag).
		Where(`"f"."closed_at" IS NULL`).
		Where(finding.NotArguedAway).
		Where(counted, countedArgs...).
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			return q.WhereOr(`"f"."urgency_exploited" = ?`, true).
				WhereOr(rating.BandExpr+" = ?", "critical")
		}).
		Where("NOT "+standing, args...).
		GroupExpr(`"p"."name", "st"."name", "va"."name", "c"."name", "v"."identifier", "st"."product_id", "v"."id"`).
		Scan(ctx, &rows)
	if err != nil {
		return nil, fmt.Errorf("read what is critical on a release: %w", err)
	}

	// The people who may act on each product, at each visibility. Read once
	// rather than per row: a release with a thousand criticals would otherwise
	// ask the same question a thousand times. This one goes to whoever may
	// triage, because reading alone is not enough — interrupting somebody who
	// cannot act is noise.
	acts := w.reach

	// Everybody currently being told one of these is handed a list, empty
	// included. Reconcile makes one person's open set exactly what it is
	// given, so somebody who is never handed a list is never reconciled, and
	// their alert would stand after the thing it was about had been answered.
	out, err := w.everybody(ctx, CriticalOnRelease)
	if err != nil {
		return nil, err
	}

	for _, row := range rows {
		private := row.Undisclosed
		where := row.ProductShown + " " + row.BranchOrTag + " " + row.Variant
		why := "is rated critical"
		if row.Exploited {
			why = "is being exploited"
		}
		holds := Holds{
			About: identify("critical-on-release", row.Product, row.BranchOrTag, row.Variant,
				row.Vulnerability, row.Named),
			Body: fmt.Sprintf("%s %s and is open against %s, which has been released. Nothing has been decided about it.",
				row.Vulnerability, why, where),
			Link: weblink.Finding(row.Product, row.BranchOrTag, row.Variant,
				row.Vulnerability, row.Component, ""),
			Private:         private,
			ProductID:       &row.ProductID,
			VulnerabilityID: &row.VulnerabilityID,
		}
		fanOut(out, acts, row.ProductID, private, holds)
	}
	return out, nil
}

// tidy clears what has run out: sessions past their lifetime.
//
// Sessions are the one table that grows with use rather than with what is
// tracked, and an expired one is refused on sight, so nothing but the table's
// size changes when they go. Nothing else here runs on a clock — the readers
// wait on work and the upstream pass on a setting — so the clearing rides on
// the sweep that already runs every quarter of an hour on every replica. Two
// replicas clearing at once delete the same rows or disjoint ones, and either
// way nothing is lost.
func (w *Watch) tidy(ctx context.Context) (int64, error) {
	return access.NewStore(w.db).PurgeExpiredSessions(ctx)
}

// quietBuilds is every build nothing has been filed against for longer than
// this deployment allows.
//
// It reads the same answer the front page and the scans screen read, rather
// than asking a question of its own: two queries about when something was last
// scanned are two numbers that can disagree, and the one nobody is looking at
// would be the one that drifts.
func (w *Watch) quietBuilds(ctx context.Context) ([]Holds, error) {
	after, err := setting.NewStore(w.db).Days(ctx, setting.QuietAfter, setting.DefaultQuietAfter)
	if err != nil {
		return nil, fmt.Errorf("read how long counts as quiet: %w", err)
	}

	// Asked as the deployment rather than as anybody in it, because that
	// is what this is: the tool reporting on itself rather than answering
	// a person. What it produces is told only to administrators, and
	// administering grants no reading of a product, so an administrator's
	// subject would not reach every product.
	everything := access.Everything("the watch")
	rows, err := ingest.NewStore(w.db).LastUploads(ctx, everything, finding.Scope{}, after)
	if err != nil {
		return nil, err
	}

	holding := make([]Holds, 0, len(rows))
	for _, row := range rows {
		if !row.Quiet {
			continue
		}
		where := row.ProductShown + " " + row.BranchOrTag + " " + row.Variant
		days := int(row.Since.Hours() / 24)
		// Put into words rather than printed, because "0 days" is what
		// arithmetic gives for a threshold measured in hours and is not
		// something anybody says. The quiet window is a setting and nothing
		// stops a deployment scanning hourly from setting one.
		body := fmt.Sprintf("%s has not been scanned for %s. Nothing has failed — "+
			"nothing has arrived.", where, plainly(days))
		if row.LastReceivedAt == nil {
			body = fmt.Sprintf("%s was declared %s ago and nothing has ever been "+
				"filed against it.", where, plainly(days))
		}
		// Something did arrive and was turned away, which is the opposite of
		// nothing having failed. This is the one surface that reaches a person
		// rather than waiting to be looked at, so it is the one that must not
		// send them looking for a pipeline nobody wired up.
		if row.LastRefusedAt != nil {
			why := ""
			if row.RefusedBecause != nil {
				why = ": " + *row.RefusedBecause
			}
			body = fmt.Sprintf("%s has not been scanned for %s, and an upload "+
				"against it was turned away on %s%s", where, plainly(days),
				day(*row.LastRefusedAt), why)
		}
		holding = append(holding, Holds{
			// Hashed rather than the three names joined. Each of them may be
			// 191 characters and the column holds 191, and a hash is a fixed
			// width that is only ever compared for equality. The names people
			// read are in the body.
			About: identify("quiet", row.Product, row.BranchOrTag, row.Variant),
			Body:  body,
			Link:  weblink.Uploads(row.Product, row.BranchOrTag, row.Variant),
		})
	}
	return holding, nil
}

// administrators is who hears about the tool's own health.
func administrators(people []access.Account) []int64 {
	var admins []int64
	for _, person := range people {
		if person.Administers() {
			admins = append(admins, person.ID)
		}
	}
	return admins
}

// identify is the key a condition is recognized by between sweeps.
//
// Hashed for the reason every other identity here is: it is compared for
// equality and never read, and a fixed width fits a column whatever the names
// were.
//
// Several fields are each written with their length first, because a name may
// contain whatever separator would join them: product "a b" and branch or tag "c"
// joined with a space are product "a" and branch or tag "b c". One field is hashed as
// it is.
func identify(fields ...string) string {
	if len(fields) == 1 {
		sum := sha256.Sum256([]byte(fields[0]))
		return hex.EncodeToString(sum[:])
	}
	h := sha256.New()
	for _, field := range fields {
		_, _ = fmt.Fprintf(h, "%d:%s", len(field), field)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// beingTold is everybody holding an open condition of one kind.
//
// The sweep has to hand each of them a list, even an empty one, or a condition
// that has stopped being true has nothing to clear it.
func (w *Watch) beingTold(ctx context.Context, kind Kind) ([]int64, error) {
	var people []int64
	err := w.db.NewSelect().
		TableExpr(`"notification" AS "n"`).
		ColumnExpr(`"n"."person_id"`).
		Where(`"n"."kind" = ?`, kind).
		Where(`"n"."cleared_at" IS NULL`).
		GroupExpr(`"n"."person_id"`).
		Scan(ctx, &people)
	if err != nil {
		return nil, fmt.Errorf("read who is being told about %s: %w", kind, err)
	}
	return people, nil
}

// holdingAbsent is everybody who has not signed in for a while and is still
// holding work.
//
// Both halves, and the second is what makes it worth saying. An account
// nobody has used in a month is harmless if it holds nothing; work stuck behind
// somebody who is not here is the problem, and this is the prompt that makes an
// administrator realize they have gone.
//
// It asks rather than acts. Long leave and having left look identical from
// here, and nothing detects somebody leaving — so this opens a
// condition an administrator reads and clears by doing something, rather than
// handing the work back on its own. Withdrawing a role does hand work back,
// and that is a deliberate act by a person.
func (w *Watch) holdingAbsent(ctx context.Context) ([]Holds, error) {
	after, err := setting.NewStore(w.db).Duration(ctx,
		setting.AbsentAfter, setting.DefaultAbsentAfter)
	if err != nil {
		return nil, fmt.Errorf("read how long counts as absent: %w", err)
	}
	since := time.Now().UTC().Add(-after)

	var rows []struct {
		ID         int64      `bun:"id"`
		Identity   string     `bun:"identity"`
		Name       string     `bun:"name"`
		LastSeenAt *time.Time `bun:"last_seen_at"`
		CreatedAt  time.Time  `bun:"created_at"`
		Holding    int        `bun:"holding"`
	}
	// The open findings each person holds, counted as pieces of work rather
	// than as rows: one issue in one component is one thing to deal with
	// however many occurrences it sits at, and "6 items" meaning 288 findings is a
	// number that makes somebody's absence look like a catastrophe.
	kinds, kindArgs := kind.Notifications.Where(`"f"."kind"`)
	counted, countedArgs := finding.CountedAt("f")
	pieces := w.db.NewSelect().
		Distinct().
		TableExpr(`"finding" AS "f"`).
		ColumnExpr(`"f"."assigned_to" AS "person_id"`).
		ColumnExpr(`"f"."vulnerability_id" AS "vulnerability_id"`).
		ColumnExpr(`"f"."component_id" AS "component_id"`).
		Where(kinds, kindArgs...).
		Where(counted, countedArgs...).
		Where(`"f"."assigned_to" IS NOT NULL`).
		Where(`"f"."closed_at" IS NULL`)
	findings := w.db.NewSelect().
		TableExpr(`(?) AS "pc"`, pieces).
		ColumnExpr(`"pc"."person_id" AS "person_id"`).
		ColumnExpr(`COUNT(*) AS "held"`).
		GroupExpr(`"pc"."person_id"`)
	// And the open reports, one piece each. A report is often told to its
	// holder alone, so this alert is what prompts handing one back.
	reports := w.db.NewSelect().
		TableExpr(`"flaw_report" AS "fr"`).
		ColumnExpr(`"fr"."assigned_to" AS "person_id"`).
		ColumnExpr(`COUNT(*) AS "held"`).
		Where(`"fr"."assigned_to" IS NOT NULL`).
		Where(`"fr"."evaluated_at" IS NULL`).
		GroupExpr(`"fr"."assigned_to"`)

	if err := w.db.NewSelect().
		TableExpr(`"person" AS "p"`).
		// Joined on the party a person is assignable as, because that
		// is what the assignment column holds.
		Join(`LEFT JOIN (?) AS "hf" ON "hf"."person_id" = "p"."party_id"`, findings).
		Join(`LEFT JOIN (?) AS "hr" ON "hr"."person_id" = "p"."party_id"`, reports).
		ColumnExpr(`"p"."id" AS "id"`).
		ColumnExpr(`"p"."identity" AS "identity"`).
		ColumnExpr(`COALESCE("p"."display_name", '') AS "name"`).
		ColumnExpr(`"p"."last_seen_at" AS "last_seen_at"`).
		ColumnExpr(`"p"."created_at" AS "created_at"`).
		ColumnExpr(`COALESCE("hf"."held", 0) + COALESCE("hr"."held", 0) AS "holding"`).
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			return q.WhereOr(`"hf"."held" IS NOT NULL`).WhereOr(`"hr"."held" IS NOT NULL`)
		}).
		// Never signed in counts too — somebody granted a role and given work
		// who has not arrived is exactly the case worth raising — but it is
		// measured from when they were added, not from the beginning of
		// time. Compared against the moment alone, an administrator adding a
		// colleague and assigning them something raises an alert about them in
		// the same breath.
		//
		// The same shape as a build declared and never scanned, which is
		// measured from its declaration for exactly this reason.
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			return q.WhereOr(`"p"."last_seen_at" IS NOT NULL AND "p"."last_seen_at" < ?`, since).
				WhereOr(`"p"."last_seen_at" IS NULL AND "p"."created_at" < ?`, since)
		}).
		OrderExpr(`"holding" DESC, "p"."identity"`).
		Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("read who is away and still holding work: %w", err)
	}

	holding := make([]Holds, 0, len(rows))
	for _, row := range rows {
		who := row.Name
		if who == "" {
			who = row.Identity
		}
		items := "items"
		if row.Holding == 1 {
			items = "item"
		}
		days := int(time.Since(row.CreatedAt).Hours() / 24)
		body := fmt.Sprintf("%s was added %s ago, has never signed in, and has %d %s "+
			"assigned.", who, plainly(days), row.Holding, items)
		if row.LastSeenAt != nil {
			days = int(time.Since(*row.LastSeenAt).Hours() / 24)
			body = fmt.Sprintf("%s has not signed in for %s and has %d %s assigned.",
				who, plainly(days), row.Holding, items)
		}
		holding = append(holding, Holds{
			// Keyed on the person rather than on the sentence, so the number
			// of items changing does not close one condition and open another
			// — an administrator would see the same person arrive in the list
			// every time somebody assigned them anything.
			About: identify("person:" + row.Identity),
			Body:  body,
			Link:  weblink.AssignmentsPerson(row.Identity),
		})
	}
	return holding, nil
}
