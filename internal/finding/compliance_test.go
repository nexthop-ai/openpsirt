// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

func TestComplianceJudgesEachPieceOfWorkByEveryOccurrence(t *testing.T) {
	// One population holding every case the rate tells apart, across two
	// builds: a piece of work open in one build and closed in the other, closed
	// late in one and on time in the other, closed with no deadline, closed as
	// never present, deferred at some of its open occurrences, deferred at all
	// of them, twice at one, deferred in another product, and deferred at an
	// occurrence closed, private or outside the selection in another build.
	// The rate reads only the rows a figure needs and asks about deferrals from
	// the decision side, and these are the answers it gives either way.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		now := time.Now().UTC()
		days := func(n int) time.Time { return now.Add(time.Duration(n) * 24 * time.Hour) }
		second := f.anotherBranch(t, "release-2")
		builds := []int64{f.build, second}

		rated := func(id, severity string, at graph.Described) finding.Reported {
			return finding.Reported{
				Issue:     finding.Named{Identifier: id, Severity: severity},
				Component: at,
			}
		}
		reported := []finding.Reported{
			rated("CVE-2026-10", "critical", swss), // open in one build, met in the other
			rated("CVE-2026-11", "high", swss),     // met in both, long ago
			rated("CVE-2026-12", "high", teamd),    // late lately in one, met long ago in the other
			rated("CVE-2026-13", "low", teamd),     // closed with no deadline
			rated("CVE-2026-14", "low", swss),      // closed late, as never present
			rated("CVE-2026-15", "medium", libnl),  // deferred at one consumer of two
			rated("CVE-2026-16", "medium", libnl),  // deferred at both consumers
			rated("CVE-2026-17", "low", libnl),     // deferred, open in one build and fixed in the other
			rated("CVE-2026-18", "low", libnl),     // deferred, open in both builds, private in one
		}
		for _, build := range builds {
			if build != f.build {
				f.shippedTo(t, build, twoConsumers())
			} else {
				f.shipped(t, twoConsumers())
			}
			if _, err := f.store.Apply(ctx, build, f.runOn(t, build), reported); err != nil {
				t.Fatal(err)
			}
		}

		// Every row of an issue in a build is set to one state; a nil closing
		// leaves it open, and a nil deadline leaves it with none.
		set := func(identifier string, build int64, due, closed *time.Time, because string) {
			t.Helper()
			q := f.db.DB.NewUpdate().TableExpr(`"finding"`).
				Set(`"due_at" = ?`, due).
				Set(`"closed_at" = ?`, closed).
				Where(`"vulnerability_id" = ?`, f.issueID(t, identifier)).
				Where(`"build_id" = ?`, build)
			if because == "" {
				q = q.Set(`"closed_because" = NULL`)
			} else {
				q = q.Set(`"closed_because" = ?`, because)
			}
			if _, err := q.Exec(ctx); err != nil {
				t.Fatalf("set %s in build %d: %v", identifier, build, err)
			}
		}
		at := func(n int) *time.Time { when := days(n); return &when }
		set("CVE-2026-10", f.build, at(-3), nil, "")
		set("CVE-2026-10", second, at(-30), at(-40), "fixed")
		set("CVE-2026-11", f.build, at(-30), at(-40), "fixed")
		set("CVE-2026-11", second, at(-30), at(-40), "fixed")
		set("CVE-2026-12", f.build, at(-10), at(-5), "fixed")
		set("CVE-2026-12", second, at(-30), at(-40), "fixed")
		set("CVE-2026-13", f.build, nil, at(-5), "fixed")
		set("CVE-2026-13", second, nil, at(-5), "fixed")
		set("CVE-2026-14", f.build, at(-10), at(-5), string(finding.Invalid))
		set("CVE-2026-14", second, at(-10), at(-5), string(finding.Invalid))
		for _, build := range builds {
			set("CVE-2026-15", build, at(-3), nil, "")
			set("CVE-2026-16", build, at(-3), nil, "")
			set("CVE-2026-18", build, at(-3), nil, "")
		}
		set("CVE-2026-17", f.build, at(-3), nil, "")
		set("CVE-2026-17", second, at(-30), at(-40), "fixed")
		if _, err := f.db.DB.NewUpdate().TableExpr(`"finding"`).
			Set(`"visibility" = ?`, access.Private).
			Where(`"vulnerability_id" = ?`, f.issueID(t, "CVE-2026-18")).
			Where(`"build_id" = ?`, second).Exec(ctx); err != nil {
			t.Fatal(err)
		}

		// A deferral in force until next month at each occurrence named, keyed
		// on the versions it ships at, in the product given.
		somebody := f.somebodyElse(t)
		keys := 0
		defer_ := func(identifier, consumer string, product int64) {
			t.Helper()
			var occurrences []struct {
				Occurrence string `bun:"occurrence"`
				Component  string `bun:"component"`
				Consumer   string `bun:"consumer"`
			}
			if err := f.db.DB.NewSelect().TableExpr(`"finding" AS "f"`).
				Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
				Join(`JOIN "component" AS "uc" ON "uc"."id" = "f"."consumer_id"`).
				ColumnExpr(`"f"."occurrence_identity" AS "occurrence"`).
				ColumnExpr(finding.ComponentUpstreamExpr+` AS "component"`).
				ColumnExpr(finding.ConsumerUpstreamExpr+` AS "consumer"`).
				Where(`"f"."vulnerability_id" = ?`, f.issueID(t, identifier)).
				Where(`"f"."build_id" = ?`, f.build).
				Where(`"uc"."name" = ?`, consumer).
				Scan(ctx, &occurrences); err != nil {
				t.Fatal(err)
			}
			if len(occurrences) != 1 {
				t.Fatalf("%s through %s is %d occurrences, want one", identifier, consumer, len(occurrences))
			}
			decision := decisionSaying(t, f.db, somebody, finding.OutcomeDeferred)
			if _, err := f.db.DB.NewUpdate().TableExpr(`"decision"`).
				Set(`"deferred_until" = ?`, days(30)).
				Where(`"id" = ?`, decision).Exec(ctx); err != nil {
				t.Fatal(err)
			}
			keys++
			o := occurrences[0]
			f.decision(t, decisionRow{
				By: somebody, Decision: decision, Product: product, Issue: f.issueID(t, identifier),
				Occurrence: o.Occurrence, State: "approved", Unreviewed: true,
				Component: &o.Component, Consumer: &o.Consumer, Key: fmt.Sprintf("key-%d", keys),
			})
		}
		elsewhere, err := catalog.NewStore(f.db.DB).DeclareProduct(ctx, "edge-router", "Edge")
		if err != nil {
			t.Fatal(err)
		}
		defer_("CVE-2026-15", swss.Name, f.productID)
		defer_("CVE-2026-15", teamd.Name, elsewhere.ID)
		defer_("CVE-2026-16", swss.Name, f.productID)
		defer_("CVE-2026-16", teamd.Name, f.productID)
		// Two deferrals at one occurrence cover it once.
		defer_("CVE-2026-16", teamd.Name, f.productID)
		// A deferral reaches an occurrence in every build. It covers only the
		// open findings the rate counts: not one closed in another build, not
		// one the reader may not see, and not one outside the selection.
		for _, identifier := range []string{"CVE-2026-17", "CVE-2026-18"} {
			defer_(identifier, swss.Name, f.productID)
			defer_(identifier, teamd.Name, f.productID)
		}

		reader := f.holding(t, access.PublicRead)
		for _, c := range []struct {
			name  string
			scope finding.Scope
			since time.Time
			want  map[string]finding.Rate
		}{{
			name:  "over everything held",
			scope: f.wholeProduct(),
			want: map[string]finding.Rate{
				"critical": {Overdue: 1, Open: 1},
				"high":     {Closed: 2, Met: 1, Late: 1},
				"medium":   {Deferred: 1, Overdue: 1, Open: 2},
				"low":      {Deferred: 2, Open: 2},
			},
		}, {
			name:  "over the last week",
			scope: f.wholeProduct(),
			since: days(-7),
			want: map[string]finding.Rate{
				"critical": {Overdue: 1, Open: 1},
				"high":     {Closed: 1, Late: 1},
				"medium":   {Deferred: 1, Overdue: 1, Open: 2},
				"low":      {Deferred: 2, Open: 2},
			},
		}, {
			name:  "in one build",
			scope: f.scopeOf(t, f.build),
			want: map[string]finding.Rate{
				"critical": {Overdue: 1, Open: 1},
				"high":     {Closed: 2, Met: 1, Late: 1},
				"medium":   {Deferred: 1, Overdue: 1, Open: 2},
				"low":      {Deferred: 2, Open: 2},
			},
		}} {
			rates, err := f.store.Compliance(ctx, reader, c.scope, c.since, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if len(rates) != len(c.want) {
				t.Fatalf("%s: %d bands, want %d", c.name, len(rates), len(c.want))
			}
			for _, got := range rates {
				want := c.want[got.Severity]
				want.Severity = got.Severity
				if got != want {
					t.Errorf("%s: %s reads %+v, want %+v", c.name, got.Severity, got, want)
				}
			}
		}
	})
}
