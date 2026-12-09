// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// Every figure counts an issue at its installing package once (REQ-31): a
// finding at `at_package` is left out of each, because the package's finding
// is the one counted. The scan below holds each shape a figure can count
// wrongly once:
//
//   - an issue at urllib3 its deb carries, so urllib3's own group is all
//     `at_package` and drops out of a count of groups;
//   - an issue at requests reached from sonic-cfggen and from python3-requests,
//     where the deb carries it too, so one group mixes a counted occurrence with
//     one at its package, and a decision at the second is read at neither.
const (
	decidedOnItsOwn = "CVE-2026-97010" // requests, agreed at sonic-cfggen alone
	decidedTwoWays  = "CVE-2026-97011" // requests, decided differently at each occurrence
	patchedAtDeb    = "CVE-2026-97012" // urllib3, its deb's finding closed as patched
	closedLong      = "CVE-2026-97013" // urllib3, closed, the occurrence at its package long open
)

var requestsDeb = graph.Described{Purl: "pkg:deb/debian/python3-requests@2.31.0-1",
	Name: "python3-requests", Version: "2.31.0-1"}

// readersScan is the image's scan with the issues the figures below need: each
// reported against the deb as well as the component, so the component's
// occurrence beneath the deb is counted at it.
func readersScan() []finding.Reported {
	onDeb := func(id string, deb graph.Described) finding.Reported {
		r := found(id, deb)
		r.FixState, r.FixedIn = finding.Unscheduled, ""
		return r
	}
	fixed := func(id string, at graph.Described, in string) finding.Reported {
		r := found(id, at)
		r.FixedIn = in
		return r
	}
	return append(installedScan(),
		onDeb(twoWaysReached, requestsDeb),
		fixed(decidedOnItsOwn, requests, "2.32.0"), onDeb(decidedOnItsOwn, requestsDeb),
		fixed(decidedTwoWays, requests, "2.32.0"), onDeb(decidedTwoWays, requestsDeb),
		fixed(patchedAtDeb, urllib3, "2.6.0"), onDeb(patchedAtDeb, urllib3Deb),
		fixed(closedLong, urllib3, "2.6.0"), onDeb(closedLong, urllib3Deb),
	)
}

// rowOf is the identifier of the one finding of an issue at a component.
func (f *fixture) rowOf(t *testing.T, build int64, issue, component string) int64 {
	t.Helper()
	var ids []int64
	if err := f.db.DB.NewSelect().TableExpr(`"finding" AS "f"`).
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`).
		Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
		ColumnExpr(`"f"."id"`).
		Where(`"f"."build_id" = ?`, build).
		Where(`"v"."identifier" = ?`, issue).
		Where(`"c"."name" = ?`, component).
		Scan(t.Context(), &ids); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 {
		t.Fatalf("%d findings of %s at %s, want 1", len(ids), issue, component)
	}
	return ids[0]
}

// setRow writes columns of one finding, for a state a figure reads that no
// single scan of this image produces.
func (f *fixture) setRow(t *testing.T, id int64, set map[string]any) {
	t.Helper()
	q := f.db.DB.NewUpdate().TableExpr(`"finding"`).Where(`"id" = ?`, id)
	for column, value := range set {
		q = q.Set(`"`+column+`" = ?`, value)
	}
	if _, err := q.Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// decidedWith writes an approved decision with one outcome at one occurrence.
// The outcomes used stand at any version, so no version is keyed.
func (f *fixture) decidedWith(t *testing.T, by int64, at finding.Finding, outcome, key string) {
	t.Helper()
	f.decision(t, decisionRow{
		By: by, Decision: decisionSaying(t, f.db, by, outcome), Issue: at.VulnerabilityID,
		Occurrence: at.OccurrenceIdentity, State: "approved", Key: key,
	})
}

func TestEveryFigureCountsAnIssueAtItsInstallingPackageOnce(t *testing.T) {
	eachShape(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		f.applied(t, readersScan()...)
		long := time.Now().UTC().Add(-100 * 24 * time.Hour)
		for _, issue := range []string{onBoth, closedLong} {
			f.setRow(t, f.rowOf(t, f.build, issue, "urllib3"), map[string]any{"opened_at": long})
		}
		closed := time.Now().UTC()
		f.setRow(t, f.rowOf(t, f.build, patchedAtDeb, "python3-urllib3"),
			map[string]any{"closed_at": closed, "closed_because": string(finding.Patched)})
		for _, component := range []string{"urllib3", "python3-urllib3"} {
			f.setRow(t, f.rowOf(t, f.build, closedLong, component),
				map[string]any{"closed_at": closed, "closed_because": string(finding.Fixed)})
		}
		by := f.somebodyElse(t)
		f.decidedWith(t, by, f.occurrencesOf(t, decidedOnItsOwn)["sonic-cfggen"], finding.OutcomeMismatched, "own")
		twoWays := f.occurrencesOf(t, decidedTwoWays)
		f.decidedWith(t, by, twoWays["sonic-cfggen"], finding.OutcomeMismatched, "two-a")
		f.decidedWith(t, by, twoWays["python3-requests"], finding.OutcomeNotSecurity, "two-b")
		who := f.holding(t, access.PublicRead, access.PrivateRead)

		// Issues at components counted open: the image's five, requests'
		// issue at its deb, and both issues at requests and at its deb. The
		// issues urllib3 alone shows are at its package.
		const counted = 10

		rates, err := f.store.Compliance(ctx, who, f.scope, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		open := 0
		for _, rate := range rates {
			open += rate.Open
		}
		if open != counted {
			t.Errorf("compliance counts %d open, want %d", open, counted)
		}

		ecosystems, err := f.store.Grouped(ctx, who, f.build, finding.ByEcosystem, "")
		if err != nil {
			t.Fatal(err)
		}
		pypi := -1
		for _, row := range ecosystems {
			if row.Key == "pypi" {
				pypi = row.Open
			}
		}
		// urllib3's issue alone, click's, and three at requests.
		if pypi != 5 {
			t.Errorf("the pypi ecosystem holds %d open, want 5", pypi)
		}

		ready, err := f.store.ReadyFor(ctx, who, f.productID, *f.scope.BranchOrTagID, f.variant)
		if err != nil {
			t.Fatal(err)
		}
		if ready.Now.Total != counted {
			t.Errorf("readiness counts %d open, want %d", ready.Now.Total, counted)
		}

		releases, err := f.store.Releases(ctx, who, f.productID)
		if err != nil {
			t.Fatal(err)
		}
		released := 0
		for _, release := range releases {
			released += release.Open
		}
		if released != counted {
			t.Errorf("the releases hold %d open, want %d", released, counted)
		}

		_, whole, err := f.store.HowItStands(ctx, who, f.productID)
		if err != nil {
			t.Fatal(err)
		}
		if whole.Open != counted {
			t.Errorf("the overview counts %d open, want %d", whole.Open, counted)
		}
		// Each issue at requests is answered at the one occurrence counted
		// there, so both are agreed; a decision at the occurrence counted at
		// its package answers nothing more.
		if whole.Agreed != 2 {
			t.Errorf("the overview counts %d agreed, want 2", whole.Agreed)
		}

		got, err := f.store.Remediation(ctx, who, f.wholeProduct(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		// The patched deb fixed its issue, though the occurrence counted at it
		// is still open, and the issue closed at both took as long as its deb.
		if got.Fixed != 2 {
			t.Errorf("remediation counts %d fixed, want 2", got.Fixed)
		}
		if took := got.TimeToFix["high"]; took > 24*time.Hour {
			t.Errorf("a fix took %s, want the deb's time", took)
		}
		aged := 0
		for _, bucket := range got.Aging {
			aged += bucket.Open
			if bucket.Until == 0 && bucket.Open != 0 {
				t.Errorf("%q holds %d, want none: only occurrences at their package are that old",
					bucket.Label, bucket.Open)
			}
		}
		// Issues, not issues at components: urllib3's deb and urllib3's
		// own issue, the program's, click's, and three at requests.
		if aged != 7 {
			t.Errorf("the aging buckets hold %d open, want 7", aged)
		}
		earlier, err := f.store.Remediation(ctx, who, f.wholeProduct(), time.Time{}, long.Add(24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if earlier.Opened != 0 {
			t.Errorf("remediation says %d opened by %s, want none", earlier.Opened, long.Add(24*time.Hour))
		}

		same, err := f.store.Compare(ctx, who, f.build, f.build, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(same.Still) != counted {
			t.Errorf("a comparison holds %d still present, want %d", len(same.Still), counted)
		}
		for _, c := range same.Still {
			if c.Named != "requests" {
				continue
			}
			switch c.Vulnerability {
			case decidedOnItsOwn:
				if c.State != finding.StandingAgreed {
					t.Errorf("%s at requests stands %s in a comparison, want %s",
						c.Vulnerability, c.State, finding.StandingAgreed)
				}
			case decidedTwoWays:
				if c.Outcome != finding.OutcomeMismatched {
					t.Errorf("%s at requests states %q in a comparison, want %q",
						c.Vulnerability, c.Outcome, finding.OutcomeMismatched)
				}
			}
		}

		// Another release, holding urllib3 on its own: one issue there is open,
		// and one fixed and undisclosed.
		other := f.anotherBuild(t, "v0.9")
		f.shippedTo(t, other, graph.Snapshot{
			Root: root, Components: []graph.Described{urllib3},
			Dependencies: []graph.Dependency{{Parent: root, Child: urllib3}},
		})
		if _, err := f.store.Apply(ctx, other, f.runOn(t, other), []finding.Reported{
			found(closedLong, urllib3), found(patchedAtDeb, urllib3),
		}); err != nil {
			t.Fatal(err)
		}
		f.setRow(t, f.rowOf(t, other, patchedAtDeb, "urllib3"), map[string]any{
			"closed_at": time.Now().UTC(), "closed_because": string(finding.Fixed),
			"visibility": string(access.Private),
		})

		// The issue closed at urllib3 here closed at its package, which
		// explains nothing about urllib3 on its own.
		moved, err := f.store.Compare(ctx, who, other, f.build, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range moved.Fixed {
			if c.Vulnerability == closedLong {
				t.Errorf("%s at %s is fixed by its closing at its package: %+v", c.Vulnerability, c.Named, c)
			}
		}

		// Undisclosed here, urllib3's issue at its package is counted at the
		// deb, so the release fixing it on its own leaves out no fix of it.
		f.setRow(t, f.rowOf(t, f.build, patchedAtDeb, "urllib3"),
			map[string]any{"visibility": string(access.Private)})
		left, err := f.store.OmittedFixes(ctx, who, f.build, other)
		if err != nil {
			t.Fatal(err)
		}
		if left != 0 {
			t.Errorf("a public comparison leaves out %d fixes, want none", left)
		}
	})
}
