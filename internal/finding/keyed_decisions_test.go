// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
)

// The reads that start from the decision occurrences and reach the findings
// they cover: the state filter inside a product and across products, the
// overview's counts and the aging of what is open. Each matches a decision
// occurrence to a finding by the issue it is read as and its occurrence
// identity, held by one table.

func TestADecisionFiledUnderAMergedIssueAnswersEveryReadFromTheDecisionSide(t *testing.T) {
	// Both occurrences of the issue are agreed under a name that later merged
	// into it. The issue it is read as is the merge's, so the issue is agreed
	// on the list, in the overview and in the aging buckets alike.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		f.shipped(t, twoConsumers())
		f.foundOnLibnl(t)
		if _, err := finding.NewVulnerabilities(f.db.DB).Intern(ctx, []finding.Named{
			{Identifier: "GHSA-aaaa-bbbb-cccc"},
		}); err != nil {
			t.Fatal(err)
		}
		kept, absorbed := f.issueID(t, "CVE-2026-1"), f.issueID(t, "GHSA-aaaa-bbbb-cccc")
		if _, err := f.db.DB.NewUpdate().TableExpr(`"vulnerability"`).
			Set(`"issue_id" = ?`, kept).Where(`"id" = ?`, absorbed).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		by := f.somebodyElse(t)
		for name, consumer := range map[string]string{swss.Name: swss.Version, teamd.Name: teamd.Version} {
			at := f.occurrencesOf(t, "CVE-2026-1")[name]
			at.VulnerabilityID = absorbed
			f.decidedAt(t, by, at, "approved", libnl.Version, consumer, "merged-"+name)
		}
		who := f.holding(t, access.PublicTriage)

		for _, asked := range []struct {
			state finding.DecisionStanding
			want  int
		}{
			{finding.StandingAgreed, 1},
			{finding.StandingUndecided, 0},
		} {
			here, across := f.listed(t, who, finding.Filter{States: []finding.DecisionStanding{asked.state}})
			if here != asked.want || across != asked.want {
				t.Errorf("%s: %d in the product and %d across products, want %d", asked.state, here, across, asked.want)
			}
		}

		_, whole, err := f.store.HowItStands(ctx, who, f.productID)
		if err != nil {
			t.Fatal(err)
		}
		if whole.Agreed != 1 || whole.Undecided != 0 {
			t.Errorf("the overview: agreed %d, undecided %d; want 1 and 0", whole.Agreed, whole.Undecided)
		}

		got, err := f.store.Remediation(ctx, who, f.wholeProduct(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		open := 0
		for _, bucket := range got.Aging {
			open += bucket.Open
			if bucket.Undecided != 0 {
				t.Errorf("%q holds %d undecided, want none", bucket.Label, bucket.Undecided)
			}
		}
		if open != 1 {
			t.Errorf("the aging buckets hold %d open, want 1", open)
		}
	})
}

func TestADecisionAtAnExcludedComponentBringsNoGroupBack(t *testing.T) {
	// The decided side of the list is read from the decision occurrences, and
	// one standing at a component the filter excludes reaches no occurrence
	// the list keeps: the list is the other component's undecided issue.
	each(t, func(t *testing.T, f *fixture) {
		f.shipped(t, twoConsumers())
		f.applied(t, found("CVE-2026-1", libnl), found("CVE-2026-2", swss))
		lapsed := f.occurrencesOf(t, "CVE-2026-1")[swss.Name]
		f.decidedAt(t, f.somebodyElse(t), lapsed, "lapsed", libnl.Version, swss.Version, "")
		who := f.holding(t, access.PublicTriage)

		for _, asked := range []struct {
			states []finding.DecisionStanding
			want   int
		}{
			{[]finding.DecisionStanding{finding.StandingUndecided}, 1},
			{[]finding.DecisionStanding{finding.StandingLapsed}, 0},
			{[]finding.DecisionStanding{finding.StandingLapsed, finding.StandingUndecided}, 1},
		} {
			here, across := f.listed(t, who, finding.Filter{States: asked.states, Exclude: []string{libnl.Name}})
			if here != asked.want || across != asked.want {
				t.Errorf("%v without %s: %d in the product and %d across products, want %d",
					asked.states, libnl.Name, here, across, asked.want)
			}
		}
	})
}
