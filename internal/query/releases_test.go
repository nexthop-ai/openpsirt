// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"strings"
	"testing"
)

// The checker's own refusals of code_releases, each naming what to send
// instead; those the text refuses first are tested over the API.
func TestCodeReleasesAreRefusedAnOrderTheyCannotGive(t *testing.T) {
	product := []Condition{{Field: fieldProduct, Values: []any{"mine"}}}
	for _, c := range []struct {
		tree Tree
		says string
	}{
		{Tree{From: CodeReleases, Measures: Counts(measureCodeFindings), By: []string{fieldRelease}, Where: product,
			Sort: &Sort{By: fieldTier}}, "sort by release, released_on or one of its counts"},
		{Tree{From: CodeReleases, Measures: Counts(measureCodeFindings), By: []string{fieldRelease}, Where: product,
			Project: &Project{Measure: measureCodeFindings, Toward: []Target{{Count: new(int)}}}},
			"project code_findings EVERY as_of DAY"},
		{Tree{From: CodeReleases, Measures: Counts(measureCodeFindings), By: []string{fieldRelease}, Where: product,
			Limit: new(int)}, "an answer holds from 1 to 500 releases"},
	} {
		_, err := Check(Shipped(), c.tree, Limits{Groups: 500, FilterValues: 3, Breakdowns: 3})
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%+v was answered %v; want a refusal saying %q", c.tree, err, c.says)
		}
	}
	ordered, err := Check(Shipped(), Tree{From: CodeReleases, Measures: Counts(measureCodeFindings),
		By: []string{fieldRelease}, Where: product, Sort: &Sort{By: measureCodeFindings, Descending: true}},
		Limits{Groups: 500, FilterValues: 3, Breakdowns: 3})
	if err != nil || ordered.releases.order != 0 || !ordered.releases.descending {
		t.Errorf("ordered by its count, the query checked as %+v, %v", ordered.releases, err)
	}
}
