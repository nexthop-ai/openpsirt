// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi

import (
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/query"
)

func TestAQueryFileNamesWhereThePaceReachesEachTarget(t *testing.T) {
	on := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name       string
		left       int
		target     query.Reached
		converging bool
		says       string
	}{
		{"at its target", 3, query.Reached{Measure: "no_fix_yet", Count: 3}, true, "no_fix_yet, 3, reached"},
		{"reached on a day", 9, query.Reached{Measure: "no_fix_yet", Count: 3, ReachedOn: &on}, true,
			"no_fix_yet, 3, reached on 2026-12-20"},
		{"past ten years", 9, query.Reached{}, true, "0, more than ten years away"},
		{"not converging", 9, query.Reached{Measure: "no_fix_yet", Count: 3}, false, "no_fix_yet, 3, not converging"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := &query.Projected{Measure: "open", Name: "at_this_pace", Left: c.left,
				Pace: finding.Projection{Converging: c.converging}, Targets: []query.Reached{c.target}}
			stated := projectionStated(p)
			got := stated[len(stated)-1]
			if got.Label != "at_this_pace toward" || got.Value != c.says {
				t.Errorf("stated %+v, want %q", got, c.says)
			}
		})
	}
}
