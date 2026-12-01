// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi

import (
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/finding"
)

func TestAnExportNamesWhereTheProjectionEnds(t *testing.T) {
	on := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name  string
		left  int
		ahead finding.Projection
		says  string
	}{
		{"at the floor", 3, finding.Projection{ToFloor: true, Target: 3, Converging: true},
			"the no-fix floor of 3, reached"},
		{"reached on a day", 9, finding.Projection{ToFloor: true, Target: 3, Converging: true, ReachedOn: &on},
			"the no-fix floor of 3, reached on 2026-12-20"},
		{"past ten years", 9, finding.Projection{Converging: true},
			"zero, the no-fix floor off, more than ten years away"},
		{"not converging", 9, finding.Projection{ToFloor: true, Target: 3},
			"the no-fix floor of 3, not converging"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := &finding.Burndown{Points: []finding.BurnPoint{{Left: c.left}}, Ahead: c.ahead}
			if got := projectionStated(b); got.Label != "projection toward" || got.Value != c.says {
				t.Errorf("stated %+v, want %q", got, c.says)
			}
		})
	}
}
