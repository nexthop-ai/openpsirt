// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi

import (
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/query"
)

func TestAQueryFileNamesWhereThePaceReachesEachTarget(t *testing.T) {
	on := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	floor := func(count int, reached *time.Time) query.Toward {
		return query.Toward{Target: query.TargetNoFixFloor, Count: count, ReachedOn: reached}
	}
	for _, c := range []struct {
		name       string
		left       int
		toward     query.Toward
		converging bool
		label      string
		says       string
	}{
		{"at the floor", 3, floor(3, nil), true, "projection to the no-fix floor", "3, reached"},
		{"reached on a day", 9, floor(3, &on), true, "projection to the no-fix floor", "3, reached on 2026-12-20"},
		{"past ten years", 9, query.Toward{Target: query.TargetZero}, true, "projection to zero", "0, more than ten years away"},
		{"not converging", 9, floor(3, nil), false, "projection to the no-fix floor", "3, not converging"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := projectionToward(c.toward, c.converging, c.left); got.Label != c.label || got.Value != c.says {
				t.Errorf("stated %+v, want %s: %q", got, c.label, c.says)
			}
		})
	}
}
