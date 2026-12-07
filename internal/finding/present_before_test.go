// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"fmt"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding"
)

// An issue at a component that closed before day 0 and opened again after it
// is a return, and one with no history before day 0 is new, however many
// issues the window holds. The closures before day 0 are read for every issue
// first seen in the window, so one statement here names database.BatchSize
// of them and the window holds more than one statement names, and every one of
// them must be told apart.
func TestEveryIssueBackAfterDayZeroIsAReturnHoweverManyTheWindowHolds(t *testing.T) {
	const back, fresh = 1200, 3
	each(t, func(t *testing.T, f *fixture) {
		finding.PresentBeforeAtMost(t, database.BatchSize)
		var before, after []finding.Reported
		for i := range back {
			before = append(before, found(fmt.Sprintf("CVE-2026-%05d", i), libnl))
		}
		after = append(after, before...)
		for i := range fresh {
			after = append(after, found(fmt.Sprintf("CVE-2027-%05d", i), libnl))
		}
		f.scannedAt(t, twoConsumers(), ago(30), before...)
		f.scannedAt(t, twoConsumers(), ago(20))
		f.scannedAt(t, twoConsumers(), ago(5), after...)

		b := f.burndownSince(t, ago(10), "", finding.Within{})
		got := burnedOver(b)
		if got.returned != back || got.fresh != fresh || got.left != back+fresh {
			t.Errorf("counted %+v, want %d returned, %d new and %d left", got, back, fresh, back+fresh)
		}
		if b.Start != 0 {
			t.Errorf("%d were left at day 0, want none: every issue had closed by then", b.Start)
		}
	})
}
