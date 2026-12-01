// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import "time"

// LastDay is the day a step ending at a midnight ends on.
func LastDay(end time.Time) string {
	return end.Add(-time.Nanosecond).UTC().Format(time.DateOnly)
}
