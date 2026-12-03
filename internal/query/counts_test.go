// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

// Counts is each measure named, counted under no conditions of its own and
// named by its catalog name.
func Counts(names ...string) []MeasureAsked {
	out := make([]MeasureAsked, 0, len(names))
	for _, name := range names {
		out = append(out, MeasureAsked{Name: name})
	}
	return out
}
