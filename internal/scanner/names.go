// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"cmp"
	"slices"
	"strings"

	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/sbom"
)

// folded is a scanner's report with each issue at a component said once,
// whichever of its product's names the scanner matched it under (REQ-93).
//
// A match under the component's own name, or made another way, is kept as it
// is and says no other name for a person to read: the other names add nothing
// to it. An issue matched only under other names is one report naming each of
// them, the rest taken from the match under the first in byte order, then the
// first by its fix and its range, because two parts can state one name. A
// rescan says the same thing whatever order the scanner reported in.
//
// Either way the report carries every other name it was matched under for
// reading the issue's record. A record can exclude the component under its own
// name and affect it under another, and read under its own alone it closes a
// finding the record says is open.
//
// Two matches are one issue where they share an identifier.
func folded(reported []finding.Reported) []finding.Reported {
	type under struct{ component, identifier string }
	var copies []finding.Reported
	out := make([]finding.Reported, 0, len(reported))
	for _, r := range reported {
		if r.MatchedNames != "" {
			copies = append(copies, r)
			continue
		}
		out = append(out, r)
	}
	if len(copies) == 0 {
		return reported
	}
	// at is the reports holding an issue at a component: every one under its
	// own name, or the one under other names.
	at := map[under][]int{}
	for i, r := range out {
		for _, identifier := range identifiersOf(r) {
			key := under{r.Component.Identity(), identifier}
			at[key] = append(at[key], i)
		}
	}
	slices.SortStableFunc(copies, func(a, b finding.Reported) int {
		return cmp.Or(strings.Compare(a.MatchedNames, b.MatchedNames),
			strings.Compare(a.FixedIn, b.FixedIn),
			strings.Compare(a.MatchedRange, b.MatchedRange))
	})
	for _, r := range copies {
		component := r.Component.Identity()
		identifiers := identifiersOf(r)
		var holding []int
		for _, identifier := range identifiers {
			holding = append(holding, at[under{component, identifier}]...)
		}
		if len(holding) == 0 {
			holding = []int{len(out)}
			out = append(out, r)
		}
		for _, identifier := range identifiers {
			if key := (under{component, identifier}); len(at[key]) == 0 {
				at[key] = holding
			}
		}
		for _, i := range holding {
			out[i].MatchedUnder = finding.NamesJoined(out[i].MatchedUnder, r.MatchedNames)
			if out[i].MatchedNames != "" {
				out[i].MatchedNames = out[i].MatchedUnder
			}
		}
	}
	return out
}

// cautioned is what a run says beside its answer: the names its inventory left
// out, then the scanner's own words.
func cautioned(left sbom.LeftOut, said string) string {
	return strings.TrimSpace(left.String() + "\n" + said)
}

// identifiersOf is every identifier a report states for its issue, folded.
func identifiersOf(r finding.Reported) []string {
	out := make([]string, 0, 1+len(r.Issue.Aliases))
	for _, identifier := range append([]string{r.Issue.Identifier}, r.Issue.Aliases...) {
		out = append(out, strings.ToUpper(strings.TrimSpace(identifier)))
	}
	return out
}
