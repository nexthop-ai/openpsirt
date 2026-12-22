// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"slices"
	"strings"

	"github.com/nexthop-ai/openpsirt/internal/finding"
)

// folded is a scanner's report with each issue at a component said once,
// whichever of its product's names the scanner matched it under (REQ-93).
//
// A match under the component's own name, or made another way, is kept as it
// is and says no other name: the other names add nothing to it. An issue
// matched only under other names is one report naming each of them, the rest
// taken from the match under the first in byte order, so a rescan says the
// same thing whatever order the scanner reported in.
//
// Two matches are one issue where they share an identifier.
func folded(reported []finding.Reported) []finding.Reported {
	type under struct{ component, identifier string }
	own := map[under]bool{}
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
	for _, r := range out {
		for _, identifier := range identifiersOf(r) {
			own[under{r.Component.Identity(), identifier}] = true
		}
	}
	slices.SortStableFunc(copies, func(a, b finding.Reported) int {
		return strings.Compare(a.MatchedNames, b.MatchedNames)
	})
	first := map[under]int{}
	for _, r := range copies {
		component := r.Component.Identity()
		identifiers := identifiersOf(r)
		known, at := false, -1
		for _, identifier := range identifiers {
			known = known || own[under{component, identifier}]
			if i, ok := first[under{component, identifier}]; ok && at < 0 {
				at = i
			}
		}
		if known {
			continue
		}
		if at < 0 {
			at = len(out)
			out = append(out, r)
		} else if !slices.Contains(strings.Split(out[at].MatchedNames, "\n"), r.MatchedNames) {
			out[at].MatchedNames += "\n" + r.MatchedNames
		}
		for _, identifier := range identifiers {
			first[under{component, identifier}] = at
		}
	}
	return out
}

// identifiersOf is every identifier a report states for its issue, folded.
func identifiersOf(r finding.Reported) []string {
	out := make([]string, 0, 1+len(r.Issue.Aliases))
	for _, identifier := range append([]string{r.Issue.Identifier}, r.Issue.Aliases...) {
		out = append(out, strings.ToUpper(strings.TrimSpace(identifier)))
	}
	return out
}
