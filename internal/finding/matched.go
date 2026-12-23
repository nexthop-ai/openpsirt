// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"slices"
	"strings"
)

// NamesJoined is two lists of names, one a line, as one: each name once, in
// byte order.
func NamesJoined(one, other string) string {
	names := strings.Split(one+"\n"+other, "\n")
	slices.Sort(names)
	names = slices.Compact(names)
	return strings.Join(slices.DeleteFunc(names, func(name string) bool { return name == "" }), "\n")
}

// oneReportEach is the reports with a match under other names folded into the
// report of the same issue at the same component (REQ-93).
//
// The scanner's report is folded by the identifiers it states. Two reports
// sharing none can still be one issue, where an earlier scan recorded one
// identifier as a name of the other, and only the issues this deployment holds
// say so. Left apart, the one placed last is the finding stored, and a match
// under the component's own name reads as one under another's.
//
// The report under the component's own name is the one kept. Two under other
// names are one naming both. The issue answers to the identifiers of each, and
// a record's exclusion stands only where every report has one.
func oneReportEach(reported []Reported, vulnerabilities map[string]int64) []Reported {
	type held struct {
		issue     int64
		component string
	}
	at := map[held][]int{}
	out := make([]Reported, 0, len(reported))
	place := func(r Reported, renamed bool) {
		issue, known := vulnerabilities[normalize(r.Issue.Identifier)]
		key := held{issue, r.Component.Identity()}
		if !known || !renamed || len(at[key]) == 0 {
			if known {
				at[key] = append(at[key], len(out))
			}
			out = append(out, r)
			return
		}
		for _, i := range at[key] {
			kept := &out[i]
			if kept.MatchedNames != "" {
				kept.MatchedNames = NamesJoined(kept.MatchedNames, r.MatchedNames)
			}
			if r.Unaffected == "" {
				kept.Unaffected = ""
			}
			aliases := slices.Clone(kept.Issue.Aliases)
			for _, name := range append([]string{r.Issue.Identifier}, r.Issue.Aliases...) {
				if name != kept.Issue.Identifier && !slices.Contains(aliases, name) {
					aliases = append(aliases, name)
				}
			}
			kept.Issue.Aliases = aliases
		}
	}
	for _, r := range reported {
		if r.MatchedNames == "" {
			place(r, false)
		}
	}
	for _, r := range reported {
		if r.MatchedNames != "" {
			place(r, true)
		}
	}
	return out
}
