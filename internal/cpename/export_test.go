// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package cpename

// Published is every name the compiled-in list holds.
func Published() []string {
	var out []string
	for name := range joined() {
		out = append(out, name)
	}
	return out
}
