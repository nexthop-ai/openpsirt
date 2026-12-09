// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strconv"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/distrorecord"
)

func TestAScannerOnAnotherSchemaIsReported(t *testing.T) {
	stated := func(schema int) string {
		// The shape grype v0.122.1 prints for `grype version -o json`.
		return `{"application": "grype", "gitDescription": "v0.122.1", "supportedDbSchema": ` +
			strconv.Itoa(schema) + `, "syftVersion": "v1.57.2", "version": "0.122.1"}`
	}
	for _, c := range []struct {
		what, printed string
		reported      bool
	}{
		{"the schema read", stated(distrorecord.Schema), false},
		{"the next schema", stated(distrorecord.Schema + 1), true},
		{"no schema stated", `{"application": "grype", "version": "0.122.1"}`, true},
		{"nothing printed", ``, true},
	} {
		if err := check(strings.NewReader(c.printed)); (err != nil) != c.reported {
			t.Errorf("%s: reported %v, want reported=%v", c.what, err, c.reported)
		}
	}
}
