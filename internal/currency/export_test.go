// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package currency

import (
	"testing"
	"time"
)

// The lease length taken inside a pass, for a test that has
// to make one lapse part way through.
//
// Set by Run in production, where the caller states the interval. A test that
// drives Once directly has never set it, and a lease of no length is one that
// has already lapsed.
func Asking(r *Refresher, interval time.Duration) { r.interval = interval }

// MostBody is how much of one document is read, for the test that sends one
// byte more.
const MostBody = mostBody

// Examining lowers the ceiling on how many components one read of the report
// classifies, and puts it back when the test ends.
//
// Exported for the test alone. The arm past the ceiling reports the count as a
// floor rather than as the answer, and reaching it honestly would mean seeding
// twenty thousand components on four engines.
func Examining(t *testing.T, most int) {
	t.Helper()
	was := mostExamined
	mostExamined = most
	t.Cleanup(func() { mostExamined = was })
}

// IndexBounds lowers the bounds on one apt index, its bytes and its distinct
// packages, and puts them back when the test ends.
func IndexBounds(t *testing.T, bytes int64, packages int) {
	t.Helper()
	wasBytes, wasPackages := mostIndexBytes, mostIndexPackages
	mostIndexBytes, mostIndexPackages = bytes, packages
	t.Cleanup(func() { mostIndexBytes, mostIndexPackages = wasBytes, wasPackages })
}

// ReleaseBound lowers the bound on the bytes of a Release file read, and puts
// it back when the test ends.
func ReleaseBound(t *testing.T, bytes int64) {
	t.Helper()
	was := mostReleaseBytes
	mostReleaseBytes = bytes
	t.Cleanup(func() { mostReleaseBytes = was })
}

// MostIndexLine is the longest line of an apt index read.
const MostIndexLine = mostIndexLine
