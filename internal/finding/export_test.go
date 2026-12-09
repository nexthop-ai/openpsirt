// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// FixedBecause is how a closure is said in a release note, for the test.
//
// Exported for the test alone: it is what the note writes beside each line,
// and what is being held is that every closure counting as a fix has words —
// otherwise a reader gets the issue and the component with nothing after them.
func FixedBecause(because Closure) string { return fixedBecause(because) }

// RankCase is the severity ordering as SQL, and WordAt its inverse, for the
// test.
//
// Exported for the test alone: the two are what every list orders by and what
// the upgrade page turns a rank back into, and a mapping that disagrees with
// its own inverse about a band is the defect they were written to end.
func RankCase(over string, otherwise int) string { return rankCase(over, otherwise) }

// WordAt is the severity word a rank stands for.
func WordAt(rank int) string { return wordAt(rank) }

// Exploiting reports whether a packed urgency carries an exploitation signal
// at all, for the test.
//
// Exported for the test alone: the number is written at ingest and read back
// by queries through a threshold, so what the tests hold is that the two
// agree. It says nothing about which of the two signals is on — the number
// cannot, which is why the columns beside it exist.
func Exploiting(urgency int64) bool { return urgency >= exploiting }

// JudgingAfter puts fn between a judgment's early refusals and the
// transaction writing it, for the test.
//
// Exported for the test alone: the condition on the write exists for two
// people judging one claim at the same moment, and the read above it answers
// every input a single caller can produce — so without a way into that window
// the condition can be deleted with the suite green.
func (s *Store) JudgingAfter(fn func()) { s.afterReadingReport = fn }

// PlacingAfter runs fn as a sweep reaches each rule, before the transaction
// placing its work opens.
func (s *Store) PlacingAfter(fn func()) { s.beforePlacing = fn }

// Clock replaces the moment the store reads, for the test.
//
// Exported for the test alone: an identifier and a reference carry the year
// they were minted in, so a test asserting the year has to fix the moment the
// store reads rather than the one the suite happens to run at.
func (s *Store) Clock(now func() time.Time) { s.now = now }

// KindAsked is the kind the list's filter finds a package identifier by, for
// the test: identifiers a producer spells oddly are too many shapes to route
// each through a scan.
func KindAsked(purl string) string { return kindAsked(purl) }

// InternAlone is Intern with every report resolved alone from the database
// and no copy left out, for the test comparing it with resolving a run of
// reports from one read.
func (v *Vulnerabilities) InternAlone(ctx context.Context, reported []Named) (map[string]int64, error) {
	return v.intern(ctx, reported, true)
}

// Absorbed is how many issues the last interning merged into another.
func (v *Vulnerabilities) Absorbed() int { return len(v.absorbed) }

// NewStoreDrawing is a store drawing the identifiers it issues from these
// numbers, in order, repeating the last.
//
// For the test alone: a collision is a one-in-nine-hundred-thousand draw, and
// the redraw it answers cannot be reached by chance.
func NewStoreDrawing(db bun.IDB, numbers ...int64) *Store {
	s := NewStore(db)
	s.draws = func(int64) (int64, error) {
		next := numbers[0]
		if len(numbers) > 1 {
			numbers = numbers[1:]
		}
		return next, nil
	}
	return s
}

// StatedAs is statedAs, for a measurement of what the stated-name half of a
// typed-name filter costs.
func StatedAs(ctx context.Context, db bun.IDB, products []int64, all bool,
	condition string, args ...any) ([]int64, error) {
	return statedAs(ctx, db, products, all, condition, args...)
}

// ChunkRows sets how many findings one chunk of builds holds, so a fixture of a
// few findings a build spans several chunks.
func (s *Store) ChunkRows(n int64) { s.chunkRows = n }

// ListClosingAtMost bounds the issues closing in a scope that remediation binds
// as a list, until the test ends, so a test reaches the subquery past it.
func ListClosingAtMost(t interface{ Cleanup(func()) }, n int) {
	was := mostClosingListed
	mostClosingListed = n
	t.Cleanup(func() { mostClosingListed = was })
}

// PresentBeforeAtMost bounds how many issues one read of the closures before a
// window names, until the test ends, so a test reaches the read after the first.
func PresentBeforeAtMost(t interface{ Cleanup(func()) }, n int) {
	was := presentBeforeIssues
	presentBeforeIssues = n
	t.Cleanup(func() { presentBeforeIssues = was })
}

// PackageToTake is the fix an occurrence a package installed has to take, for
// the test of how an epoch the producer left out is read.
func PackageToTake(installer graph.Component) string { return packageToTake(installer) }
