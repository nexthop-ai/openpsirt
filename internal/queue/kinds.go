// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package queue

// The kinds of work this deployment queues.
//
// Here rather than each in the package that does the work, because the name of
// a job is shared between whoever adds it and whoever claims it, and those are
// deliberately different packages. Kept outside the worker packages, so a
// producer of a job does not import the package that does it for one string.
//
// The strings themselves are stored in the queue table and read by a running
// deployment's rows, so they are not renamed casually: a rename leaves queued
// work nothing claims.
const (
	// Parse names the work an accepted upload leaves behind.
	Parse = "scan.read"
	// Scan names the work of scanning what a build contains.
	Scan = "vulnerability.scan"
	// AssignmentSweep names the work of applying the assignment rules to what
	// is already open.
	AssignmentSweep = "assignment.sweep"
	// Analyze names the work of applying an analyzer's run to its build.
	Analyze = "analysis.apply"
	// Check names the work of checking a replaced branch inventory against
	// the issues published while it was current.
	Check = "inventory.check"
	// Deadlines names the work of rewriting stored deadlines and urgency after
	// a policy change.
	Deadlines = "deadline.rewrite"
	// Label names the work of recording a build's vendors and licenses from
	// the inventory it already shows. Apart from Parse, because the job that
	// read an upload is what its receipt is told from.
	Label = "inventory.label"
)

// Kinds is every kind of work this deployment queues.
//
// For the one reader that asks about all of them rather than about its own: an
// operator looking at what is waiting. The cap is per kind, so a single number
// across the queue would hide the kind that is actually backed up behind the
// two that are not.
func Kinds() []string {
	return []string{Parse, Scan, AssignmentSweep, Analyze, Check, Deadlines, Label}
}
