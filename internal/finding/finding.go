// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/bound"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/queue"
)

// FixState is what upstream has done about an issue.
//
// The three mean different things to whoever is triaging: no fix released, no
// fix scheduled, and a fix being available are separate situations. No fix
// scheduled may be postponed or permanent, and the scanner does not say which:
// one word in a distribution's data covers a fix put off, a fix left to a
// later release and a fix never coming.
type FixState string

const (
	// NoFix means no fix is available.
	NoFix FixState = "none"
	// Unscheduled means upstream has scheduled no fix, for now or for good.
	Unscheduled FixState = "unscheduled"
	// FixedUpstream means a fixed version exists.
	FixedUpstream FixState = "fixed"
	// FixUnknown means nobody said: the scanner gave no answer, or the flaw
	// was recorded here, where nothing reports what upstream did. It is its own answer rather
	// than folded into "no fix": reporting "upstream has released nothing" on
	// the strength of a scanner declining to answer is a claim about the world
	// made out of a gap in a report, and it is the claim a triager would act
	// on. Kept as a state so the rows are reachable: mapped to the empty
	// string, they would belong to no filter value, and the reference image
	// holds thirteen such findings.
	FixUnknown FixState = "unknown"
	// FixMixed is not a state a scan reports. It is what a *group* is where its
	// occurrences disagree, which the list has to be able to say: the list
	// answers per issue and component across builds, and asking what upstream
	// did is asking about the whole group, so a group whose occurrences differ
	// has no single answer. Without a word for it those rows matched no value
	// at all — the same hole the unknown state above was, one level up.
	FixMixed FixState = "mixed"
	// FixAtPackage is a component a package built elsewhere installed, where
	// the scan reports the same issue against that package. The package's
	// finding is the one counted, and its fix state is the one to read.
	FixAtPackage FixState = "at_package"
	// FixAwaitingPackage is a component a package built elsewhere installed,
	// where the scan reports nothing of the issue against that package, and
	// no newer version of the package is known. Where the package's own apt
	// repository lists one, the finding is FixedUpstream in that version of
	// the package instead. It stands until the distribution's record says the
	// version installed is fixed or unaffected, which closes it as unaffected.
	FixAwaitingPackage FixState = "awaiting_package"
)

// FixStates is every word for what upstream has done, in the order the API
// offers them.
func FixStates() []FixState {
	return []FixState{FixedUpstream, NoFix, Unscheduled, FixUnknown, FixMixed,
		FixAtPackage, FixAwaitingPackage}
}

// agreedFixState is what a group's occurrences say upstream did, or FixMixed
// where they do not agree.
//
// Read off both ends of the group rather than off a minimum: a minimum alone
// answers with one of the disagreeing values, so the filter selected the mixed
// set and every row it returned claimed a definite state.
func agreedFixState(least, most string) FixState {
	if least != most {
		return FixMixed
	}
	return FixState(least)
}

// onePackage is the condition, over the occurrences an aggregate reads, that
// every one names the same package to take, or every one names none.
const onePackage = `MIN(COALESCE("f"."fixed_package", '')) = MAX(COALESCE("f"."fixed_package", ''))`

// FixedInAgreed is an aggregate of the fixed version over finding AS "f",
// null where the occurrences name different packages to take, or a package
// beside none: a version of one package beside another, or beside the
// component's own, names a fix nobody offered. FixedPackageAgreed is the
// package beside it, from the same condition, so the two always come from
// the same occurrences.
func FixedInAgreed(aggregate string) string {
	return `CASE WHEN ` + onePackage + ` THEN ` + aggregate + ` END`
}

// FixedPackageAgreed is the package to take FixedInAgreed's version is of,
// empty where it names none.
const FixedPackageAgreed = `CASE WHEN ` + onePackage + ` THEN MIN(COALESCE("f"."fixed_package", '')) ELSE '' END`

// agreedFixedIn is the version upstream fixed it in, or nothing where the
// group's occurrences disagree about whether it did.
//
// Empty rather than the least of them: a version taken from one of two
// disagreeing rows is a fix version attached to a group that does not have one.
func agreedFixedIn(least, most, fixedIn string) string {
	if least != most {
		return ""
	}
	return fixedIn
}

// Closure says why a finding stopped being present.
//
// A finding that closes without a reason is a finding nobody can account for,
// and there is no volume at which "we cannot explain this" stops mattering.
type Closure string

const (
	// Removed means the component left the occurrence, what pulled it in
	// gone or pulling in nothing of its name, and no other version of its
	// name took its place in the build.
	Removed Closure = "removed"
	// Upgraded means the component's upstream version moved at the
	// occurrence.
	Upgraded Closure = "upgraded"
	// Revised means the shipped version changed while the upstream version did
	// not, which is what a carried patch looks like from the outside.
	Revised Closure = "revised"
	// Superseded means the component's version moved and the issue came with
	// it: this row closed, and the same issue is open against the new version.
	//
	// Told apart from Upgraded because they are opposite answers to "was this
	// fixed". Without it a bump that resolved nothing would be recorded as a
	// fix, and the same issue would appear as fixed and as newly present in
	// one release comparison — a document that goes to customers.
	Superseded Closure = "superseded"
	// Unexplained means the component is present and unchanged at the
	// occurrence and the scanner stopped reporting it. It is always flagged and
	// never suppressed.
	Unexplained Closure = "unexplained"
	// Invalid means the record should not have existed: this build never
	// shipped the thing, the entry named the wrong product, it duplicates an
	// issue already tracked, or it is a replaced inventory's check matching an
	// issue later dated after the replacement. The record is taken back rather
	// than the world having changed.
	//
	// It is on a different axis from the rest, with Unaffected. Every other
	// answers "why did this stop being present"; these two say it was never
	// present, so it is neither a resolution nor a disappearance — it does not
	// count toward how fast things are fixed and it appears in no release
	// note, because there is nothing to tell a customer about a build that was
	// never affected.
	//
	// It never means the finding exists but does not apply here. That is
	// sayable already and properly: a triage decision of `not-applicable` with
	// the justification that fits, which a second person agrees to and which
	// exports as VEX. Letting this absorb that case would route dismissals
	// around approval entirely.
	Invalid Closure = "invalid"
	// Fixed means somebody said a flaw they recorded is fixed in this
	// build.
	//
	// The only closure a person writes, and it exists because nothing else
	// can write it: a run is the authority on what it found, and it never
	// found a flaw somebody recorded by hand, so the evidence every other
	// closure here rests on does not exist for this one.
	Fixed Closure = "fixed"
	// Patched means the build declares a patch that fixes this issue in the
	// component as it ships. The code is no longer vulnerable, which is what
	// an upgrade says, and the build's word is applied without being decided
	// again here. The finding opens again once a build stops declaring it.
	Patched Closure = "patched"
	// Unaffected means the issue's CVE record states that the upstream release
	// this occurrence holds is not affected, where the scanner's source matched
	// it from a range that left that statement out; or that the record of the
	// distribution whose package installed the component states that package,
	// at the version installed, fixed or not affected (REQ-31). The closed row
	// keeps the record's lines that said so, and the finding opens again once a
	// run no longer reads them.
	//
	// On the same axis as Invalid: the issue was never present in this
	// release, so it is neither a resolution nor a disappearance, and it is in
	// no release note and no count of how fast things are fixed.
	Unaffected Closure = "unaffected"
	// Disclaimed means a supplier stated that its own product, at the version
	// this build ships, is not affected, and every route up the tree from this
	// occurrence runs through that product (REQ-31); or an upstream this product
	// trusts stated that the component, at the version shipped, is not
	// affected or is fixed, for anybody shipping it (REQ-84). The closed row
	// names the statement, and the finding opens again once a run no longer
	// reads it there.
	//
	// Neither a resolution nor never present. Nothing in the build changed, so
	// it counts toward no fix, and the release is counted as having held the
	// issue, an upstream's word that the component is fixed included: it is a
	// third party's judgment, not a change made here. It is the footing a
	// decision of `not-applicable` stands on, made by somebody else.
	Disclaimed Closure = "disclaimed"
)

// wasOpen is the condition that a row was open at some point.
//
// A finding first seen already patched is recorded closed by the run that
// opened it, so the patch has a row to be read from. It was never open, and
// it is neither opened nor fixed: what counts what a run opened or closed, or
// how long a fix took, leaves it out. It carries no deadline, so no deadline
// can be judged met by it, and it is in no open set a trend or a list reads.
const wasOpen = `("f"."opened_run_id" IS NULL OR "f"."closed_run_id" IS NULL
	OR "f"."opened_run_id" <> "f"."closed_run_id")`

// Closures are every reason a finding stops being open, in the order they are
// offered.
//
// One list, as the sort orders are one list: the enum a caller sees is built
// from this rather than written out again, so a closure added here is
// published and one removed here is gone from the document too.
func Closures() []Closure {
	return []Closure{Removed, Upgraded, Revised, Patched, Superseded, Unexplained, Invalid, Unaffected,
		Disclaimed, Fixed}
}

// MetNothing is what says a finding's deadline was never a deadline: the issue
// was never present, or a supplier stated the product it sits in is not
// affected. A deadline was set while the finding was believed to be work, and
// a row closed for any of these met or missed nothing.
func MetNothing() []Closure {
	return append(NeverPresent(), Disclaimed)
}

// NeverPresent is what says the issue was never in the release at all: a
// record taken back, and a version the issue's record states is unaffected.
// A row closed for either is in no open set a trend reads and in no count of
// which releases held the issue.
func NeverPresent() []Closure {
	return []Closure{Invalid, Unaffected}
}

// Resolving is what counts as an issue actually going away.
//
// The one list of resolving closures; the SQL and the Go both read it, so
// they cannot disagree about a closure added to it. A closure not named here
// is churn or a correction, never progress.
func Resolving() []Closure {
	return []Closure{Removed, Upgraded, Revised, Patched, Fixed}
}

// Resolves reports whether this closure is one of them.
func (c Closure) Resolves() bool {
	for _, each := range Resolving() {
		if c == each {
			return true
		}
	}
	return false
}

// Run is one execution of a scanner over one variant.
type Run struct {
	bun.BaseModel `bun:"table:scan_run,alias:sr"`

	ID      int64 `bun:"id,pk,autoincrement"`
	BuildID int64 `bun:"build_id,notnull"`
	// Scanner, ScannerVersion and DatabaseVersion are what produced this, and
	// RanHere says whether we ran it. Counts are only comparable between
	// products measured the same way, so a report that mixed the two without
	// saying would be a rumor rather than a report.
	Scanner         string     `bun:"scanner,notnull"`
	ScannerVersion  string     `bun:"scanner_version"`
	DatabaseVersion string     `bun:"database_version"`
	RanHere         bool       `bun:"ran_here,notnull"`
	StartedAt       time.Time  `bun:"started_at,notnull"`
	FinishedAt      *time.Time `bun:"finished_at"`
	Failure         string     `bun:"failure"`
	// Caution is what the scanner said while succeeding — a qualification on
	// the answer rather than a reason there is none. Kept apart from Failure
	// because a run that warned and a run that failed are different things,
	// and a column holding either would make them one.
	Caution string `bun:"caution"`
	// RecordsVersion is the CVE record snapshot the run narrowed matches
	// with, as the moment it describes. Empty where it read none, and nothing
	// was narrowed.
	RecordsVersion string `bun:"records_version"`
	// CheckedScanID is the replaced inventory a check run read, absent on a
	// scan of what the build holds.
	CheckedScanID *int64 `bun:"checked_scan_id"`
	// SourcesRecorded says the run recorded the source package each finding
	// it applied was matched through, which every run Begin starts does. A
	// finding whose build last applied a run that did not is not known to
	// hold its source, so its match is unknown.
	SourcesRecorded bool `bun:"sources_recorded,notnull"`
	// ScanID is the upload the run was the first run of its build to read:
	// Read, where no run named it before. Absent on a rescan, on a check,
	// and where what the run read is not known.
	ScanID *int64 `bun:"scan_id"`
	// UploadRecorded says the run recorded which upload it read, which every
	// run Begin starts does. A run stored before names none, and its absent
	// upload says nothing.
	UploadRecorded bool `bun:"upload_recorded,notnull"`
	// Read is the upload whose inventory the run read, as its caller knows
	// it, absent where it is not known. Not stored: Begin names it in ScanID
	// where the run is the first to read it.
	Read *int64 `bun:"-"`
}

// Finding is a vulnerability at an occurrence.
type Finding struct {
	bun.BaseModel `bun:"table:finding,alias:f"`

	ID              int64 `bun:"id,pk,autoincrement"`
	BuildID         int64 `bun:"build_id,notnull"`
	Kind            Kind  `bun:"kind,notnull"`
	VulnerabilityID int64 `bun:"vulnerability_id,notnull"`
	// Visibility says whether this has been disclosed. A vulnerability a
	// scanner found in a shipped component is public knowledge by the time we
	// hear about it; what is not is a finding somebody entered here.
	Visibility  access.Visibility `bun:"visibility,notnull"`
	ComponentID int64             `bun:"component_id,notnull"`
	// ConsumerID is what pulled the component in. Empty where that is the
	// product itself: the root's name differs per variant, so keying on it
	// would break grouping the same finding across variants.
	ConsumerID *int64 `bun:"consumer_id"`
	// OccurrenceIdentity is the hashed pair of names. It is what a decision
	// occurrence is keyed on, so it is stored rather than derived — a decision
	// occurrence has to be findable without walking the graph of every variant
	// it might reach.
	OccurrenceIdentity string   `bun:"occurrence_identity,notnull"`
	FixState           FixState `bun:"fix_state"`
	FixedIn            string   `bun:"fixed_in"`
	// FixedPackage is the operating system package FixedIn is a version of,
	// where the fix to take is a newer version of the package that installed
	// the component (REQ-31); empty where FixedIn is the component's own.
	FixedPackage string `bun:"fixed_package,nullzero"`
	// FixedAt is when that version became available. How long a fix has
	// existed is a different question from which version carries it, and it is
	// the one that says whether an upgrade is overdue or fresh.
	FixedAt *time.Time `bun:"fixed_at"`
	// DueAt is when this has to be answered by: when it was first seen,
	// plus how long something of this urgency may stay open. Stored rather
	// than derived — derived, it costs a pass over every open finding per
	// urgency band, since each band allows a different number of days.
	//
	// It is set when the finding opens and does not move as the finding
	// ages — nothing else would be a deadline. It is recounted on two
	// events, both of which make the stored answer wrong rather than
	// merely old: the policy that sets it changing, and the issue becoming
	// known to be exploited, which is the one signal that decides how long
	// there is. A recount runs from when the change was learned, never
	// from when the finding opened, or a fact arriving late would land a
	// deadline in the past.
	//
	// Null on a finding recorded before this was stored, which reads as
	// "not known" rather than "not due" — a finding with no deadline is
	// left out of what is running out rather than treated as overdue.
	DueAt *time.Time `bun:"due_at"`
	// SuppressedBy is the claim the build made that covers this, where it made
	// one. A covered finding is kept rather than dropped: a finding that
	// simply stopped appearing is indistinguishable from a scanner fault, and
	// that is the bucket nothing is allowed to explain away. A claim that it
	// does not apply marks an open finding; a patch closes it as patched, and
	// the closed row names the patch.
	SuppressedBy *int64 `bun:"suppressed_by"`
	// Rank is how urgent this is, as one sortable number, and the flags beside
	// it are what it was made of that is not already on the row. The rest —
	// the likelihood and the score — belong to the issue and are read from
	// there.
	Urgency       int64 `bun:"urgency,notnull"`
	RankExploited bool  `bun:"urgency_exploited,notnull"`
	// RankIncident is somebody here having recorded that this product was
	// attacked through the issue. Kept beside the flag above rather than
	// folded into it: a feed's word about the world and a person's word about
	// this product are different facts, and a report that names one of them
	// reads the column it means.
	RankIncident bool `bun:"urgency_incident,notnull"`
	// ExploitedLearnedAt is when exploitation was learned, which is what an
	// exploited deadline is counted from.
	//
	// The row carries it because nothing else does: a recount later has to
	// arrive at the same deadline the learning wrote, and counting from the
	// opening moves it back to a date that may already be in the past. Null
	// where the row is not exploited.
	ExploitedLearnedAt *time.Time `bun:"exploited_learned_at"`
	// RatedAt is when a recorded flaw was first given a severity in its
	// product, which is what its deadline is counted from. Nil on a scanned
	// row, whose clock runs from the opening, and on a recorded flaw nobody has
	// rated, which carries no deadline.
	RatedAt     *time.Time `bun:"rated_at"`
	RankShipped bool       `bun:"urgency_shipped,notnull"`
	// AssignedTo is who is dealing with this, and AssignedAt is when they were
	// given it. Absent means nobody, which is a state worth being able to ask
	// about rather than an empty column: work nobody owns is the thing that
	// falls between people.
	//
	// Held per finding rather than per group, because the rows are what
	// everything else is keyed on — but it is set for a whole group at once,
	// since assigning one occurrence of an issue and not another is not something
	// anybody means to do.
	AssignedTo *int64     `bun:"assigned_to"`
	AssignedAt *time.Time `bun:"assigned_at"`
	// ArrivedFrom is the upstream version this occurrence held before, recorded
	// only where the version moved and the issue came with it. Its presence is
	// the statement that somebody bumped this and the bump did not resolve it;
	// its value is what they bumped from, so saying so needs no second query.
	ArrivedFrom string `bun:"arrived_from"`
	// MovedTo is the upstream version this occurrence moved to, where moving is
	// what closed the finding. Set on close rather than worked out later: the
	// component that carried the issue is gone from the inventory by then, so
	// the pair of versions exists only while the scan is being applied — the
	// same reason ArrivedFrom is written on the way in.
	MovedTo string `bun:"moved_to"`
	// Matched says how the scanner reached this finding, and it is the
	// difference between "the people who package this said so" and "the
	// upstream version looks vulnerable and nobody has said otherwise".
	Matched Matched `bun:"matched"`
	// MatchedFrom is where this match came from, which is not always where the
	// issue is written up: one issue reached through two ecosystems has two
	// answers and the issue can hold only one. Empty where the scanner said
	// nothing.
	MatchedFrom string `bun:"matched_from"`
	// MatchedIn is which body of vulnerability data answered, as the scanner
	// names it — an ecosystem's own advisories against the national database's
	// identifiers. Finer than Matched, which is two words, and the difference
	// between the two is the whole of what a distribution's package needs
	// asking about.
	MatchedIn string `bun:"matched_in"`
	// MatchedRange is the version range the match fired on.
	//
	// The evidence for the decision the match kind asks for rather than a
	// second way of making it: a range that names no packaging revision,
	// read beside a version that has one, is the whole argument in one
	// line. Recorded as the scanner wrote it and never parsed — comparing
	// a version against a range needs an ordering per ecosystem, which is
	// a different project.
	MatchedRange string `bun:"matched_range"`
	// MatchedThrough is the source package the scanner matched this through,
	// in lower case, where every detail of the match was through it. Empty
	// where the match was on the package's own name or a CPE.
	MatchedThrough string `bun:"matched_through,nullzero"`
	// MatchedNames is the other names the vulnerability database files the
	// component's product under that this was matched under, one a line in
	// byte order (REQ-93). Empty where the match was under the component's own
	// name or made another way.
	MatchedNames string `bun:"matched_names,nullzero"`
	// DiscloseAt is when the embargo on this ends, on a finding nobody has
	// announced. Nil on a disclosed one, which is already public.
	//
	// Reaching it discloses nothing. Publishing embargoed detail because a
	// timer expired is the wrong default in both directions: if the fix is
	// not ready, disclosing anyway is a decision a person makes, and
	// automatic publication eventually publishes something nobody was
	// ready for. What the date does is escalate.
	DiscloseAt *time.Time `bun:"disclose_at"`
	// OpenedAt is when this became true. Carried here rather than reached
	// through the run, because not every finding has a run: one somebody
	// recorded by hand was opened by a person, and everything that asks when a
	// finding opened has to be able to answer for it.
	OpenedAt time.Time `bun:"opened_at,notnull"`
	// OpenedRunID is the run that opened it, where one did. Nil is a finding a
	// person opened.
	OpenedRunID *int64 `bun:"opened_run_id"`
	// ClosedAt is when it stopped being true, and nil is open. The same
	// separation the opening has, for the same reason and then one more: a run
	// closes nothing a person recorded — it is the authority on what it found,
	// and it found none of that — so with closure readable only through a run,
	// a finding somebody recorded by hand could never be closed at all.
	ClosedAt *time.Time `bun:"closed_at"`
	// ClosedRunID is the run that closed it and ClosedBy the person who did.
	// Exactly one of them is set on a closed finding: a scan closing what it
	// no longer sees, or somebody saying a flaw they recorded is fixed.
	ClosedRunID *int64 `bun:"closed_run_id"`
	ClosedBy    *int64 `bun:"closed_by"`
	// ClosedNote is why, where a person closed it. Required of them: a
	// closure with no reason is a record saying somebody closed it and
	// nothing else — and what is required is published, on the register
	// beside the category and the date, because the refusal is a promise to
	// whoever typed it that the sentence goes somewhere.
	ClosedNote    string  `bun:"closed_note"`
	ClosedBecause Closure `bun:"closed_because"`
	// UnaffectedBy is the record lines that closed this as unaffected, as
	// JSON: the issue's CVE record's, or those of the distribution whose
	// package installed the component, in the same shape. Empty on every
	// other row.
	UnaffectedBy string `bun:"unaffected_by"`
	// StatedBy is the supplier's statement answering this finding. On a row
	// closed as disclaimed it is the statement that closed it. On an open row
	// it is a statement answering the finding on some routes up the tree and
	// not on others: the row stays open for the routes nobody has answered,
	// and is not work while it does.
	StatedBy *int64 `bun:"stated_by"`
	// ClaimedBy is the build's claim covering this finding, whatever it says.
	// Where the claim suppresses it is the claim SuppressedBy names; where it
	// says the flaw applies it is the claim carrying the build's workaround,
	// which suppresses nothing and leaves the finding work.
	ClaimedBy *int64 `bun:"claimed_by"`
}

// Reported is one issue a scanner reported against one component.
//
// It names a package at a version and stops there. Where that package sits is
// not something a scanner can know, because it never saw the graph.
type Reported struct {
	Issue     Named
	Component graph.Described
	FixState  FixState
	FixedIn   string
	// FixedAt is when the fixing version became available, where the report
	// says. "Fixed upstream fourteen months ago" is a different conversation
	// from "fixed in 0.17.0", and it is the one that decides whether an
	// upgrade is overdue or fresh.
	FixedAt *time.Time
	// Matched is how the scanner reached this, and MatchedFrom is where that
	// match came from. Kept because the two ways of reaching a finding mean
	// different things about a distribution's package.
	Matched      Matched
	MatchedFrom  string
	MatchedIn    string
	MatchedRange string
	// MatchedThrough is the source package the scanner matched this through,
	// in lower case, where every detail of the match was through that source.
	// Empty where the match was on the package's own name or a CPE.
	MatchedThrough string
	// MatchedNames is the other names of the component's product this was
	// matched under, one a line in byte order, each a CPE's vendor and
	// product, its part in front where the two are the component's own. Empty
	// where its own name was enough.
	MatchedNames string
	// MatchedUnder is every other name this was matched under, written the
	// same way, whether or not its own name matched too. It is what the
	// issue's record is read under, and is never stored.
	MatchedUnder string
	// Unaffected is the CVE record lines stating that the component's
	// upstream release is not affected, as JSON, where a record says so.
	// Present means the run closes the finding rather than opening it.
	Unaffected string
	// RecordRead says the issue's CVE record was asked for its files, and
	// RecordFiles is the files it lists. Unread, what is held about the
	// issue's files is left as it is; read and empty, the issue lists none.
	RecordRead  bool
	RecordFiles []string
}

// Applied describes what a run changed.
type Applied struct {
	Opened int
	Closed int
	// Unexplained counts findings that closed with the component present and
	// unchanged at the occurrence. Always reported, never suppressed.
	Unexplained int
	// Updated counts findings that were already open and whose details moved —
	// a fix becoming available, or the build answering them. Somebody waiting
	// for a fix is waiting for exactly this.
	Updated int
	// Suppressed counts findings the build has argued do not apply. They are
	// open and visible; they are not work anybody has to do.
	Suppressed int
	// Patched counts findings a patch the build declares closed on this run,
	// including those recorded closed on first sight.
	Patched int
	// Unaffected counts findings closed on this run because the issue's CVE
	// record, or the installing package's distribution record, states the
	// version is unaffected, including those recorded closed on first sight.
	Unaffected int
	// Disclaimed counts findings closed on this run because a supplier stated
	// its product is not affected, including those recorded closed on first
	// sight.
	Disclaimed int
	// ClaimsReaching and ClaimsReachingNothing say how many of the build's
	// arguments landed on something it ships. One that reached nothing means a
	// finding the build believes it answered comes back as noise, and nothing
	// distinguishes that from a finding nobody has looked at.
	ClaimsReaching        int
	ClaimsReachingNothing int
	// Unplaced counts issues reported against something the build does not
	// contain. A report that does not match the inventory it was produced from
	// is worth seeing rather than quietly discarding.
	Unplaced int
	// Merged counts issues the report showed to be one with another held
	// separately, and merged into it.
	Merged int
	// Displaced is the records a merge took out of force because one under
	// the other name said something different in the same product: a live
	// decision at the same occurrence, a rating claim, or a record of being
	// attacked. The product's triagers are told.
	Displaced []Displaced
	// Withdrawn is the decision occurrences of standing corrections a merge
	// withdrew, in any product, because the issue is matched another way than
	// the correction names. Whoever proposed each is told.
	Withdrawn []int64
}

// OccurrenceIdentity keys a component under the thing that pulled it in, each
// named by its identifying name (graph.IdentifyingName).
//
// Names only, never versions: a version in the key would lapse every decision
// the next time anything was rebuilt, and a name holding its own version has
// it taken out for the same reason. Where a component sits directly under
// the product, its name stands alone, because the product's name differs per
// variant and including it would stop the same occurrence being recognized across
// them.
func OccurrenceIdentity(component, consumer string) string {
	basis := strings.TrimSpace(component)
	if c := strings.TrimSpace(consumer); c != "" {
		basis = c + "\x00" + basis
	}
	sum := sha256.Sum256([]byte(basis))
	return hex.EncodeToString(sum[:])
}

// Store records what runs find.
type Store struct {
	db bun.IDB
	// pool is the same handle where this store was built over one, and
	// nothing where it was built over a transaction.
	//
	// Kept for the one read that streams its rows rather than filling a
	// slice: bun hangs the row mapper off the pooled handle rather than off
	// the interface every other query here goes through. It is a read on the
	// export path, which is never inside somebody else's transaction.
	pool *bun.DB
	now  func() time.Time
	// reach is how many places in one build an assignment rule's pattern may
	// name, or zero for the shipped number. Carried on the store so a test can
	// bring it down to a fixture rather than building a fixture up to it.
	reach int
	// binaryColumns is how many binaries' counts ride the pass over a source
	// package's occurrences, or zero for the shipped number. Carried on the store
	// so a test can bring it down to a fixture.
	binaryColumns int
	// chunkRows is how many findings one chunk of builds holds before the next
	// starts, or zero for the shipped number. Carried on the store so a test can
	// bring it down to a fixture's few findings a build.
	chunkRows int64
	// presentBeforeIssues is how many issues one read of the closures before a
	// trend's window names, or zero for the shipped number. Carried on the
	// store so a test can bring it down to a fixture's few hundred issues.
	presentBeforeIssues int
	// askClosing has remediation ask the issues closing in a narrowed scope as
	// a subquery whatever their number. Carried on the store so a test reaches
	// the subquery with a fixture's one issue.
	askClosing bool
	// draws is the source the identifiers this store issues are drawn from,
	// or nothing for the unguessable one. Carried on the store so a test can
	// fix the sequence a collision is drawn again from.
	draws drawing
	// afterReadingReport runs between a judgment's early refusals and the
	// transaction writing it, so a test can put another writer in that window. The
	// window is the whole of what the condition on the write is for, and
	// waiting for two callers to land in it by themselves is a test that
	// passes by not racing.
	afterReadingReport func()
	// beforePlacing runs as a sweep reaches one rule, ahead of the transaction
	// that places its work, so a test can retire the rule there.
	beforePlacing func()
	// sweeps is the queue a write opening work asks to place it on, or nothing
	// where the caller places nothing: a tool or a test applying a fixture.
	sweeps *queue.Queue
	// distributions answers what a distribution's record says of an issue at
	// one of its packages, or nothing where no record is read: a tool or a
	// test applying a fixture.
	distributions Distributions
}

// NewStore returns a store over db.
func NewStore(db bun.IDB) *Store {
	pool, _ := database.Handle(db)
	return &Store{db: db, pool: pool, now: func() time.Time { return time.Now().UTC() }}
}

// At makes every moment the store reads the one given: a deadline passed, a
// release past its end of life, a date that has run out. For a file read a
// page at a time, where each page read at its own moment can sort a row into
// a page already written.
func (s *Store) At(moment time.Time) *Store {
	moment = moment.UTC()
	s.now = func() time.Time { return moment }
	return s
}

// Sweeping has every write that opens work queue its product's assignment
// sweep on q (Arrived).
func (s *Store) Sweeping(q *queue.Queue) *Store {
	s.sweeps = q
	return s
}

// Distributing has every scan applied ask d what a distribution's record says
// of an issue at a package it installed (REQ-31).
func (s *Store) Distributing(d Distributions) *Store {
	s.distributions = d
	return s
}

// Begin records that a scanner is about to run, naming the upload it read
// where it is the first run of its build to read it.
func (s *Store) Begin(ctx context.Context, run Run) (*Run, error) {
	run.StartedAt = s.now().Truncate(time.Microsecond)
	run.SourcesRecorded = true
	run.UploadRecorded = true
	run.ScanID = nil
	if run.Read != nil && run.CheckedScanID == nil {
		first, err := s.firstToRead(ctx, run.BuildID, *run.Read)
		if err != nil {
			return nil, err
		}
		if first {
			run.ScanID = run.Read
		}
	}
	if _, err := s.db.NewInsert().Model(&run).Exec(ctx); err != nil {
		return nil, fmt.Errorf("record the start of a scan run: %w", err)
	}
	return &run, nil
}

// LastRecordsVersion is the newest CVE record snapshot any run against a build
// read, or empty where none ever read one.
//
// Any run, finished or not and failed or not: one that applied what a record
// closed and then failed has still closed it, and a later run that read none
// does not undo that.
func (s *Store) LastRecordsVersion(ctx context.Context, buildID int64) (string, error) {
	var runs []Run
	err := s.db.NewSelect().Model(&runs).
		Column("records_version").
		Where(`"build_id" = ?`, buildID).
		Where(`"records_version" <> ?`, "").
		Order("id DESC").
		Limit(1).
		Scan(ctx)
	if err != nil {
		return "", fmt.Errorf("read what this build was last scanned with: %w", err)
	}
	if len(runs) == 0 {
		return "", nil
	}
	return runs[0].RecordsVersion, nil
}

// UnstatedFailure is what a run's failure reads as where its cause is not one
// to publish.
const UnstatedFailure = "the scan could not be completed"

// Finish records that a run ended, what produced it, and why it went wrong if
// it did.
//
// The versions arrive here rather than at the start because they are the
// scanner's answer, not our question: what it says it is and what data it
// matched against are known once it has run. A finding that appeared or
// vanished because either moved is unexplainable without them.
//
// The failure is served on the receipt to the key that sent the scan, so it
// passes the one test for publishing an error's text: a scanner's own words,
// which the scanner adapter states as a refusal because they are what tells a
// producer why, are kept, and every other cause is recorded as
// UnstatedFailure. A database or driver error carries the statement and the
// address a connection dialed, and a file system or network error the path or
// endpoint it reached; the cause is in the log the job's settling writes.
func (s *Store) Finish(ctx context.Context, runID int64, version, databaseVersion,
	caution string, cause error) error {

	done := s.now().Truncate(time.Microsecond)
	failure := ""
	switch {
	case cause == nil:
	case database.Publishable(cause):
		failure = cause.Error()
	default:
		failure = UnstatedFailure
	}
	// A scanner writes what it likes to standard error, and the failure and
	// the caution quote it. A run whose end cannot be recorded stays open.
	_, err := s.db.NewUpdate().Model((*Run)(nil)).
		Set(`"finished_at" = ?`, done).Set(`"failure" = ?`, bound.Text(failure)).
		Set(`"caution" = ?`, bound.Text(caution)).
		Set(`"scanner_version" = ?`, bound.Text(version)).Set(`"database_version" = ?`, bound.Text(databaseVersion)).
		Where(`"id" = ?`, runID).Exec(ctx)
	if err != nil {
		return fmt.Errorf("record the end of scan run %d: %w", runID, err)
	}
	return nil
}

// Holding is the upload a build's inventory was last applied from, absent
// where none was or where that upload failed after it was applied.
func (s *Store) Holding(ctx context.Context, buildID int64) (*int64, error) {
	var held []*int64
	if err := s.db.NewSelect().TableExpr(`"build" AS "b"`).
		Join(`JOIN "scan" AS "sc" ON "sc"."id" = "b"."last_scan_id"`).
		ColumnExpr(`"b"."last_scan_id"`).
		Where(`"b"."id" = ?`, buildID).
		Where(`"sc"."status" <> ?`, "failed").Scan(ctx, &held); err != nil {
		return nil, fmt.Errorf("read the upload build %d holds: %w", buildID, err)
	}
	if len(held) == 0 {
		return nil, nil
	}
	return held[0], nil
}

// firstToRead reports whether no run of a build read an upload before. A run
// that did not fail named it, or a run stored before runs named what they read
// started after it arrived and may have read it. A run that started before an
// upload arrived cannot have read it, and a failed run applied nothing it read,
// so the run after it names the upload again.
func (s *Store) firstToRead(ctx context.Context, buildID, scanID int64) (bool, error) {
	named, err := s.db.NewSelect().TableExpr(`"scan_run" AS "r"`).
		Where(`"r"."scan_id" = ?`, scanID).
		Where(`("r"."failure" IS NULL OR "r"."failure" = '')`).Exists(ctx)
	if err != nil {
		return false, fmt.Errorf("read whether a run named upload %d: %w", scanID, err)
	}
	if named {
		return false, nil
	}
	unrecorded, err := s.db.NewSelect().TableExpr(`"scan_run" AS "r"`).
		Where(`"r"."build_id" = ?`, buildID).
		Where(`"r"."started_at" >= (SELECT "sc"."received_at" FROM "scan" AS "sc" WHERE "sc"."id" = ?)`, scanID).
		Where(`"r"."upload_recorded" = ?`, false).
		Where(`"r"."checked_scan_id" IS NULL`).Exists(ctx)
	if err != nil {
		return false, fmt.Errorf("read whether an earlier run read upload %d: %w", scanID, err)
	}
	return !unrecorded, nil
}
