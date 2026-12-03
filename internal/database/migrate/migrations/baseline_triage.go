// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

// What people decide about findings.
//
// The key is the whole design. A decision is a claim about a combination of
// code rather than about the release it was made in, so it is keyed on what
// that combination is: the product, the issue, the place, and the upstream
// versions of the component and of the thing that pulls it in. Nothing in the
// key names a release, which is what makes a later release inherit a decision
// by looking it up rather than by copying it — no syncing, and nothing to
// drift.
//
// The same key is what makes expiry work without a mechanism of its own. When
// a version moves, the key a finding computes stops matching the key a
// decision was stored under, and the decision simply no longer applies. That
// is why identity here is structural and expiry is version-based and neither
// borrows from the other: overlapping them is how a bump at the top of a build
// invalidates a judgment made about a leaf.
func triageBaseline(t *columnTypes) []string {
	return []string{
		// One proposer's action, which is the unit an approver works
		// at.
		//
		// A judgment about a finding writes one decision per place,
		// and a judgment about many issues writes one per issue and
		// per place. The records underneath stay that fine, because
		// each is keyed and lapses on its own — but the thing a second
		// person reads and agrees to is the action, not its rows.
		// Without an identity for the action the review queue was one
		// card per row, and a finding at sixty-two places was
		// sixty-two identical cards.
		//
		// derived_from names the claim this one came from: the
		// approved claim an extension carries to a new issue, or the
		// claim an approver set some rows aside from when agreeing to
		// the rest . Either way the link is what makes "how many
		// claims rest on this argument" answerable.
		`CREATE TABLE "decision" (
			"id"           ` + t.id + `,
			"kind"         ` + t.kind + ` NOT NULL,
			"proposed_by"  ` + t.ref + ` NOT NULL,
			"proposed_at"  ` + t.timestamp + ` NOT NULL,
			"derived_from" ` + t.refNull + ` NULL,
			-- How the set was narrowed, for a claim recorded over many issues.
			-- Copied from the action rather than read off a row, so a claim
			-- whose rows were all set aside still says how it was found.
			"selected_by"  ` + t.free + ` NULL,
			-- The same question answered by something other than the claimant's
			-- word for it: the text the candidate list was narrowed by, how
			-- many issues that narrowing reached when the claim was written,
			-- and how many were then named.
			--
			-- Prose alone cannot be checked. "Drivers this image does not
			-- build" over a set chosen by ticking everything is
			-- indistinguishable in the record from an honest claim, and what
			-- is asked for is how the set was chosen — which an approver has to
			-- be able to act on. Two counts make it checkable without turning
			-- a sentence into a filter: equal, the claim is exactly what the
			-- narrowing returns; far apart, the sentence does not describe the
			-- set.
			--
			-- Re-run here rather than sent along, for the reason the places
			-- are: a count supplied by the caller is the caller's word twice.
			"selected_where"   ` + t.free + ` NULL,
			"selected_matched" INTEGER NULL,
			"selected_named"   INTEGER NULL,
			-- What the claim says. One act is one argument, so the argument
			-- is here and not once per row underneath: a copy per row could be
			-- revised on its own, returning that row to the queue while the
			-- others said the old thing and the claim read as agreed.
			--
			-- Every one of these was constant across every row of every claim
			-- in the measured deployment. Nothing has ever produced a claim
			-- whose rows differ in any of them.
			"outcome"       ` + t.kind + ` NOT NULL,
			-- Only "not applicable" carries one, and it is required there: the
			-- claim is that something does not affect us, and which of the
			-- recognized reasons it is *is* the claim.
			"justification" ` + t.free + ` NULL,
			-- What actually stops a vulnerability, where a dismissal rests on something
			-- stopping it.
			--
			-- Every other recognized reason for something not applying is a claim about
			-- code, and code is what makes a decision lapse: the version moves, the key
			-- changes, and somebody is asked again. The mitigations-exist reason is
			-- a claim about configuration — a rule, a setting, a service that is not
			-- exposed — which can be removed with no version moving at all. Nothing here
			-- watches configuration, so that claim can go quietly false while the tool
			-- still believes it.
			--
			-- Naming the control does not close that gap, and it is not pretended to. It
			-- is the difference between a claim somebody can go and check and one nobody
			-- can, and it is the justification an auditor asks about first, because the
			-- protection lives outside the software.
			--
			-- Nullable because it belongs to one justification out of five, and because
			-- every claim recorded before this existed has no answer — a column that
			-- demanded one would be asserting something about claims nobody asked.
			"mitigation"    ` + t.text + ` NULL,
			-- Where the work is happening.
			--
			-- A stored link, and nothing is sent to it. A hand-off to a tracker is
			-- two things: a link has no egress at all, needs no
			-- configuration and connects a fix target declared here to the work being done
			-- there, while the half that *sends* is an outbound request a deployment has
			-- to decide to allow. Splitting them is what makes the cheap half
			-- available without that decision.
			--
			-- On the fix target and on the claim, because both are things somebody
			-- does elsewhere: a target is a promise to change code and a claim is a
			-- judgment somebody may be arguing about in a ticket.
			"elsewhere"     ` + t.text + ` NULL,
			-- Set only for a deferral, which is the one outcome that expires
			-- on a date rather than on the code changing.
			"deferred_until" ` + t.date + ` NULL,
			-- Set only where the claim is that the fix is already here: the
			-- package version whoever packages this states it arrived in.
			-- Required there, because that outcome asserts a fact somebody can
			-- check against the packager's own record rather than a judgment,
			-- and one with nothing to check is the one to be most careful of.
			--
			-- Free text rather than a bounded version column: it is never
			-- matched on and never compared, only read by a person.
			"fixed_version"  ` + t.free + ` NULL,
			-- Set only for the two outcomes that promise to act: when the work
			-- will be done, and the version an upgrade moves to.
			--
			-- A deferral's date says when somebody will look again; this one
			-- says when the thing will have happened, after which the scans
			-- say whether it did. Two columns rather than one reused, because
			-- a report asking "what is committed and overdue" must not have to
			-- know which outcome a date belongs to.
			"committed_to"   ` + t.date + ` NULL,
			"upgrade_to"     ` + t.free + ` NULL,
			-- Whom a published statement made from this claim holds for:
			-- anybody shipping the component, or this product's own build. Null
			-- where the claim states none, and the reason it gives decides.
			"scope"          ` + t.kind + ` NULL,
			-- What the current reasoning is. An approval points at one
			-- revision rather than at the claim, so this moving is exactly
			-- what withdraws an approval.
			--
			-- No foreign key: the table it points at is declared below and
			-- points back here, and neither engine that enforces order during
			-- a bulk delete would accept the cycle.
			"revision_id"    ` + t.refNull + ` NULL,
			CONSTRAINT "decision_proposer_fk" FOREIGN KEY ("proposed_by") REFERENCES "person"("id"),
			CONSTRAINT "decision_derived_fk" FOREIGN KEY ("derived_from") REFERENCES "decision"("id")
		)` + t.suffix,

		`CREATE INDEX "decision_derived_idx" ON "decision" ("derived_from")`,

		// One claim about one combination of code.
		//
		// place_identity is the structural half — the hashed pair of
		// names, no versions anywhere in it. The two version columns
		// are the expiry half. Keeping them in separate columns rather
		// than folded into one key is what lets the structural half be
		// looked up on its own, which is how a decision that has
		// lapsed is found again in order to offer its reasoning back
		// to whoever has to re-make it.
		//
		// consumer_upstream_version is absent where the thing above is
		// the product itself, which is excluded from identity and from
		// expiry because its version changes on every build.
		`CREATE TABLE "decision_occurrence" (
			"id"                         ` + t.id + `,
			-- The VEX statement this was started from, where one was.
			-- A citation rather than an application: what the
			-- statement said is never our judgment, and what this records is
			-- that somebody read it before making theirs — which is what makes
			-- "the ground moved under an approved dismissal" a thing anything
			-- can notice. No foreign key, for the reason assigned_to has none:
			-- the table is declared later, and nothing is ever deleted from it.
			"from_statement_id"          ` + t.refNull + ` NULL,
			-- The action this row was written by. Every decision belongs to
			-- one; the claim is what the queue lists and what is approved.
			"decision_id"                   ` + t.ref + ` NOT NULL,
			"product_id"                 ` + t.ref + ` NOT NULL,
			"vulnerability_id"           ` + t.ref + ` NOT NULL,
			"occurrence_identity"             ` + t.hash + ` NOT NULL,
			-- The finding's, carried here so that who may reach a decision is
			-- answered by the row rather than by whoever built the query. A
			-- finding nobody has disclosed is one only a private triager may
			-- argue about, and that has to hold for a report and an export as
			-- much as for reading one.
			"visibility"                 ` + t.kind + ` NOT NULL,
			"component_upstream_version" ` + t.name + ` NULL,
			"consumer_upstream_version"  ` + t.name + ` NULL,
			-- How bad this was judged to be when the claim was made, in
			-- hundredths. Kept with the decision rather than read from the
			-- issue later, because the question a re-affirmation asks is
			-- whether severity has risen *since* — and an issue's severity is
			-- rewritten in place as reports revise it, so reading it now would
			-- always compare a number against itself.
			"severity_centi"             ` + t.ref + ` NULL,
			-- Whether a second person has to agree before this takes effect.
			-- Recorded rather than worked out on each read: most outcomes need
			-- agreement and a short deferral does not, and without somewhere
			-- to keep that, "proposed" would have to mean "in force" for
			-- everything — which makes the review queue decorative.
			"needs_approval"             ` + t.boolean + ` NOT NULL,
			"state"                      ` + t.kind + ` NOT NULL,
			-- Set when an approver sends a claim back for more, and cleared
			-- when the author revises it. Not a state of its own: the claim is
			-- still proposed and still applies to nothing, and what changed is
			-- whose turn it is. A fifth state would have to be reasoned about
			-- everywhere the other four are.
			"sent_back_at"               ` + t.timestamp + ` NULL,
			"proposed_by"                ` + t.ref + ` NOT NULL,
			"proposed_at"                ` + t.timestamp + ` NOT NULL,
			-- When this stopped applying: withdrawn by somebody, or lapsed
			-- because the code moved. Null while it is live. What a finding
			-- reports as its earlier decisions needs the date, and nothing
			-- else recorded one — an approval's withdrawn_at only exists
			-- where somebody had agreed.
			"ended_at"                   ` + t.timestamp + ` NULL,
			-- Who withdrew this row. Null while it stands, where it lapsed, and
			-- on every row withdrawn before v0.13.0 recorded it.
			"ended_by"                   ` + t.refNull + ` NULL,
			-- How the set this claim was part of was narrowed, where it was
			-- one of many recorded in a single action. Kept because "how were
			-- these chosen" is the question asked of a bulk judgment months
			-- later, and the words that narrowed the list are not in the
			-- reasoning: narrowing is how a candidate was found, and the
			-- reasoning is why the claim is true. Null for a claim made on
			-- its own.
			"selected_by"                ` + t.free + ` NULL,
			-- What this decision is a claim about, while it is still a live
			-- claim: the place and both upstream versions, hashed. Set to null
			-- the moment it is withdrawn or lapses, because a decision that no
			-- longer applies is history and must not block a fresh one.
			--
			-- The unique index over it is how "one live decision per code
			-- combination" is enforced by the database rather than by a check
			-- somebody remembers to write. Null values do not collide in a
			-- unique index on any of the four engines, which is what makes a
			-- rule that only applies to *some* rows portable at all — and a
			-- read-then-write check is exactly the shape two proposals
			-- arriving at once both walk through.
			"live_key"                   ` + t.hash + ` NULL,
			CONSTRAINT "decision_occurrence_live_unique" UNIQUE ("live_key"),
			CONSTRAINT "decision_occurrence_decision_fk" FOREIGN KEY ("decision_id") REFERENCES "decision"("id"),
			CONSTRAINT "decision_occurrence_product_fk" FOREIGN KEY ("product_id") REFERENCES "product"("id"),
			CONSTRAINT "decision_occurrence_vulnerability_fk" FOREIGN KEY ("vulnerability_id") REFERENCES "vulnerability"("id"),
			CONSTRAINT "decision_occurrence_proposer_fk" FOREIGN KEY ("proposed_by") REFERENCES "person"("id"),
			CONSTRAINT "decision_occurrence_ender_fk" FOREIGN KEY ("ended_by") REFERENCES "person"("id")
		)` + t.suffix,

		// Found two ways, and both are hot.
		//
		// One index, not two, and it answers both questions asked of it. The
		// exact one is a finding asking whether a decision applies to it,
		// which is every version column matching as well as the structural
		// ones. The other drops the versions and asks "was there ever a
		// decision about this place" — which surfaces the reasoning behind one
		// that has lapsed, so somebody re-making it is not starting from a
		// blank page. That is a lookup on the first three columns, and a
		// B-tree that leads with them answers it with the same seek.
		//
		// A separate index on those three was here and is gone. The argument
		// that kept the narrow index on `finding` — that scanning it reads
		// fewer pages — turns on there being hundreds of thousands of rows to
		// read, and there are thousands of decisions rather than a finding per
		// place.
		`CREATE INDEX "decision_occurrence_applies_idx" ON "decision_occurrence" ("product_id", "vulnerability_id", "occurrence_identity", "component_upstream_version", "consumer_upstream_version")`,
		`CREATE INDEX "decision_occurrence_decision_idx" ON "decision_occurrence" ("decision_id")`,

		// The decisions waiting for a second person, by claim. The review
		// queue groups the waiting decisions by claim, and the waiting ones
		// are a fraction of a table holding every decision ever made. Measured
		// on PostgreSQL with one processor, 33,150 waiting among 133,549, with
		// this index and without it: the queue's page 22 ms and 81 ms, and its
		// count 22 ms and 40 ms.
		`CREATE INDEX "decision_occurrence_state_decision_idx" ON "decision_occurrence" ("state", "decision_id")`,

		// The reasoning, revised and never overwritten.
		//
		// A second person approves specific words. If those words can change
		// afterwards, the second pair of eyes reviewed something that is no
		// longer what stands — which is the whole control gone, silently. So
		// every revision is kept and readable, and an approval names one.
		//
		// Hung off the claim, because one act is one argument. Per decision, a
		// judgment reaching forty-four places held forty-four revisable copies
		// of one sentence: revising one returned that row to the queue and
		// left the other forty-three saying the old thing under a claim that
		// read as agreed.
		`CREATE TABLE "decision_revision" (
			"id"          ` + t.id + `,
			"decision_id"    ` + t.ref + ` NOT NULL,
			"ordinal"     ` + t.ref + ` NOT NULL,
			-- The text as somebody wrote it. Stored as source and never as
			-- rendered output: what is safe to render is a decision made when
			-- it is rendered, and text stored years ago predates rules written
			-- since.
			"body"        ` + t.text + ` NOT NULL,
			"written_by"  ` + t.ref + ` NOT NULL,
			"written_at"  ` + t.timestamp + ` NOT NULL,
			CONSTRAINT "decision_revision_decision_fk" FOREIGN KEY ("decision_id") REFERENCES "decision"("id"),
			CONSTRAINT "decision_revision_author_fk" FOREIGN KEY ("written_by") REFERENCES "person"("id"),
			CONSTRAINT "decision_revision_unique" UNIQUE ("decision_id", "ordinal")
		)` + t.suffix,

		// Who agreed, and to what exactly.
		//
		// Kept rather than reduced to a flag on the decision, because an
		// approval that was later withdrawn is part of the record: it says a
		// second person did once agree, and to which words.
		`CREATE TABLE "decision_approval" (
			"id"           ` + t.id + `,
			"decision_id"     ` + t.ref + ` NOT NULL,
			"revision_id"  ` + t.ref + ` NOT NULL,
			"approved_by"  ` + t.ref + ` NOT NULL,
			"approved_at"  ` + t.timestamp + ` NOT NULL,
			-- Set when the reasoning was revised under it, or when somebody
			-- took the decision back.
			"withdrawn_at" ` + t.timestamp + ` NULL,
			-- Who took it back, which is not who gave it.
			--
			-- A proposer revising their own claim withdraws every agreement
			-- standing on the old words, and with only the approver on the row
			-- the queue reported that back to them as somebody else undoing
			-- their agreement. Null where nothing was withdrawn.
			"withdrawn_by" ` + t.ref + ` NULL,
			-- What a bulk approval was, so undoing one is undoing a batch
			-- rather than hunting for what it touched.
			"batch"        ` + t.hash + ` NULL,
			-- How many findings this claim covered when somebody agreed to
			-- it.
			--
			-- Recorded rather than worked out later, because a decision is a
			-- claim about a combination of code and reaches by matching — a
			-- branch cut next month that still ships the same versions is
			-- covered too, with nobody having acted. Asking what it covers now
			-- answers a different question from what somebody consented to,
			-- and only one of the two can be recovered afterwards. Keeping the
			-- number at the time is what makes "agreed covering six, now
			-- covers sixty-one" a question anybody can ask.
			--
			-- One number rather than the three the interface shows. The split
			-- between here, already-matching and deliberately-carried is how
			-- it is presented; what the record needs is how much was agreed to.
			"covered"      ` + t.ref + ` NULL,
			-- The agreement this one was carried forward from, where it was
			-- carried rather than given.
			--
			-- A re-affirmation states fresh reasoning and stands on the
			-- agreement its predecessor had, which is the whole exemption a
			-- version bump earns. Written as an ordinary approval it said the
			-- earlier approver had agreed, today, to words they have never
			-- seen — so the register, the audit list and the approvals of a
			-- claim all reported an agreement that did not happen. Naming
			-- what it came from is what makes the record true: somebody did
			-- agree, to those words, on that day.
			"carried_from" ` + t.ref + ` NULL,
			-- Nulled rather than blocking, because this is the one key in the
			-- schema that points at its own table and no ordering of deletes
			-- can satisfy it. Nothing deletes an approval — the record is
			-- append-only, and a withdrawn one is marked rather than removed
			-- — so the clause is reached only where a whole table is being
			-- emptied, and there it is the difference between working on two
			-- engines and four.
			CONSTRAINT "decision_approval_carried_fk" FOREIGN KEY ("carried_from")
				REFERENCES "decision_approval"("id") ON DELETE SET NULL,
			CONSTRAINT "decision_approval_decision_fk" FOREIGN KEY ("decision_id") REFERENCES "decision"("id"),
			CONSTRAINT "decision_approval_revision_fk" FOREIGN KEY ("revision_id") REFERENCES "decision_revision"("id"),
			CONSTRAINT "decision_approval_approver_fk" FOREIGN KEY ("approved_by") REFERENCES "person"("id"),
			CONSTRAINT "decision_approval_withdrawer_fk" FOREIGN KEY ("withdrawn_by") REFERENCES "person"("id")
		)` + t.suffix,

		`CREATE INDEX "decision_approval_decision_idx" ON "decision_approval" ("decision_id")`,
		`CREATE INDEX "decision_approval_batch_idx" ON "decision_approval" ("batch")`,

		// Discussion, which is not the reasoning.
		//
		// The obvious mistake is treating all text on a finding as one thing.
		// Annotating an approved decision months later — "re-checked, still
		// true" — is ordinary, and it must not disturb the approval, because
		// an approval that fell over every time somebody added a note would
		// teach people not to add notes.
		//
		// A comment is overwritten when its author edits it, and no history is
		// kept beyond a marker that it happened. That is a deliberate
		// exception to keeping everything: discussion is not the record a
		// decision rests on, and that record is the revisions and the
		// approvals, which are kept in full.
		`CREATE TABLE "decision_comment" (
			"id"          ` + t.id + `,
			"decision_id"    ` + t.ref + ` NOT NULL,
			"body"        ` + t.text + ` NOT NULL,
			"written_by"  ` + t.ref + ` NOT NULL,
			"written_at"  ` + t.timestamp + ` NOT NULL,
			"edited_at"   ` + t.timestamp + ` NULL,
			CONSTRAINT "decision_comment_decision_fk" FOREIGN KEY ("decision_id") REFERENCES "decision"("id"),
			CONSTRAINT "decision_comment_author_fk" FOREIGN KEY ("written_by") REFERENCES "person"("id")
		)` + t.suffix,

		`CREATE INDEX "decision_comment_decision_idx" ON "decision_comment" ("decision_id")`,
	}
}

// What a comment said before it was changed.
//
// An edit keeps what it replaces. A reasoning's
// revisions are kept because an approval points at one revision of the words
// agreed to — and a comment is part of the same record that
// goes public at disclosure, so "what it said before" being
// unrecoverable makes that record readable and not checkable, which is the
// property the whole append-only history exists for.
//
// The previous text, written when it is replaced, rather than every
// version including the current one. The comment row holds what it says now;
// this holds what it stopped saying, which is the part an overwrite loses.
func commentHistoryBaseline(t *columnTypes) []string {
	return []string{
		`CREATE TABLE "decision_comment_revision" (
			"id"         ` + t.id + `,
			"comment_id" ` + t.ref + ` NOT NULL,
			-- Which version this was, counting from one. The current text is
			-- one past the highest here.
			"ordinal"    ` + t.ref + ` NOT NULL,
			-- What it said, as source. Stored the way every other piece of
			-- text somebody typed is: rendering happens on the way out, and
			-- text stored years ago predates rules written since.
			"body"       ` + t.text + ` NOT NULL,
			-- When it stopped saying that. Who wrote it is on the comment: only
			-- its author may change one, so a revision has no separate author.
			"replaced_at" ` + t.timestamp + ` NOT NULL,
			CONSTRAINT "decision_comment_revision_fk" FOREIGN KEY ("comment_id") REFERENCES "decision_comment"("id"),
			CONSTRAINT "decision_comment_revision_once" UNIQUE ("comment_id", "ordinal")
		)` + t.suffix,
	}
}

// One person brought into one undisclosed case.
//
// The grant is on the pair of product and issue, not on the product: a
// collaborator sees that issue everywhere it sits in that product and nothing
// else — not the rest of the embargo list, and not a count of it. The case it
// exists for is the kernel engineer who normally sees only public findings and
// is needed on one embargoed kernel flaw.
//
// It grants reading and arguing, never approving. Two collaborators could
// otherwise satisfy the two people a dismissal on an embargoed finding asks for
// with nobody accountable for the product involved, which is the rule met in
// form and defeated in substance. Approval stays with the pool that already
// held it, so nothing here records a capability.
//
// Withdrawn rather than deleted, like every other grant: who could see an
// embargoed case, and when, is exactly the question asked afterwards. The open
// row carries the pair again so that "one live grant per person per case" is
// enforced by the database rather than by a check somebody remembers — nulls do
// not collide in a unique index on any of the four engines, which is what makes
// a withdrawn row not block a fresh grant.
func collaboratorBaseline(t *columnTypes) []string {
	return []string{
		`CREATE TABLE "case_collaborator" (
			"id"              ` + t.id + `,
			"product_id"      ` + t.ref + ` NOT NULL,
			"vulnerability_id" ` + t.ref + ` NOT NULL,
			"person_id"       ` + t.ref + ` NOT NULL,
			-- Who brought them in. Adding somebody to a case is an access
			-- change and is recorded as one; this is the row's own copy of
			-- the actor, beside the administration trail's.
			"added_by"        ` + t.ref + ` NOT NULL,
			"added_at"        ` + t.timestamp + ` NOT NULL,
			"removed_by"      ` + t.refNull + ` NULL,
			"removed_at"      ` + t.timestamp + ` NULL,
			-- The pair again while the grant stands, null once it is
			-- withdrawn. A column rather than a partial index, because two of
			-- the four engines have no partial index and the unique index over
			-- three columns is the portable spelling of the same rule.
			"live_person_id"  ` + t.refNull + ` NULL,
			CONSTRAINT "case_collaborator_product_fk" FOREIGN KEY ("product_id") REFERENCES "product"("id"),
			CONSTRAINT "case_collaborator_issue_fk" FOREIGN KEY ("vulnerability_id") REFERENCES "vulnerability"("id"),
			CONSTRAINT "case_collaborator_person_fk" FOREIGN KEY ("person_id") REFERENCES "person"("id"),
			CONSTRAINT "case_collaborator_by_fk" FOREIGN KEY ("added_by") REFERENCES "person"("id")
		)` + t.suffix,

		`CREATE UNIQUE INDEX "case_collaborator_live_idx"
			ON "case_collaborator" ("product_id", "vulnerability_id", "live_person_id")`,

		// What a subject is resolved with: every case one person is on, read
		// at sign-in beside their roles.
		`CREATE INDEX "case_collaborator_person_idx"
			ON "case_collaborator" ("person_id", "live_person_id")`,
	}
}

// claimBuildBaseline declares the builds a claim was made on.
//
// A decision is keyed without a build and reaches every build whose versions
// match, so this is the only record of which builds somebody was looking at when
// they made it: the one on screen, and every one they chose beside it. A build
// the claim reaches by lookup is never recorded.
func claimBuildBaseline(t *columnTypes) []string {
	return []string{
		`CREATE TABLE "decision_build" (
			"id"        ` + t.id + `,
			"decision_id"  ` + t.ref + ` NOT NULL,
			"build_id" ` + t.ref + ` NOT NULL,
			CONSTRAINT "decision_build_once" UNIQUE ("decision_id", "build_id"),
			CONSTRAINT "decision_build_decision_fk" FOREIGN KEY ("decision_id") REFERENCES "decision"("id"),
			CONSTRAINT "decision_build_build_fk" FOREIGN KEY ("build_id") REFERENCES "build"("id")
		)` + t.suffix,
	}
}

// statementTextBaseline declares the table a claim's reasoning is stored in,
// once.
//
// A statement naming five thousand components is five thousand claim rows,
// and each gave the same reasoning. The rows point here instead of carrying a
// copy each, and two documents giving the same reasoning share one row.
func statementTextBaseline(t *columnTypes) []string {
	return []string{
		`CREATE TABLE "statement_text" (
			"id"           ` + t.id + `,
			-- The digest of the words, which is what a writer finds the
			-- stored copy by. The words are longer than an index key may be
			-- on some engines.
			"words_digest" ` + t.hash + ` NOT NULL,
			-- What the statement says, cut to the bound a markdown field typed
			-- here is held to.
			"words"        ` + t.text + ` NOT NULL,
			CONSTRAINT "statement_text_digest_unique" UNIQUE ("words_digest")
		)` + t.suffix,
	}
}

// decisionStampBaseline declares the stamp each decision's
// writers match on.
func decisionStampBaseline(t *columnTypes) []string {
	return []string{
		// Changed by a code finding's flaw record resting on the decision, and by
		// revising, withdrawing, approving, setting aside, sending back or
		// undoing the approval of it, each matching the value it read. A write
		// matching none lost a race with another and is taken again, so a
		// flaw record and a withdrawal of the decision it rests on cannot both
		// commit. A decision with no row here holds the stamp zero.
		//
		// A row of its own, which no foreign key points at: InnoDB locks
		// the parent row of every child it checks, so a stamp on the decision
		// row waits on any transaction that inserted a row naming the
		// decision.
		`CREATE TABLE "decision_stamp" (
			"decision_id"    ` + t.ref + ` NOT NULL,
			"stamp"          INTEGER NOT NULL,
			CONSTRAINT "decision_stamp_pk" PRIMARY KEY ("decision_id"),
			CONSTRAINT "decision_stamp_decision_fk" FOREIGN KEY ("decision_id") REFERENCES "decision"("id")
		)` + t.suffix,
	}
}

// sourceCorrectionBaseline declares what a correction by source paths names.
func sourceCorrectionBaseline(t *columnTypes) []string {
	return []string{
		// One row per decision that is a correction by source paths: the
		// package it answers in one product, the source package that package
		// is matched through, and the paths within that source the package
		// is built from, one a line in byte order. The names are held in
		// lower case, which is how a match records the source.
		`CREATE TABLE "source_correction" (
			"id"           ` + t.id + `,
			"decision_id"  ` + t.ref + ` NOT NULL,
			"product_id"   ` + t.ref + ` NOT NULL,
			"package_name" ` + t.name + ` NOT NULL,
			"source_name"  ` + t.name + ` NOT NULL,
			"source_paths" ` + t.text + ` NOT NULL,
			-- When the decision was withdrawn, after which the correction
			-- answers nothing more. Null while it stands.
			"withdrawn_at" ` + t.timestamp + ` NULL,
			CONSTRAINT "source_correction_decision_unique" UNIQUE ("decision_id"),
			CONSTRAINT "source_correction_decision_fk" FOREIGN KEY ("decision_id") REFERENCES "decision"("id"),
			CONSTRAINT "source_correction_product_fk" FOREIGN KEY ("product_id") REFERENCES "product"("id")
		)` + t.suffix,
		// The corrections a scan of one of the product's builds answers by.
		`CREATE INDEX "source_correction_product_idx" ON "source_correction" ("product_id")`,
	}
}

// sourceAnswerBaseline declares the files that justified each occurrence a
// correction by source paths answered.
func sourceAnswerBaseline(t *columnTypes) []string {
	return []string{
		// The files the issue's record listed when the row was written, one
		// a line in byte order. Kept, because the record can change after
		// and the row is answered on what it said then. Withdrawn when the
		// answer stops holding: the moment; what withdrew it, the record
		// (record), a match other than through the source (match) or an
		// incident (incident); and the files the record listed where it
		// was the record, empty where it lists none.
		`CREATE TABLE "source_answer" (
			"id"                     ` + t.id + `,
			"decision_occurrence_id" ` + t.ref + ` NOT NULL,
			"files"                  ` + t.text + ` NOT NULL,
			"withdrawn_at"           ` + t.timestamp + ` NULL,
			"withdrawn_because"      ` + t.kind + ` NULL,
			"withdrawn_on"           ` + t.text + ` NULL,
			CONSTRAINT "source_answer_occurrence_unique" UNIQUE ("decision_occurrence_id"),
			CONSTRAINT "source_answer_occurrence_fk" FOREIGN KEY ("decision_occurrence_id") REFERENCES "decision_occurrence"("id")
		)` + t.suffix,
	}
}
