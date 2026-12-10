// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

// findingBaseline declares the finding table and its indexes.
//
// A flaw found or reported here is clocked from when it was first rated, on
// windows of its own. A scanned finding runs on the windows every scanned
// finding runs on.
func findingBaseline(t *columnTypes) []string {
	return []string{
		// place_identity is the hashed pair of names — the component and its
		// consumer — which is what a triage decision is keyed on. It is stored
		// rather than derived so a decision can be found without walking the
		// graph of every variant it might apply to.
		`CREATE TABLE "finding" (
			"id"               ` + t.id + `,
			"build_id"        ` + t.ref + ` NOT NULL,
			"kind"             ` + t.kind + ` NOT NULL,
			-- Whether this has been disclosed. Not who may read it: every
			-- request is authenticated either way. Anything unrecognized
			-- reads as undisclosed, so a value added later cannot default
			-- rows that predate it to visible.
			"visibility"       ` + t.kind + ` NOT NULL,
			"vulnerability_id" ` + t.ref + ` NOT NULL,
			"component_id"     ` + t.ref + ` NOT NULL,
			"consumer_id"      ` + t.refNull + ` NULL,
			"occurrence_identity"   ` + t.hash + ` NOT NULL,
			"fix_state"        ` + t.kind + ` NULL,
			-- A scanner reports every version that fixes an issue, and for a
			-- kernel that is a long list.
			"fixed_in"         ` + t.free + ` NULL,
			-- When the fixing version became available. "Fixed upstream
			-- fourteen months ago" is a different conversation from "fixed in
			-- 0.17.0", and it is the one that says whether an upgrade is
			-- overdue or fresh.
			"fixed_at"       ` + t.date + ` NULL,
			-- A finding the build has already argued about is marked, not
			-- dropped: one that simply stopped appearing is
			-- indistinguishable from a scanner fault.
			"suppressed_by"    ` + t.refNull + ` NULL,
			-- What is true of a finding now, alongside when it became true.
			-- A finding open for years outlives whatever record of the change
			-- was kept elsewhere, so it carries its own.
			-- How urgent this is, as one number that sorts. Written when a scan
			-- is applied rather than worked out while reading. A number
			-- computed on read would mean joining every signal it is made of
			-- for every row, on every page of every list.
			--
			-- What it was made of is kept beside it, so a position can be
			-- explained. Reading the signals back out of the packed number
			-- would work and would break silently the first time the weighting
			-- changed.
			-- Named urgency rather than rank because rank is a reserved word
			-- on one of the four engines, which accepted it everywhere else
			-- and refused the table outright there.
			"urgency"           ` + t.ref + ` NOT NULL,
			"urgency_exploited" ` + t.boolean + ` NOT NULL,
			-- Whether somebody here recorded that this product was exploited
			-- through the issue. A band of its own above the one beside it,
			-- because a feed saying the world is being attacked and a person
			-- saying we were are different facts, and only the second is an
			-- incident. The two are never read as one: a report asking which
			-- findings are exploited reads the column it means rather than
			-- the packed number, whose top bands both answer "above the
			-- line".
			"urgency_incident" ` + t.boolean + ` NOT NULL,
			-- When exploitation was learned, which is what an exploited
			-- deadline is counted from.
			--
			-- Recorded rather than derived: an issue that becomes exploited
			-- six months after a finding opened has a deadline of a few days
			-- from the moment it was learned, and counting from the opening
			-- lands it in the past — a deadline nobody could have met.
			-- Nothing else in the row holds that moment, and a recount counts
			-- from it.
			--
			-- Null where the row is not exploited, and null on one that was
			-- marked before this was recorded, which reads as "count from
			-- the opening" because there is nothing better to count from.
			"exploited_learned_at" ` + t.timestamp + ` NULL,
			"urgency_shipped"   ` + t.boolean + ` NOT NULL,
			-- What this place held before, where the version moved and the
			-- issue came with it. Present means somebody bumped this and the
			-- bump did not resolve it, which is aimed at whoever did the bump
			-- rather than at whoever triages.
			"arrived_from"     ` + t.free + ` NULL,
			-- The upstream version this place moved to, where moving is what
			-- closed the finding. The mirror of arrived_from and stored for
			-- the same reason: both versions are in hand only while the scan
			-- is being applied, and afterwards the old component is gone from
			-- the inventory that would have to be asked. Without it a release
			-- note can say a component was upgraded and never say to what.
			"moved_to"         ` + t.free + ` NULL,
			-- Who is dealing with this. Null is nobody, which is a state to be
			-- asked about rather than an absence: work nobody owns is what
			-- falls between people, and it is invisible unless it can be
			-- listed.
			--
			-- Who holds this: a **party**, which is a person or a team, in one
			-- column rather than two. Two columns are right in nine
			-- places and forgotten in the tenth, and the tenth is a list that
			-- quietly omits work.
			--
			-- No foreign key. Nothing is ever deleted — an account is
			-- deactivated and its work released, a team is retired — so what
			-- the constraint would prevent cannot arise.
			"assigned_to"      ` + t.refNull + ` NULL,
			"assigned_at"      ` + t.timestamp + ` NULL,
			-- Which standing rule placed this, where a rule did. A
			-- placement nobody can explain is one nobody can correct, and at
			-- this fan-out there will be thousands of them. No foreign key,
			-- for the reason above: the table is declared later, and a rule is
			-- retired rather than deleted.
			"assigned_by_rule"        ` + t.refNull + ` NULL,
			-- How the scanner reached this, and where that match came from.
			--
			-- A distribution backports fixes without moving the upstream
			-- version: busybox 1.37.0-r14 and 1.37.0-r15 are the same upstream
			-- release and one of them may carry the patch. An advisory for the
			-- package in its own ecosystem counts the release number; a
			-- comparison against a published identifier and an upstream range
			-- cannot, and fires whether or not the distribution has fixed it.
			--
			-- The source is per finding rather than per issue because one
			-- issue reached through two ecosystems has two answers, and the
			-- issue can hold only one — which is how an Alpine package came to
			-- link to Debian's tracker.
			"matched"          ` + t.kind + ` NULL,
			"matched_from"     ` + t.free + ` NULL,
			-- Which body of data answered, as the scanner names it, and the
			-- version range the match fired on. Both are evidence for the
			-- judgment the two columns above ask for rather than a second way
			-- of making it: a range naming no packaging revision, read beside
			-- a version that has one, is the argument in a line.
			--
			-- Free text, and never parsed. Deciding whether a version is
			-- inside a range needs an ordering per ecosystem, which is a
			-- different project; what these are for is a person reading them.
			--
			-- Named around the reserved word rather than quoted past it: a
			-- column called "constraint" is a syntax error the moment any
			-- query names it bare, which SQLite caught here and the other
			-- three would have caught later.
			"matched_in"       ` + t.free + ` NULL,
			"matched_range"    ` + t.free + ` NULL,
			-- The source package the scanner matched this through, in lower
			-- case, where every detail of the match was through it. Null where
			-- the match was on the package's own name or a CPE, which a
			-- correction by source paths never answers.
			"matched_through"  ` + t.name + ` NULL,
			-- When this stops being an embargo, on a finding nobody has
			-- announced. Null on a public one: it is already disclosed, and a
			-- date on it would be a deadline for something that has happened.
			--
			-- Reaching it discloses nothing. It escalates — the finding is
			-- flagged and the people who can act are told — because
			-- publishing embargoed detail on a timer eventually publishes
			-- something nobody was ready for.
			"disclose_at"      ` + t.timestamp + ` NULL,
			-- When this became true, carried on the row rather than reached
			-- through the run that opened it. Not every finding has one: a
			-- flaw somebody recorded by hand was opened by a person. Three
			-- queries reached the run for this timestamp and reached it with
			-- an inner join, which drops a finding that has no run rather
			-- than reporting it — silently, from a trend, a deadline sweep
			-- and an urgency recount at once.
			"opened_at"        ` + t.timestamp + ` NOT NULL,
			-- The run that opened it, where a run did. Null is a finding a
			-- person opened, and it is why the column stopped being required.
			"opened_run_id"    ` + t.refNull + ` NULL,
			-- When it stopped being true, and what closed it. The same
			-- separation the opening has, and for the same reason: a run is
			-- the authority on what it found, so it closes nothing a person
			-- recorded, and a finding whose closure could only be read
			-- through a run was one a person could never close at all.
			"closed_at"        ` + t.timestamp + ` NULL,
			-- When this runs out, worked out from how urgent it is and
			-- counted from when it was first seen. Null where it is on no
			-- clock at all: below the product's triage line, on a release
			-- past end of life, or already answered.
			"due_at"           ` + t.timestamp + ` NULL,
			-- The run that closed it, where a run did. Null with a closed_at
			-- set is a finding a person closed.
			"closed_run_id"    ` + t.refNull + ` NULL,
			-- Who closed it, with no constraint, for the reason assigned_to
			-- above carries.
			"closed_by"        ` + t.refNull + ` NULL,
			-- Why, where a person closed it. Required of them, for the same
			-- reason moving a disclosure date is: a closure with no reason is
			-- a record saying somebody closed it and nothing else, which is
			-- the state keeping a history exists to prevent.
			"closed_note"      ` + t.text + ` NULL,
			"closed_because"   ` + t.kind + ` NULL,
			-- When a recorded flaw was first given a severity in its product,
			-- which is what its deadline counts from (REQ-33). Null on a
			-- scanned row, whose clock runs from its opening, and on a
			-- recorded flaw nobody has rated, which has no clock.
			"rated_at"         ` + t.timestamp + ` NULL,
			-- The lines of the CVE record that state this finding's version
			-- is unaffected, as JSON, where that is why it closed. Kept on
			-- the row because the snapshot the run read is replaced by the
			-- next, and the closure has to stay explicable after it is.
			"unaffected_by"    ` + t.text + ` NULL,
			-- The supplier's statement that answers this finding, where one
			-- does: on a row closed as disclaimed, the statement that closed
			-- it; on an open row, a statement answering it on some routes up
			-- the tree and not on others. A plain reference without a foreign
			-- key: a statement is superseded and never deleted, so the
			-- reference cannot dangle, and a column taking a null and holding
			-- one is added where the table stands on every engine.
			"stated_by"        ` + t.refNull + ` NULL,
			-- The build's claim covering this finding, whatever it says. The
			-- reference above it names only a claim that suppresses; this one
			-- names a claim that the flaw applies as well, which is what
			-- carries the workaround the build published. A plain reference
			-- without a foreign key, for the reason the one above it gives.
			"claimed_by"       ` + t.refNull + ` NULL,
			CONSTRAINT "finding_build_id_fk" FOREIGN KEY ("build_id") REFERENCES "build"("id"),
			CONSTRAINT "finding_vulnerability_id_fk" FOREIGN KEY ("vulnerability_id") REFERENCES "vulnerability"("id"),
			CONSTRAINT "finding_component_id_fk" FOREIGN KEY ("component_id") REFERENCES "component"("id"),
			CONSTRAINT "finding_consumer_id_fk" FOREIGN KEY ("consumer_id") REFERENCES "component"("id"),
			CONSTRAINT "finding_suppressed_by_fk" FOREIGN KEY ("suppressed_by") REFERENCES "suppression"("id"),
			CONSTRAINT "finding_opened_run_id_fk" FOREIGN KEY ("opened_run_id") REFERENCES "scan_run"("id"),
			CONSTRAINT "finding_closed_run_id_fk" FOREIGN KEY ("closed_run_id") REFERENCES "scan_run"("id")
		)` + t.suffix,

		// What is open in a build, with its deadline. The deadline report for
		// one build reads the deadline as a range at the end of this prefix,
		// so the rows of other builds and outside the window are never
		// fetched. Measured on PostgreSQL with one processor, a build of
		// 183,788 open findings in a deployment of 367,577: 256 ms a page
		// through the deployment-wide deadline index, 205 ms through this one.
		`CREATE INDEX "finding_open_idx" ON "finding" ("build_id", "closed_at", "due_at")`,

		// Open findings per component under one target, which the dependency
		// graph walk counts for every component one step below the current
		// one. Measured on a switch operating-system image, 441,108 open
		// findings and 5,270 components directly under one root: 637 ms a
		// count without it, about 56 minutes for one column of one screen,
		// and 0.067 ms a count with it, 0.35 s for the column. The columns
		// are in the order the query binds them: the target is always known,
		// the component is the correlation, and a null close is what open
		// means.
		`CREATE INDEX "finding_component_idx" ON "finding" ("build_id", "component_id", "closed_at")`,

		// Deadlines running out, off an index rather than a scan. It leads with
		// the two columns always compared — a finding that is closed or
		// already answered is not running out of anything — so the deadline
		// itself is the range at the end of a narrow prefix.
		`CREATE INDEX "finding_due_idx" ON "finding" ("closed_at", "suppressed_by", "due_at")`,

		// Finding one issue everywhere it is present, which is what triaging
		// one vulnerability across a portfolio asks for.
		`CREATE INDEX "finding_vulnerability_idx" ON "finding" ("vulnerability_id", "closed_at")`,

		// Carrying a decision forward to the same place elsewhere, and reading
		// the findings a decision is about: a decision names an issue at a
		// place, and the place alone is not selective — one place in a switch
		// image carries every one of the kernel's 4,900 issues, so a lookup by
		// place read 4,900 rows to find the one the decision meant. With the
		// issue beside it the lookup is exact. The prefix still serves what
		// asks by place alone. The build, the kind and the row follow, so the
		// rows of one build after a given row at an occurrence are one range
		// of it, however many builds hold the occurrence.
		//
		// The visibility and the component follow the row, so the effort
		// report reads the findings at each decided occurrence from the index
		// alone, and the columns after the row leave one build's rows after a
		// given row a single range (design-docs/analytics-measurements.md § A
		// twenty-two build estate).
		`CREATE INDEX "finding_occurrence_idx" ON "finding" ("occurrence_identity", "vulnerability_id", "build_id", "kind", "id", "visibility", "component_id")`,

		// Both directions are asked constantly: what one person holds, and what
		// nobody holds. The second is the one that matters and the one a plain
		// index on the column would serve badly, since it is a null lookup.
		`CREATE INDEX "finding_assigned_idx" ON "finding" ("assigned_to", "closed_at")`,

		// Everything the findings list groups by, in one index, so grouping a
		// build's open findings never touches the table. The list is one row
		// per (issue, component) over every open finding in a build, ordered
		// by the worst urgency in the group, and its total is the count of
		// those groups: both read exactly these columns and nothing else. With
		// the index covering them the engine walks it and the table stays
		// cold, which is the part that scales with the image. Measured on a
		// switch operating-system image (240,945 open rows): grouping went
		// from 0.33 s to 0.05 s, and the count from 0.32 s to 0.04 s.
		//
		// The column order is the portable shape: equality columns first
		// (build, open, visibility, kind), then the grouping key, then what the
		// aggregates read. Every engine here can answer the grouping from the
		// index alone in that order; a narrower index on urgency was tried
		// first, and it still cost a table lookup per row for the group key.
		// Every read of findings names the kinds it includes, so an index
		// without the kind costs a table row per finding read.
		//
		// The two exploitation flags are in it because the lists read them
		// rather than the packed number: the number carries both in bands of
		// its own and cannot say which, so every list that names one of them
		// aggregates its column, and a column outside the index is a table
		// row fetched per open finding.
		//
		// Then when each finding opened and why it closed, then who holds it.
		// The backlog trend reads only the first two beside the issue and the
		// build, so it is answered from the index without the table. Measured
		// on PostgreSQL with one processor over 375,843 findings, with those
		// two columns and without them: 578 pages read and 16,500, the trend
		// grouped in the database 88 ms and 172 ms, and the index 4.6 MB and
		// 4.2 MB. The holder is read by every list asking who holds a group,
		// and nothing narrows on it through this index.
		//
		// Then the run that opened a finding, last, so the index holds every
		// column the trend and the burndown reduce one build's findings to
		// moments by: the moments in 0.46 s against 1.5 s without it, for
		// fifteen builds of a real image, 3.6 million findings, on PostgreSQL
		// (design-docs/analytics-measurements.md § Many builds).
		//
		// Then the deadline, so the index holds every column deadline
		// compliance groups a build's findings by, and PostgreSQL answers the
		// rate from the index alone: for 7.9 million findings in 22 builds,
		// 66,445 buffers of the index against 263,188 of the table
		// (design-docs/analytics-measurements.md § Deadline compliance).
		//
		// Then the fix state and the day a fix became available after the
		// deadline, so the burndown and the open count read their moments from
		// the index alone (design-docs/analytics-measurements.md § A
		// twenty-two build estate).
		`CREATE INDEX "finding_group_idx" ON "finding" ("build_id", "closed_at", "visibility", "kind", "vulnerability_id", "component_id", "urgency", "urgency_exploited", "urgency_incident", "opened_at", "closed_because", "assigned_to", "opened_run_id", "due_at", "fix_state", "fixed_at")`,
		// What a run opened, and what it closed, counted per page of receipts.
		// Each count is the distinct issues at components among a build's
		// findings naming the run, at the visibilities a reader may see,
		// leaving out a finding opened and closed by one run. Each index holds
		// every column that count reads, so it reads the rows of the runs asked
		// about and not the table. A run's own screen also reads each
		// finding's rating and exploitation, which neither index holds, so it
		// reads the table.
		// Measured on PostgreSQL over a switch image built nightly for a year,
		// 1,159,943 findings with a hundredth of its packages moving a night:
		// the page of fifty receipts took 510 ms without them, reading every
		// finding of the build, and 74 ms with them. Each index is 21 to 29 MB
		// beside a 306 MB table and takes 0.7 s to build.
		//
		// Each also holds why a finding closed, which tells a check's match
		// apart from a record taken back, so what each upload on a page
		// changed is counted from them: 0.11 s against 0.43 s for a page
		// holding a build's first upload, which opened 379,136 findings, over
		// the fifteen builds above.
		//
		// The group index and these two each hold a column more rather than
		// standing beside a second index, because a second index leading with
		// the build is one the planners weigh for every read of a build:
		// SQLite took one ordered for the trend's grouping for the findings
		// list's, and reached decided occurrences through it rather than by
		// their identity.
		`CREATE INDEX "finding_opened_run_idx" ON "finding" ("build_id", "opened_run_id", "vulnerability_id", "component_id", "visibility", "kind", "closed_run_id", "closed_because")`,
		`CREATE INDEX "finding_closed_run_idx" ON "finding" ("build_id", "closed_run_id", "vulnerability_id", "component_id", "visibility", "kind", "opened_run_id", "closed_because")`,
		// Whether an issue has a flaw recorded here, from the few rows of that
		// kind; through the issue index every finding of the issue is read for
		// its kind.
		`CREATE INDEX "finding_kind_idx" ON "finding" ("kind", "vulnerability_id")`,
		// The open findings at an occurrence, by its identity, the issue and
		// when each closed. On PostgreSQL and SQLite a read from a decision's
		// occurrences reaches the open findings at each by the three together:
		// a kernel's occurrence identity holds every issue in every build,
		// open and closed, and through the occurrence index each open finding
		// is read beside every closed one of its issue and identity. 2.28 s
		// against 0.78 s for the builds a decision of 4,500 occurrences
		// covers, with 2,009,480 findings, on PostgreSQL
		// (design-docs/findings-measurements.md § A kernel's history).
		//
		// Beside the occurrence index rather than widening it, because a
		// statement naming the occurrence, the issue, the build, the kind and
		// the row to follow reads one range of that index; with the closing
		// time between the issue and the build, each term is the occurrence's
		// whole history.
		`CREATE INDEX "finding_open_occurrence_idx" ON "finding" ("occurrence_identity", "vulnerability_id", "closed_at")`,
	}
}

// suppressionBaseline declares a build's own claims, with the subject's name
// folded, the version the claim was made about, the product the subject ships
// inside, the published statement the claim was taken from and the status
// notes it gives, and its index.
func suppressionBaseline(t *columnTypes) []string {
	return []string{
		`CREATE TABLE "suppression" (
			"id"             ` + t.id + `,
			"build_id"      ` + t.ref + ` NOT NULL,
			"identity"       ` + t.hash + ` NOT NULL,
			"vulnerability"  ` + t.free + ` NOT NULL,
			-- The status vocabulary is the exchange format's, not ours, and
			-- its longest word today is longer than a short identifier
			-- column allows. Whatever it adds next is not ours to bound.
			"status"         ` + t.name + ` NOT NULL,
			"justification"  ` + t.free + ` NULL,
			-- The reasoning the claim gives, stored once however many
			-- subjects its statement names. Null where it gave none. A plain
			-- reference without a foreign key: stored reasoning is never
			-- deleted, so the reference cannot dangle.
			"statement_id" ` + t.refNull + ` NULL,
			-- The status notes the claim gives, stored once however many
			-- subjects its statement names, beside the reasoning and never in
			-- its place. Null where it gave none. A plain reference without a
			-- foreign key: stored words are never deleted, so the reference
			-- cannot dangle.
			"notes_id" ` + t.refNull + ` NULL,
			"origin"         ` + t.kind + ` NOT NULL,
			"subject_purl"   ` + t.text + ` NULL,
			"subject_name"   ` + t.free + ` NULL,
			-- The subject's name folded, which a name somebody types is
			-- matched against, for the reason a component's is. The name
			-- beside it is the producer's spelling, which is what is shown.
			"subject_folded" ` + t.name + ` NULL,
			-- The version the claim was made about, where the document stated
			-- one outside the package identifier. A publisher naming no
			-- package states it as the branch its product sits in, and a
			-- claim stored without it covers every version of the name.
			"subject_version" ` + t.free + ` NULL,
			-- The product the subject ships inside, where the document named
			-- one: the package identifier, the name as the producer spelled
			-- it, and the version it was stated at. A claim about a
			-- component inside a product of the build applies beneath that
			-- product and nowhere else. Null where the document named the
			-- subject alone.
			"within_purl"    ` + t.text + ` NULL,
			"within_name"    ` + t.free + ` NULL,
			"within_version" ` + t.free + ` NULL,
			-- The published statement this claim was taken from, where a
			-- document uploaded on its own named the build's root as its
			-- product. A plain reference without a foreign key: a statement
			-- is superseded and never deleted, so the reference cannot
			-- dangle. Null for a claim the build sent with its inventory.
			"stated_by"      ` + t.refNull + ` NULL,
			"opened_scan_id" ` + t.ref + ` NOT NULL,
			"closed_scan_id" ` + t.refNull + ` NULL,
			CONSTRAINT "suppression_build_id_fk" FOREIGN KEY ("build_id") REFERENCES "build"("id"),
			CONSTRAINT "suppression_opened_scan_id_fk" FOREIGN KEY ("opened_scan_id") REFERENCES "scan"("id"),
			CONSTRAINT "suppression_closed_scan_id_fk" FOREIGN KEY ("closed_scan_id") REFERENCES "scan"("id")
		)` + t.suffix,

		`CREATE INDEX "suppression_open_idx" ON "suppression" ("build_id", "closed_scan_id")`,
	}
}

// assessmentBaseline declares the assessment table, with the reason a claim was
// withdrawn where no person withdrew it.
func assessmentBaseline(t *columnTypes) []string {
	return []string{
		`CREATE TABLE "assessment" (
			"id"               ` + t.id + `,
			"vulnerability_id" ` + t.ref + ` NOT NULL,
			-- The product this is a rating for. Recording, agreeing to and
			-- withdrawing one all ask for triage on this product, so the
			-- column is what the authorization is asked about rather than a
			-- label beside it.
			"product_id"       ` + t.ref + ` NOT NULL,
			"severity"         ` + t.kind + ` NOT NULL,
			-- What was published when this was made, kept so a later reader
			-- can see what we were disagreeing with rather than having to
			-- infer it from a feed that has since moved on.
			"published"     ` + t.kind + ` NULL,
			"reasoning"     ` + t.text + ` NOT NULL,
			"state"         ` + t.kind + ` NOT NULL,
			"needs_approval" ` + t.boolean + ` NOT NULL,
			"proposed_by"   ` + t.ref + ` NOT NULL,
			"proposed_at"   ` + t.timestamp + ` NOT NULL,
			"decided_by"    ` + t.refNull + ` NULL,
			"decided_at"    ` + t.timestamp + ` NULL,
			-- Why a claim was withdrawn where no person withdrew it: a merge
			-- of two issues that left another claim standing in the product.
			-- Null for a claim a person withdrew, which "decided_by" names.
			"withdrawn_because" ` + t.text + ` NULL,
			-- The issue this is a claim about, while it is still a live claim:
			-- the same value as "vulnerability_id" until the claim is
			-- withdrawn, and null after. Paired with the product under a
			-- unique constraint that is how "one live claim per issue and
			-- product" is enforced by the database rather than by a check —
			-- null values do not collide in a unique index on any of the four
			-- engines, so any number of withdrawn claims may sit beside the
			-- live one, and two proposals arriving at once cannot both get
			-- through. A read-then-write check is exactly the shape both of
			-- them walk through.
			--
			-- The product is repeated in the pair rather than the constraint
			-- reading "product_id" itself, because the nulls are what release
			-- a withdrawn claim and "product_id" is never null.
			--
			-- No foreign key of its own: "vulnerability_id" already carries
			-- one, and this column is the mechanism that holds the rule
			-- rather than a second reference to the issue.
			"live_vulnerability_id" ` + t.refNull + ` NULL,
			CONSTRAINT "assessment_live_unique" UNIQUE ("live_vulnerability_id", "product_id"),
			CONSTRAINT "assessment_vulnerability_fk" FOREIGN KEY ("vulnerability_id")
				REFERENCES "vulnerability"("id"),
			CONSTRAINT "assessment_product_fk" FOREIGN KEY ("product_id")
				REFERENCES "product"("id"),
			CONSTRAINT "assessment_proposer_fk" FOREIGN KEY ("proposed_by")
				REFERENCES "person"("id"),
			CONSTRAINT "assessment_decider_fk" FOREIGN KEY ("decided_by")
				REFERENCES "person"("id")
		)` + t.suffix,

		// Reading an issue's claims in a product, live and withdrawn alike.
		// What holds the rule that only one of them is live is the unique
		// constraint above, not this.
		`CREATE INDEX "assessment_issue_idx" ON "assessment" ("vulnerability_id", "product_id", "state")`,
		`CREATE INDEX "assessment_waiting_idx" ON "assessment" ("state", "needs_approval")`,
	}
}

// A word somebody put on a finding.
//
// People mark work regardless. At a dozen products and thousands of
// findings they do it with nowhere to put it — inside the reasoning text,
// where nothing can filter on it and an approver reads it as part of the
// argument. A tag is where that goes instead.
//
// No fixed vocabulary, because none is earned. A tag that
// becomes universal is a signal that it should be promoted to a real concept:
// "waiting on vendor" is a state the tool would want to reason about rather
// than a string somebody typed, and inventing the vocabulary first would be
// guessing at which states matter.
//
// At the grain somebody looks at: one issue, in one component, in one
// product. Not per place — a kernel flaw at sixty places is one thing somebody
// is marking — and not per build, because a tag is about the work rather than
// about a release.
func tagBaseline(t *columnTypes) []string {
	return []string{
		`CREATE TABLE "finding_label" (
			"id"               ` + t.id + `,
			"product_id"       ` + t.ref + ` NOT NULL,
			"vulnerability_id" ` + t.ref + ` NOT NULL,
			"component_id"     ` + t.ref + ` NOT NULL,
			-- Matched without regard to capitals and stored normalized, the
			-- way every other name people type is: "Waiting" and
			-- "waiting" are one tag, and a filter that treated them as two
			-- would quietly answer half the question.
			"label"              ` + t.name + ` NOT NULL,
			-- The spelling somebody typed, which is what is shown back.
			"typed"            ` + t.free + ` NOT NULL,
			"added_by"         ` + t.ref + ` NOT NULL,
			"added_at"         ` + t.timestamp + ` NOT NULL,
			CONSTRAINT "finding_label_once" UNIQUE ("product_id", "vulnerability_id", "component_id", "label"),
			CONSTRAINT "finding_label_product_fk" FOREIGN KEY ("product_id") REFERENCES "product"("id"),
			CONSTRAINT "finding_label_issue_fk" FOREIGN KEY ("vulnerability_id") REFERENCES "vulnerability"("id"),
			CONSTRAINT "finding_label_component_fk" FOREIGN KEY ("component_id") REFERENCES "component"("id"),
			CONSTRAINT "finding_label_by_fk" FOREIGN KEY ("added_by") REFERENCES "person"("id")
		)` + t.suffix,

		// What the list filters on: everything in a product carrying a tag.
		`CREATE INDEX "finding_label_named_idx" ON "finding_label" ("product_id", "label")`,
	}
}
