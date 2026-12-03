// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

// componentBaseline declares the component table, with the license and the
// description an inventory declares and the name with its own version taken
// out, and its indexes.
func componentBaseline(t *columnTypes) []string {
	return []string{
		// identity is derived from the component's own content — its package
		// identifier, or its name and version where it has none. Never from an
		// identifier the scan file supplied, which nothing guarantees is
		// stable between builds.
		`CREATE TABLE "component" (
			"id"               ` + t.id + `,
			"identity"         ` + t.hash + ` NOT NULL,
			"purl"             ` + t.text + ` NULL,
			-- The second identifier a component can carry.
			--
			-- The package identifier is what identity is derived from and
			-- what most feeds match on. The platform enumeration is what the
			-- national vulnerability database keys on, and a scanner given
			-- one matches components a package identifier alone misses:
			-- vendor firmware, operating systems, appliances, anything never
			-- published to a package ecosystem. Captured because a real
			-- producer emits it for most of what it ships and a scan file is
			-- not kept once read — data discarded at ingest is recoverable
			-- only by asking the producer to build again.
			--
			-- Deliberately not part of identity: adding a second basis would
			-- move the identity of everything carrying both.
			"cpe"              ` + t.text + ` NULL,
			-- Everything below comes from a scan file, and nothing bounds
			-- what a producer puts in it. A bounded column here means a
			-- legitimate but long value fails the whole scan that carried it.
			"name"             ` + t.free + ` NOT NULL,
			"version"          ` + t.free + ` NOT NULL,
			"upstream_name"    ` + t.free + ` NULL,
			"upstream_version" ` + t.free + ` NULL,
			-- The two names, folded, for matching a name somebody typed.
			--
			-- Bounded, unlike the names they fold: the stored name is
			-- unbounded because nothing bounds what a producer puts in a scan
			-- file, and a bounded column there would fail a whole scan over
			-- one long value. These exist to be looked up, and an index needs
			-- a width — truncated on the way in rather than refused, because
			-- two names agreeing for a hundred and ninety-one characters are
			-- the same name by any reading.
			--
			-- Folded in Go rather than by asking an engine to compare
			-- loosely, because the four do not agree on what that means: a
			-- rule naming a package with a capital in it sweeps on two of
			-- them and not the other two, and nothing reports the difference
			-- because both answers look correct. It also makes the
			-- comparisons use an index, where LOWER(name) cannot — every
			-- routing sweep and every component search was a scan of this
			-- table.
			--
			-- Nullable, because a component with no upstream name recorded
			-- has no folded one either.
			"name_folded"      ` + t.name + ` NULL,
			"upstream_folded"  ` + t.name + ` NULL,
			-- The binary packages one source package was built at one version
			-- share this, and it is what a person acts on: curl, libcurl4t64
			-- and libcurl3t64 are one bump. It groups and does not identify —
			-- identity above is what every record hangs off, and none of them
			-- moves when a producer starts stating a source package it did
			-- not state before. Hashed, so that grouping cannot merge two
			-- source packages by agreeing to an index's bound.
			"fold_key"         ` + t.hash + ` NOT NULL,
			"first_seen_at"    ` + t.timestamp + ` NOT NULL,
			-- What upstream has released, and when we last asked.
			--
			-- Kept because "we have never asked" and "we asked and it has not
			-- moved" are different states: without the third column a
			-- component nobody could look up is indistinguishable from one
			-- that is current. Only for what we build ourselves — for a
			-- distribution package the distribution is the maintainer and its
			-- release date says nothing about the software inside, which is
			-- why these sit on the component rather than being inferred for
			-- everything.
			"latest_version"     ` + t.free + ` NULL,
			"latest_released_at" ` + t.timestamp + ` NULL,
			"latest_checked_at"  ` + t.timestamp + ` NULL,
			-- What the index says the package is, and where it is developed.
			-- Taken where an index serves them and absent where it does not,
			-- which is the ordinary case rather than a half-written row: three
			-- of the four serve a summary and the module proxy serves none,
			-- while all four name an address. Both are somebody else's text, so
			-- the summary is bounded and the address is judged before it is
			-- stored.
			"summary"            ` + t.free + ` NULL,
			"project_url"        ` + t.free + ` NULL,
			-- Who the producer said supplied it: a distribution, a vendor, a
			-- project. From the inventory rather than from an index, and absent
			-- for plenty of it — one producer states it for 759 of the 6,866
			-- components it describes. Not part of identity, because two
			-- producers name it differently or not at all.
			"supplier"           ` + t.free + ` NULL,
			-- The license the inventory declares for it, as the producer
			-- wrote it. Not part of identity, for the reason the supplier
			-- is not: two producers state it differently or not at all.
			"license"            ` + t.free + ` NULL,
			-- What the inventory says the component is, as one line cut to
			-- the width of an index's summary. Shown where no index gave a
			-- summary. Absent where no inventory said.
			"description"        ` + t.free + ` NULL,
			-- The name with its own version taken out, folded, where the
			-- name holds that version: what a count across versions groups
			-- on. Null where the name holds no version, which reads the
			-- folded name.
			"identifying_folded" ` + t.name + ` NULL,
			CONSTRAINT "component_identity_unique" UNIQUE ("identity")
		)` + t.suffix,

		// Not unique: a fold is many components by construction.
		`CREATE INDEX "component_fold_idx" ON "component" ("fold_key")`,

		// What a routing rule and a component search look one up by. The
		// upstream name matters most, because a rule names a source package:
		// that is the key one rule uses to reach every binary package built
		// from it.
		`CREATE INDEX "component_folded_idx" ON "component" ("name_folded")`,

		`CREATE INDEX "component_upstream_folded_idx" ON "component" ("upstream_folded")`,
	}
}

// graphNodeBaseline declares the graph node table, with the identifiers, name
// and version a build states for a component, and its indexes.
func graphNodeBaseline(t *columnTypes) []string {
	return []string{
		`CREATE TABLE "graph_node" (
			"id"             ` + t.id + `,
			"build_id"      ` + t.ref + ` NOT NULL,
			"component_id"   ` + t.ref + ` NOT NULL,
			"is_root"        ` + t.boolean + ` NOT NULL,
			"opened_scan_id" ` + t.ref + ` NOT NULL,
			"closed_scan_id" ` + t.refNull + ` NULL,
			-- The package identifier and the platform enumeration this build
			-- stated for the component, as it stated them. The component row
			-- is shared by every product shipping the package, and a
			-- distribution qualifier or an enumeration one build states is
			-- not what another does. A scanner is given these. Unbounded, as
			-- the component's own are.
			"purl"           ` + t.text + ` NULL,
			"cpe"            ` + t.text + ` NULL,
			-- The source package this build stated the component was built
			-- from, and the version it was built at, as it stated them. The
			-- component row holds what the first report of it stated, and a
			-- source package one product states is not what another does.
			-- A scanner is given these.
			"upstream_name"    ` + t.free + ` NULL,
			"upstream_version" ` + t.free + ` NULL,
			-- The version-control address this build stated the component is
			-- built from, without credentials. An analyzer's result in that
			-- repository is placed on the component.
			"repository"       ` + t.free + ` NULL,
			-- The name and version this build stated for the component, as it
			-- stated them. The component row holds what the first report of
			-- it stated, and a package identifier names one component
			-- whatever version field beside it says. A scanner is given
			-- these, and every screen shows them. Null on a node written
			-- before they were kept, which reads the component's.
			"name"             ` + t.free + ` NULL,
			"version"          ` + t.free + ` NULL,
			-- The stated name folded as the component's is, which a name
			-- somebody types is matched on.
			"name_folded"      ` + t.name + ` NULL,
			-- The source package this build stated, else the stated name,
			-- folded: what an assignment rule's source pattern is matched
			-- on.
			"source_folded"    ` + t.name + ` NULL,
			CONSTRAINT "graph_node_build_fk" FOREIGN KEY ("build_id") REFERENCES "build"("id"),
			CONSTRAINT "graph_node_component_fk" FOREIGN KEY ("component_id") REFERENCES "component"("id"),
			CONSTRAINT "graph_node_opened_fk" FOREIGN KEY ("opened_scan_id") REFERENCES "scan"("id"),
			CONSTRAINT "graph_node_closed_fk" FOREIGN KEY ("closed_scan_id") REFERENCES "scan"("id")
		)` + t.suffix,

		`CREATE INDEX "graph_node_current_idx" ON "graph_node" ("build_id", "closed_scan_id", "component_id")`,
		// Every root a build has had, live or closed. A node is never
		// deleted, so without it that read walks the build's whole history.
		`CREATE INDEX "graph_node_root_idx" ON "graph_node" ("build_id", "is_root", "component_id", "closed_scan_id")`,
		// A typed name is looked up within one build, or the builds of
		// one product.
		`CREATE INDEX "graph_node_name_idx" ON "graph_node" ("build_id", "name_folded")`,
		// A rule's source pattern is looked up within the builds of one
		// product.
		`CREATE INDEX "graph_node_source_idx" ON "graph_node" ("build_id", "source_folded")`,
	}
}

// The dependency graph, and the components in it.
//
// Components are global and deduplicated: the same library at the same version
// is one row however many products ship it. Without that, a component shared
// across a portfolio is stored once per variant per scan, and the row count
// grows with the product catalog rather than with reality.
//
// Nodes and edges are held with validity intervals rather than one set per
// scan. A nightly rebuild changes very little, so recording only what changed
// keeps stored volume tracking change rather than tracking scans.
func graphEdgeBaseline(t *columnTypes) []string {
	return []string{

		`CREATE TABLE "graph_edge" (
			"id"             ` + t.id + `,
			"build_id"      ` + t.ref + ` NOT NULL,
			"parent_id"      ` + t.ref + ` NOT NULL,
			"child_id"       ` + t.ref + ` NOT NULL,
			-- What the producer said this dependency's scope is, in its own
			-- word: a CycloneDX component scope, or an SPDX lifecycle scope
			-- or relationship. Empty where it said nothing, which is most of
			-- it.
			--
			-- A fact about the document received, in the same class as which
			-- scanner found a finding and what it matched on. Nothing reads it
			-- to decide anything: reading "build" as "does not ship" is wrong
			-- for every compiled language, where a build-phase dependency is
			-- routinely linked into the shipped artifact.
			--
			-- Bounded, unlike the columns carrying a producer's free text: the
			-- vocabularies are the two formats' own and their longest word is
			-- short. A producer inventing a longer one has said something
			-- neither format defines, and it is not recorded.
			"kind"           ` + t.kind + ` NOT NULL,
			"opened_scan_id" ` + t.ref + ` NOT NULL,
			"closed_scan_id" ` + t.refNull + ` NULL,
			CONSTRAINT "graph_edge_build_fk" FOREIGN KEY ("build_id") REFERENCES "build"("id"),
			CONSTRAINT "graph_edge_parent_fk" FOREIGN KEY ("parent_id") REFERENCES "graph_node"("id"),
			CONSTRAINT "graph_edge_child_fk" FOREIGN KEY ("child_id") REFERENCES "graph_node"("id"),
			CONSTRAINT "graph_edge_opened_fk" FOREIGN KEY ("opened_scan_id") REFERENCES "scan"("id"),
			CONSTRAINT "graph_edge_closed_fk" FOREIGN KEY ("closed_scan_id") REFERENCES "scan"("id")
		)` + t.suffix,
		`CREATE INDEX "graph_edge_current_idx" ON "graph_edge" ("build_id", "closed_scan_id", "parent_id", "child_id")`,
		`CREATE INDEX "graph_edge_child_idx" ON "graph_edge" ("child_id", "closed_scan_id")`,
	}
}

// imageVersionBaseline declares the image version table, and its index.
//
// A container image is identified by its name, so its node stays open while a
// build rebuilds it. The version each build states for it moves every build,
// and is kept here: one row per version a build stated, open across the scans
// that stated it, the interval a node and an edge carry.
func imageVersionBaseline(t *columnTypes) []string {
	return []string{
		`CREATE TABLE "image_version" (
			"id"             ` + t.id + `,
			"node_id"        ` + t.ref + ` NOT NULL,
			-- What the build stated, as it stated it: the format's version,
			-- empty where it stated none, and the package identifier whole.
			-- Unbounded, as the component's own are.
			"version"        ` + t.free + ` NOT NULL,
			"purl"           ` + t.text + ` NULL,
			"opened_scan_id" ` + t.ref + ` NOT NULL,
			"closed_scan_id" ` + t.refNull + ` NULL,
			CONSTRAINT "image_version_node_fk" FOREIGN KEY ("node_id") REFERENCES "graph_node"("id"),
			CONSTRAINT "image_version_opened_fk" FOREIGN KEY ("opened_scan_id") REFERENCES "scan"("id"),
			CONSTRAINT "image_version_closed_fk" FOREIGN KEY ("closed_scan_id") REFERENCES "scan"("id")
		)` + t.suffix,

		// The open row of each node, and a node's history in order. Every
		// apply reads the open rows of a build's images, through the node.
		`CREATE INDEX "image_version_node_idx" ON "image_version" ("node_id", "closed_scan_id")`,
	}
}

// componentNameBaseline declares the component name table: every name a
// component goes by, folded. Its own name, and the name its package identifier
// gives where that differs. A component keeps the name its first inventory
// gave it, and a statement is stored under the name its identifier gives, so a
// statement reaches a component through this table by one indexed equality
// whichever name it used.
func componentNameBaseline(t *columnTypes) []string {
	return []string{
		`CREATE TABLE "component_name" (
			"id"           ` + t.id + `,
			"component_id" ` + t.ref + ` NOT NULL,
			"name_folded"  ` + t.name + ` NOT NULL,
			CONSTRAINT "component_name_unique" UNIQUE ("name_folded", "component_id"),
			CONSTRAINT "component_name_component_fk" FOREIGN KEY ("component_id") REFERENCES "component"("id")
		)` + t.suffix,
		`CREATE INDEX "component_name_component_idx" ON "component_name" ("component_id")`,
	}
}
