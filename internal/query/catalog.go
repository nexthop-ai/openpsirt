// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// Package query is the language charts are drawn from: a query names a
// measure, breakdowns and filters from a catalog, is checked against it, and
// is translated into one statement that carries the reader's visibility.
//
// Nothing in a query is SQL. Every name is looked up in the catalog, every
// expression and join a statement holds is written here, and every value a
// query carries is bound as a parameter (REQ-66).
package query

import (
	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/rating"
)

// Kind is the kind of value a column holds.
type Kind string

const (
	// Text is a word or a name.
	Text Kind = "text"
	// Boolean is true or false.
	Boolean Kind = "boolean"
	// Count is a whole number of things counted.
	Count Kind = "count"
	// Date is a day, written as 2026-03-31.
	Date Kind = "date"
)

// Kinds is every kind a column may hold, in the order a client reads them.
func Kinds() []Kind { return []Kind{Text, Boolean, Count, Date} }

// Measure is a number a query asks for over every group.
type Measure struct {
	Name        string
	Label       string
	Description string
	// Supports is the breakdowns this measure may be grouped by.
	Supports []string
	// count is the aggregate over the first level's rows, read as
	// "grouped": over each component row, or with identity over each
	// identifying name, counting only the rows a condition keeps where one
	// is given.
	count func(identity bool, when string) string
}

// sumOf counts by summing a column of the first level's rows, or one for
// each row where the column is empty.
func sumOf(column string) func(bool, string) string {
	return func(_ bool, when string) string {
		if column == "" {
			column = "1"
		}
		if when == "" {
			if column == "1" {
				return `COUNT(*)`
			}
			return `COALESCE(SUM(` + column + `), 0)`
		}
		return `COALESCE(SUM(CASE WHEN ` + when + ` THEN ` + column + ` ELSE 0 END), 0)`
	}
}

// distinctOf counts the distinct values of a column of the first level's
// rows, or of another where the first level groups by identifying name.
func distinctOf(column, identified string) func(bool, string) string {
	return func(identity bool, when string) string {
		of := column
		if identity && identified != "" {
			of = identified
		}
		if when == "" {
			return `COUNT(DISTINCT ` + of + `)`
		}
		return `COUNT(DISTINCT CASE WHEN ` + when + ` THEN ` + of + ` END)`
	}
}

// Field is a fact about a finding a query may break down by, filter on, or
// both.
type Field struct {
	Name        string
	Label       string
	Description string
	Kind        Kind
	// Values is every value a closed field takes, in the order a chart
	// draws them. Empty for an open field.
	Values []string
	// Breakdown and Filter say how a query may use the field.
	Breakdown bool
	Filter    bool
	// NeedsProduct is a field whose values repeat across products: two
	// products may each hold a branch called main. A query breaking down by
	// it or filtering on it names exactly one product in a product filter.
	NeedsProduct bool
	// One is a filter naming exactly one value, as a selection over time
	// takes it.
	One bool
	// Excludes is a filter that may leave its values out, keeping the rest.
	Excludes bool
	// Wildcard is a filter whose value ending in `*` chooses every value
	// starting with the text before it.
	Wildcard bool
	// components is a filter on component names, which reads the names
	// builds stated as well as the component rows'.
	components bool
	// Typed is a filter value kept as typed, trimmed, where the name it is
	// resolved by is matched exactly.
	Typed bool
	// Needs is a filter only meaningful beside a filter on another field,
	// which it refines.
	Needs string
	// Counted is a field a count's own FILTER may name: one whose value is
	// fixed for each thing the table counts, so a condition on it picks
	// whole rows of the count.
	Counted bool
	// Leads is a field every query of its table breaks down by first.
	Leads bool
	// Labels is the words a screen shows each value by, keyed by the value
	// as the answer writes it, true and false included; empty for a field
	// whose values are names.
	Labels map[string]string
	// AndWorse is a severity filter keeping a band and every worse one, as
	// a burndown narrows: its values are the worst bands down to the least
	// kept.
	AndWorse bool
	// carried is the expression over "f", "b" and "st" the first level
	// groups by and filters on, empty for a field read after the first
	// level.
	carried string
	// named is the first level's key column and the table whose names a
	// filter on the field compares, for a field naming a catalog entry.
	named *named
	// value is the field's value over the first level's rows, read as
	// "grouped", with the joins it needs.
	value func(db bun.IDB) string
	joins []join
	// order is the expression a breakdown by the field is ordered by where
	// its order is neither its catalog values' nor its value's own, empty
	// otherwise.
	order string
}

// named is a catalog entry a filter names: the first level's column holding
// its key, and the table holding its name.
type named struct {
	key   string
	table string
	// only is a further condition on the entry, over "n", empty for none.
	only string
}

// filter is the first level's condition keeping rows whose entry carries one
// of the bound names, or leaving them out. A name nothing holds, and one held
// only in a product the reader cannot read, keep nothing alike, and leave
// nothing out alike. The key and the entry's identifier are never null, so
// NOT IN drops no row it should keep.
func (n named) filter(exclude bool) string {
	only := ""
	if n.only != "" {
		only = " AND " + n.only
	}
	in := ` IN `
	if exclude {
		in = ` NOT IN `
	}
	return n.key + in + `(SELECT "n"."id" FROM "` + n.table + `" AS "n" WHERE "n"."name" IN (?)` + only + `)`
}

// join is a table joined to the first level's rows, named by its alias so
// two fields needing one table join it once.
type join struct {
	alias string
	sql   string
}

// Catalog is every table a query may read FROM: the measures and fields of
// open_findings, and the tables read over time.
type Catalog struct {
	// Label is the name a screen shows open_findings by, and Summary the
	// one line saying what it answers.
	Label   string
	Summary string
	// OverTime is the table read over time that counts what open_findings
	// counts now, day by day.
	OverTime string
	Measures []Measure
	Fields   []Field
	// Time is the time columns of open_findings.
	Time   []TimeColumn
	Tables []VirtualTable
}

// table is the table over time of this name, or nil.
func (c Catalog) table(name string) *VirtualTable {
	for i := range c.Tables {
		if c.Tables[i].Name == name {
			return &c.Tables[i]
		}
	}
	return nil
}

// Shipped is the whole catalog: what is open now, and the tables read over
// time.
func Shipped() Catalog {
	cat := Current()
	cat.Tables = Tables()
	return cat
}

// measure is the measure of this name, or nil.
func (c Catalog) measure(name string) *Measure {
	for i := range c.Measures {
		if c.Measures[i].Name == name {
			return &c.Measures[i]
		}
	}
	return nil
}

// field is the field of this name, or nil.
func (c Catalog) field(name string) *Field {
	for i := range c.Fields {
		if c.Fields[i].Name == name {
			return &c.Fields[i]
		}
	}
	return nil
}

// The field names, spelled once: a query, the catalog and the checker's
// pairing rule all read them.
const (
	fieldSeverity    = "severity"
	fieldProduct     = "product"
	fieldBranchOrTag = "branch_or_tag"
	fieldVariant     = "variant"
	fieldEcosystem   = "ecosystem"
	fieldFixState    = "fix_state"
	fieldExploited   = "exploited"
	fieldHeld        = "held"
	fieldRelease     = "release"
	fieldOpenedAt    = "opened_at"
)

// The measure names, spelled once: the catalog and the text syntax's
// aggregates both read them.
const (
	measureFindings           = "findings"
	measureIssuesAtComponents = "issues_at_components"
	measureIssues             = "issues"
	measureComponents         = "components"
)

// Each table a field reads beyond the first level, joined on the first
// level's columns.
var (
	joinIssue = join{"v", `JOIN "vulnerability" AS "v" ON "v"."id" = "grouped"."vulnerability_id"`}
	// joinRating is the product's own rating of the issue, which the
	// severity a finding is judged by reads first.
	joinRating      = join{"ir", rating.For(rating.OnGrouped)}
	joinComponent   = join{"c", `JOIN "component" AS "c" ON "c"."id" = "grouped"."component_id"`}
	joinProduct     = join{"p", `JOIN "product" AS "p" ON "p"."id" = "grouped"."product_id"`}
	joinBranchOrTag = join{"bt", `JOIN "branch_or_tag" AS "bt" ON "bt"."id" = "grouped"."k_branch_or_tag"`}
	joinVariant     = join{"va", `JOIN "variant" AS "va" ON "va"."id" = "grouped"."k_variant"`}
	// joinRelease keeps the rows on a tag, so a breakdown by release counts
	// tagged releases alone.
	joinRelease = join{"rl", `JOIN "branch_or_tag" AS "rl" ON "rl"."id" = "grouped"."k_release" AND "rl"."kind" = '` +
		string(catalog.Tag) + `'`}
)

// fixStates is the fix states one finding is counted under, in the domain's
// order. Mixed is a state of a group whose occurrences disagree, never of one
// finding, and a finding counted at its installing package is counted there.
var fixStates = func() []string {
	var out []string
	for _, state := range finding.FixStates() {
		if state != finding.FixMixed && state != finding.FixAtPackage {
			out = append(out, string(state))
		}
	}
	return out
}()

// bandLabels is the words each severity band is shown by.
func bandLabels() map[string]string {
	out := map[string]string{}
	for _, band := range finding.Bands() {
		out[band] = Readable(band)
	}
	return out
}

// fixStateLabels is the words each fix state is shown by.
var fixStateLabels = map[string]string{
	"fixed": "Fixed", "none": "No fix", "unscheduled": "Unscheduled", "unknown": "Unknown",
	"awaiting_package": "Awaiting its package",
}

// yesNo is the words a boolean field's two values are shown by.
func yesNo(yes, no string) map[string]string {
	return map[string]string{"true": yes, "false": no}
}

// carriedValue is a field read from the first level's own column of its
// name.
func carriedValue(name string) func(bun.IDB) string {
	return func(bun.IDB) string { return `"grouped"."k_` + name + `"` }
}

// fixedValue is a field whose expression does not vary by engine.
func fixedValue(expr string) func(bun.IDB) string {
	return func(bun.IDB) string { return expr }
}

// Current is the catalog of current-state measures: what is open now, among
// the findings the reader may read.
func Current() Catalog {
	fields := []Field{
		{
			Name: fieldSeverity, Label: "Severity", Kind: Text,
			Description: "The band of the rating in force: the product's own where it states one, the published one otherwise. An issue no rating names counts as medium",
			Values:      finding.Bands(), Breakdown: true, Filter: true, Excludes: true, Counted: true, Labels: bandLabels(),
			value: fixedValue(rating.BandExpr), joins: []join{joinIssue, joinRating},
		},
		{
			Name: fieldProduct, Label: "Product", Kind: Text,
			Description: "The product the finding's build belongs to, by name. A product you cannot read holds nothing, as one never declared",
			Breakdown:   true, Filter: true, Excludes: true,
			named: &named{key: `"st"."product_id"`, table: "product"},
			value: fixedValue(`"p"."name"`), joins: []join{joinProduct},
		},
		{
			Name: fieldBranchOrTag, Label: "Branch or tag", Kind: Text,
			Description: "The branch or tag the finding's build belongs to, by name. Broken down or filtered on only beside a filter naming one product",
			Breakdown:   true, Filter: true, Excludes: true, NeedsProduct: true,
			carried: `"b"."branch_or_tag_id"`,
			named:   &named{key: `"b"."branch_or_tag_id"`, table: "branch_or_tag"},
			value:   fixedValue(`"bt"."name"`), joins: []join{joinBranchOrTag},
		},
		{
			Name: fieldVariant, Label: "Variant", Kind: Text,
			Description: "The variant the finding's build belongs to, by name. Broken down or filtered on only beside a filter naming one product",
			Breakdown:   true, Filter: true, Excludes: true, NeedsProduct: true,
			carried: `"b"."variant_id"`,
			named:   &named{key: `"b"."variant_id"`, table: "variant"},
			value:   fixedValue(`"va"."name"`), joins: []join{joinVariant},
		},
		{
			Name: fieldRelease, Label: "Release", Kind: Text,
			Description: "The tagged release the finding's build belongs to, by name. A finding on a branch has none, so a breakdown " +
				"by release or a filter on it keeps the findings on tags alone. Releases are ordered by the day each went out, " +
				"where somebody said, and the day it was declared otherwise. Broken down or filtered on only beside a filter " +
				"naming one product. Leaving releases out keeps the product's other tags, never a branch",
			Breakdown: true, Filter: true, Excludes: true, NeedsProduct: true,
			carried: `"b"."branch_or_tag_id"`,
			named: &named{key: `"b"."branch_or_tag_id"`, table: "branch_or_tag",
				only: `"n"."kind" = '` + string(catalog.Tag) + `'`},
			value: fixedValue(`"rl"."name"`), joins: []join{joinRelease},
			order: `COALESCE("rl"."released_on", "rl"."created_at")`,
		},
		{
			Name: fieldEcosystem, Label: "Ecosystem", Kind: Text,
			Description: "The type the component's package identifier names, such as deb, golang or pypi, in lower case. A component with no package identifier is none",
			Breakdown:   true, Filter: true, Excludes: true,
			value: func(db bun.IDB) string {
				return database.PackageType(db, database.Composed(`"c"."purl"`))
			},
			joins: []join{joinComponent},
		},
		{
			Name: fieldComponent, Label: "Component", Kind: Text,
			Description: "Components of this name, at any version: the name a component holds, or one a build " +
				"stated it under. A name ending in * chooses every name starting with the " +
				startLength + " or more characters before it. Filtered on only, since one image holds more " +
				"component names than an answer holds groups",
			Filter: true, Excludes: true, Wildcard: true, components: true,
		},
		{
			Name: fieldFixState, Label: "Fix", Kind: Text,
			Description: "What upstream has done: fixed is a fixed version released, none is no fix released, unscheduled is no fix planned, unknown is nobody said, as for a flaw recorded here, awaiting_package is a component a package built elsewhere installed, waiting on a newer version of that package where none is known",
			Values:      fixStates, Breakdown: true, Filter: true, Excludes: true, Labels: fixStateLabels,
			carried: `"f"."fix_state"`, value: carriedValue(fieldFixState),
		},
		{
			Name: fieldExploited, Label: "Exploited", Kind: Boolean,
			Description: "Whether the issue is known to be exploited",
			Breakdown:   true, Filter: true, Labels: yesNo("Exploited", "Not exploited"),
			carried: `(CASE WHEN "f"."urgency_exploited" THEN 1 ELSE 0 END)`, value: carriedValue(fieldExploited),
		},
		{
			Name: fieldHeld, Label: "Held", Kind: Boolean,
			Description: "Whether a person or a team holds the finding",
			Breakdown:   true, Filter: true, Labels: yesNo("Held", "Not held"),
			carried: `(CASE WHEN "f"."assigned_to" IS NULL THEN 0 ELSE 1 END)`, value: carriedValue(fieldHeld),
		},
	}
	var every []string
	for _, f := range fields {
		if f.Breakdown {
			every = append(every, f.Name)
		}
	}
	measures := []Measure{
		{
			Name: measureFindings, Label: "Findings",
			Description: "Open findings: one component at one occurrence in one build",
			count:       sumOf(`"grouped"."occurrences"`),
		},
		{
			Name: measureIssuesAtComponents, Label: "Issues at components",
			Description: "Open issues at components, each counted once however many occurrences it has, and once in each product. " +
				"Broken down by release or divided by opened_at, a component is its identifying name at any version",
			count: sumOf(""),
		},
		{
			Name: measureIssues, Label: "Issues",
			Description: "Distinct issues with an open finding",
			count:       distinctOf(`"grouped"."vulnerability_id"`, ""),
		},
		{
			Name: measureComponents, Label: "Components",
			Description: "Distinct components with an open finding",
			count:       distinctOf(`"grouped"."component_id"`, `"grouped"."component_key"`),
		},
	}
	for i := range measures {
		measures[i].Supports = every
	}
	opened := TimeColumn{
		Name: fieldOpenedAt, Label: "Date opened", Kind: Event, Units: []string{UnitDay, UnitWeek, UnitMonth},
		Description: "The day the finding opened, midnight UTC to midnight UTC. An issue at a component, by its " +
			"identifying name, is in the period its earliest open finding opened in, with every later finding of it, " +
			"and in none where that is before the first period",
	}
	return Catalog{
		Label: "Open findings", Summary: "Everything open now, one finding per component in each build",
		OverTime: Backlog, Measures: measures, Fields: fields, Time: []TimeColumn{opened},
	}
}
