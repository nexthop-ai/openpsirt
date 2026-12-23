// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"

	"github.com/nexthop-ai/openpsirt/internal/access"
)

// LabelAbsence is why a component of a build shows no vendor or no license.
type LabelAbsence string

const (
	// NotStated is an inventory that stated none.
	NotStated LabelAbsence = "not-stated"
	// NotRecorded is an inventory read before vendors and licenses were kept
	// for each build: what it stated is not known.
	NotRecorded LabelAbsence = "not-recorded"
)

// LabelAbsences is every reason, in the order they are declared.
func LabelAbsences() []LabelAbsence { return []LabelAbsence{NotStated, NotRecorded} }

// Said is a reason in words, as a file writes it and a search finds it.
func (a LabelAbsence) Said() string {
	switch a {
	case NotStated:
		return "not stated"
	case NotRecorded:
		return "not recorded"
	}
	return ""
}

// Label is a vendor or a license as one build's inventory stated it. Exactly
// one of the two is empty.
type Label struct {
	// Value is what the inventory stated, as the producer wrote it.
	Value string
	// Absent is why there is no value.
	Absent LabelAbsence
}

// Said is a label in words: what the inventory stated, or why there is
// nothing.
func (l Label) Said() string {
	if l.Absent != "" {
		return l.Absent.Said()
	}
	return l.Value
}

// LabelOf reads a node's column: null where the node was written before it
// was kept, and empty where the inventory stated none.
func LabelOf(stated *string) Label {
	switch {
	case stated == nil:
		return Label{Absent: NotRecorded}
	case *stated == "":
		return Label{Absent: NotStated}
	}
	return Label{Value: *stated}
}

// Labeled is one component of a build with the vendor and the license the
// build's own inventory stated for it.
type Labeled struct {
	Name    string
	Version string
	// Purl is the package identifier the build stated, and Ecosystem the type
	// it spells, each empty where there is none.
	Purl      string
	Ecosystem string
	Vendor    Label
	License   Label
}

// LabelFilter keeps components by one label. Several answers are any of them,
// and what is left out is left out whatever is kept.
type LabelFilter struct {
	// Values is labels as the producer wrote them, matched whole.
	Values []string
	Absent []LabelAbsence
	// NotValues and NotAbsent are left out.
	NotValues []string
	NotAbsent []LabelAbsence
}

func (f LabelFilter) keeps(label Label) bool {
	if label.Absent != "" {
		return !slices.Contains(f.NotAbsent, label.Absent) &&
			(len(f.Values)+len(f.Absent) == 0 || slices.Contains(f.Absent, label.Absent))
	}
	return !slices.Contains(f.NotValues, label.Value) &&
		(len(f.Values)+len(f.Absent) == 0 || slices.Contains(f.Values, label.Value))
}

// LabeledFilter is which components of a build are asked about. The list, a
// count of a group and the file each read through the one value, so what a
// count counted is what the list it opens holds.
type LabeledFilter struct {
	// Names keeps a component whose name holds any of these, and NotNames
	// leaves out one whose name holds any, without regard to capitals.
	Names, NotNames []string
	// Ecosystem is the package type as an identifier spells it, without regard
	// to capitals. A component without an identifier states none.
	Ecosystem       LabelFilter
	Vendor, License LabelFilter
}

// folded is the filter with what is matched without regard to capitals
// folded, and blanks, which every name holds, left out.
func (f LabeledFilter) folded() LabeledFilter {
	fold := func(typed []string) []string {
		out := make([]string, 0, len(typed))
		for _, one := range typed {
			if one = strings.ToLower(strings.TrimSpace(one)); one != "" {
				out = append(out, one)
			}
		}
		return out
	}
	f.Names, f.NotNames = fold(f.Names), fold(f.NotNames)
	f.Ecosystem.Values, f.Ecosystem.NotValues = fold(f.Ecosystem.Values), fold(f.Ecosystem.NotValues)
	return f
}

// keeps is whether a component is asked about, by a folded filter.
func (f LabeledFilter) keeps(one Labeled) bool {
	name := strings.ToLower(one.Name)
	holds := func(part string) bool { return strings.Contains(name, part) }
	switch {
	case len(f.Names) > 0 && !slices.ContainsFunc(f.Names, holds),
		slices.ContainsFunc(f.NotNames, holds):
		return false
	}
	return f.Ecosystem.keeps(one.field(ByEcosystem)) && f.Vendor.keeps(one.Vendor) && f.License.keeps(one.License)
}

// LabelField is what a build's components are ordered or grouped by.
type LabelField string

const (
	ByName      LabelField = "name"
	ByEcosystem LabelField = "ecosystem"
	ByVendor    LabelField = "vendor"
	ByLicense   LabelField = "license"
)

// LabelFields is every field the components are ordered by, the first where
// none is asked for.
func LabelFields() []LabelField { return []LabelField{ByName, ByEcosystem, ByVendor, ByLicense} }

// LabelGroupings is every field the components are grouped by.
func LabelGroupings() []LabelField { return []LabelField{ByLicense, ByVendor, ByEcosystem} }

// field is a component's value of what it is ordered or grouped by.
func (one Labeled) field(by LabelField) Label {
	switch by {
	case ByVendor:
		return one.Vendor
	case ByLicense:
		return one.License
	case ByEcosystem:
		return LabelOf(&one.Ecosystem)
	}
	return Label{Value: one.Name}
}

// compareLabels orders two labels without regard to capitals, then as
// written.
func compareLabels(a, b Label) int {
	return cmp.Or(
		cmp.Compare(strings.ToLower(a.Value), strings.ToLower(b.Value)),
		cmp.Compare(a.Value, b.Value),
		cmp.Compare(a.Absent, b.Absent))
}

// LabeledBuild is the components of one build now, with their vendors and
// licenses. Every answer about them is worked out from one read, so a list,
// its total and its groups cannot disagree.
type LabeledBuild struct {
	held []Labeled
}

// Labeled reads what a build ships, with the vendor and the license its own
// inventory stated for each component. The build's root is the product and not
// a component of it.
//
// What a build sent rather than what is open against it, so it is read by
// whoever may read the build, and says nothing of a finding.
//
// Read whole and narrowed here rather than in the statement. A build holds
// thousands of components rather than millions; a package's type is read from
// its identifier, which no engine parses alike, and a name is folded beyond
// ASCII on three engines of the four.
func (s *Store) Labeled(ctx context.Context, subject access.Subject, buildID int64) (*LabeledBuild, error) {
	if err := s.shipsTo(ctx, subject, buildID); err != nil {
		return nil, err
	}
	// An image held by its name states its version and its whole identifier
	// beside the node, one open row at most.
	rows, err := s.db.NewSelect().
		TableExpr(`"graph_node" AS "n"`).
		Join(`JOIN "component" AS "c" ON "c"."id" = "n"."component_id"`).
		Join(`LEFT JOIN "image_version" AS "iv" ON "iv"."node_id" = "n"."id" AND "iv"."closed_scan_id" IS NULL`).
		ColumnExpr(NodeName("n", "c")).
		ColumnExpr(`COALESCE("iv"."version", `+NodeVersion("n", "c")+`)`).
		ColumnExpr(`COALESCE("iv"."purl", "n"."purl", '')`).
		ColumnExpr(`"n"."supplier"`).
		ColumnExpr(`"n"."license"`).
		Where(`"n"."build_id" = ?`, buildID).
		Where(`"n"."closed_scan_id" IS NULL`).
		Where(`"n"."is_root" = ?`, false).
		Rows(ctx)
	if err != nil {
		return nil, fmt.Errorf("read what a build ships: %w", err)
	}
	defer func() { _ = rows.Close() }()

	// One copy of each label. A license element a document points thousands of
	// components at is otherwise held once for each.
	kept := map[string]string{}
	once := func(stated sql.NullString) *string {
		if !stated.Valid {
			return nil
		}
		value, ok := kept[stated.String]
		if !ok {
			value = stated.String
			kept[value] = value
		}
		return &value
	}
	out := &LabeledBuild{}
	for rows.Next() {
		var one Labeled
		var supplier, license sql.NullString
		if err := rows.Scan(&one.Name, &one.Version, &one.Purl, &supplier, &license); err != nil {
			return nil, fmt.Errorf("read what a build ships: %w", err)
		}
		one.Ecosystem = EcosystemOf(one.Purl)
		one.Vendor, one.License = LabelOf(once(supplier)), LabelOf(once(license))
		out.held = append(out.held, one)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read what a build ships: %w", err)
	}
	return out, nil
}

// LabeledCounts is how many components a build holds, and how many of them
// show no vendor or no license, by why.
type LabeledCounts struct {
	Components  int
	NoVendor    int
	NoLicense   int
	NotRecorded int
}

// Counts is over every component of the build, whatever is asked about.
func (b *LabeledBuild) Counts() LabeledCounts {
	counts := LabeledCounts{Components: len(b.held)}
	for _, one := range b.held {
		if one.Vendor.Absent == NotStated {
			counts.NoVendor++
		}
		if one.License.Absent == NotStated {
			counts.NoLicense++
		}
		if one.License.Absent == NotRecorded || one.Vendor.Absent == NotRecorded {
			counts.NotRecorded++
		}
	}
	return counts
}

// Components is every component asked about, ordered by a field and then by
// name, version and identifier. A component without the field comes last
// whichever way the order runs.
func (b *LabeledBuild) Components(asked LabeledFilter, by LabelField, descending bool) []Labeled {
	asked = asked.folded()
	var out []Labeled
	for _, one := range b.held {
		if asked.keeps(one) {
			out = append(out, one)
		}
	}
	slices.SortFunc(out, func(x, y Labeled) int {
		first, second := x.field(by), y.field(by)
		if absent := (first.Absent != ""); absent != (second.Absent != "") {
			if absent {
				return 1
			}
			return -1
		}
		order := compareLabels(first, second)
		if descending {
			order = -order
		}
		return cmp.Or(order,
			compareLabels(Label{Value: x.Name}, Label{Value: y.Name}),
			cmp.Compare(x.Version, y.Version),
			cmp.Compare(x.Purl, y.Purl))
	})
	return out
}

// LabelGroup is the components sharing one label.
type LabelGroup struct {
	Label
	Components int
}

// Groups is the components asked about by one field, the largest group first.
// Those without the field are a group of their own for each reason.
//
// Holding is part of a value to keep groups by, or of the words for why there
// is none, without regard to capitals; it narrows which groups are answered and never what one counts.
func (b *LabeledBuild) Groups(asked LabeledFilter, by LabelField, holding string) []LabelGroup {
	asked = asked.folded()
	holding = strings.ToLower(strings.TrimSpace(holding))
	counts := map[Label]int{}
	for _, one := range b.held {
		if asked.keeps(one) {
			counts[one.field(by)]++
		}
	}
	out := make([]LabelGroup, 0, len(counts))
	for label, n := range counts {
		if !strings.Contains(strings.ToLower(label.Said()), holding) {
			continue
		}
		out = append(out, LabelGroup{Label: label, Components: n})
	}
	slices.SortFunc(out, func(a, b LabelGroup) int {
		return cmp.Or(cmp.Compare(b.Components, a.Components), compareLabels(a.Label, b.Label))
	})
	return out
}
