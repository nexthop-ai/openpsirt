// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
)

// ComponentLicenseBody is one component of a build with its vendor and
// license.
type ComponentLicenseBody struct {
	Name          string            `json:"name" doc:"The component name, as the build's SBOM states it"`
	Version       string            `json:"version" doc:"The version the build ships. Empty where the SBOM states none"`
	Ecosystem     string            `json:"ecosystem,omitempty" doc:"The package type its identifier spells, such as deb, golang or npm. Absent without an identifier"`
	Purl          string            `json:"purl,omitempty" doc:"The package identifier the SBOM states, where it states one"`
	Vendor        string            `json:"vendor,omitempty" doc:"Who supplied the component, as the build's own SBOM states it"`
	VendorAbsent  core.LabelAbsence `json:"vendor_absent,omitempty" doc:"Why there is no vendor. not-stated: the SBOM names none. not-recorded: the build's SBOM was read before vendors were kept for each build, and what it states is not known until an SBOM is read for the build again"`
	License       string            `json:"license,omitempty" doc:"The license the build's own SBOM states, as its producer wrote it. Several are joined with AND"`
	LicenseAbsent core.LabelAbsence `json:"license_absent,omitempty" doc:"Why there is no license, in the words vendor_absent uses"`
	SPDXLicense   string            `json:"spdx_license,omitempty" doc:"The license by its SPDX License List identifier, an expression where the SBOM names several. A name the list does not know is in it as the SBOM wrote it. Absent where the list knows none of them"`
	SPDXAbsent    core.SPDXAbsence  `json:"spdx_license_absent,omitempty" doc:"Why there is no SPDX license. no-spdx-name: the SBOM states a license and none of the names in it is on the SPDX License List, or names no one license there. The others are the words vendor_absent uses"`
	Unlisted      []string          `json:"unlisted_licenses,omitempty" doc:"The names in spdx_license that are not on the SPDX License List, as the SBOM wrote them. Absent where every name is on it"`
}

// ComponentLicensesBody is what a build ships, a page at a time.
type ComponentLicensesBody struct {
	Components     int                    `json:"components" doc:"The number of components the build holds, whatever was asked for"`
	WithoutLicense int                    `json:"without_license" doc:"The number of those whose license the SBOM does not state"`
	WithoutVendor  int                    `json:"without_vendor" doc:"The number of those whose vendor the SBOM does not state"`
	NotRecorded    int                    `json:"not_recorded" doc:"The number of those whose vendor and license are not known, because the build's SBOM was read before they were kept for each build"`
	WithoutSPDX    int                    `json:"without_spdx_license" doc:"The number of those stating a license with no SPDX name"`
	PartlySPDX     int                    `json:"partly_spdx_license" doc:"The number of those whose SPDX license holds a name the SPDX License List does not know"`
	Named          []LicenseNamedBody     `json:"license_names,omitempty" doc:"What each name given to license_contains and exclude_license_contains stands for in this build, whatever else was asked for"`
	Items          []ComponentLicenseBody `json:"items" doc:"The components matching every filter, in the order asked for"`
	Total          int                    `json:"total" doc:"The number of items across every page"`
}

// LicenseNamedBody is a license asked for inside an expression, and what it
// was found as.
type LicenseNamedBody struct {
	Asked string   `json:"asked" doc:"The name as it was given"`
	Found []string `json:"found" doc:"The licenses of the build it stands for. Empty where the build states none"`
}

type componentLicensesOutput struct {
	Body ComponentLicensesBody
}

// LicenseGroupBody is the components sharing one license, vendor or package
// type.
type LicenseGroupBody struct {
	Value       string           `json:"value,omitempty" doc:"The SPDX license, the license or vendor as the SBOM states it, or the package type. Absent for the components without one"`
	Absent      core.SPDXAbsence `json:"absent,omitempty" doc:"Why these components have none. Absent where value is given. no-spdx-name is a reason for an SPDX license alone"`
	Components  int              `json:"components" doc:"The number of components in the group. Asked for with the same filters and this value, the component list has this total"`
	Unlisted    []string         `json:"unlisted_licenses,omitempty" doc:"The names in the SPDX license that are not on the SPDX License List, as the SBOM wrote them. Given by license and by SPDX license"`
	SPDXLicense string           `json:"spdx_license,omitempty" doc:"The SPDX license of a group by license, where it has one"`
	SPDXAbsent  core.SPDXAbsence `json:"spdx_license_absent,omitempty" doc:"Why a group by license has no SPDX license"`
	Wordings    []string         `json:"licenses,omitempty" doc:"What the SBOM states for the components of a group by SPDX license, the most common first, five at most"`
	Worded      int              `json:"licenses_total,omitempty" doc:"The number of different licenses the SBOM states for them"`
}

// ListedLicenseGroups is a build's components grouped, as the operation
// answers it.
type ListedLicenseGroups = core.ListOutput[LicenseGroupBody]

// ComponentLicenseFilter is which components of a build are asked about. The
// list, its groups and its file embed the one, so a filter one takes all take.
type ComponentLicenseFilter struct {
	Name               []string            `query:"name,explode" maxItems:"200" maxLength:"191" doc:"Keep components whose name holds this, without regard to capitals. Repeatable; any of them matches"`
	ExcludeName        []string            `query:"exclude_name,explode" maxItems:"200" maxLength:"191" doc:"Leave out components whose name holds this, without regard to capitals. Repeatable"`
	Ecosystem          []string            `query:"ecosystem,explode" maxItems:"200" maxLength:"64" doc:"Keep components of this package type, as the package identifier spells it. Repeatable; any of them matches"`
	ExcludeEcosystem   []string            `query:"exclude_ecosystem,explode" maxItems:"200" maxLength:"64" doc:"Leave out components of this package type. Repeatable"`
	EcosystemAbsent    []core.LabelAbsence `query:"ecosystem_absent,explode" uniqueItems:"true" doc:"Keep components without a package type, which is those without a package identifier. Beside ecosystem, either matches"`
	ExcludeNoEcosystem []core.LabelAbsence `query:"exclude_ecosystem_absent,explode" uniqueItems:"true" doc:"Leave out components without a package type"`
	License            []string            `query:"license,explode" maxItems:"200" maxLength:"4096" doc:"Keep components with this license, matched whole and as the SBOM states it. Repeatable; any of them matches"`
	LicenseAbsent      []core.LabelAbsence `query:"license_absent,explode" uniqueItems:"true" doc:"Keep components without a license, for this reason. Beside license, either matches"`
	ExcludeLicense     []string            `query:"exclude_license,explode" maxItems:"200" maxLength:"4096" doc:"Leave out components with this license, matched whole and as the SBOM states it. Repeatable"`
	ExcludeNoLicense   []core.LabelAbsence `query:"exclude_license_absent,explode" uniqueItems:"true" doc:"Leave out components without a license, for this reason"`
	SPDXLicense        []string            `query:"spdx_license,explode" maxItems:"200" maxLength:"4096" doc:"Keep components with this SPDX license, matched whole and as spdx_license returns it. Repeatable; any of them matches"`
	SPDXAbsent         []core.SPDXAbsence  `query:"spdx_license_absent,explode" uniqueItems:"true" doc:"Keep components without an SPDX license, for this reason. Beside spdx_license, either matches"`
	ExcludeSPDXLicense []string            `query:"exclude_spdx_license,explode" maxItems:"200" maxLength:"4096" doc:"Leave out components with this SPDX license, matched whole and as spdx_license returns it. Repeatable"`
	ExcludeNoSPDX      []core.SPDXAbsence  `query:"exclude_spdx_license_absent,explode" uniqueItems:"true" doc:"Leave out components without an SPDX license, for this reason"`
	LicenseHolds       []string            `query:"license_contains,explode" maxItems:"200" maxLength:"191" doc:"Keep components whose license names this one, alone or inside an expression. A GNU version without only or or-later is every statement of it: GPL-3.0 is GPL-3.0-only, GPL-3.0-or-later and GPLv3. GPL v2, as a Linux kernel module states it, is found by that name alone. license_names says what each name was found as. Repeatable; any of them matches"`
	ExcludeHolds       []string            `query:"exclude_license_contains,explode" maxItems:"200" maxLength:"191" doc:"Leave out components whose license names this one, read as license_contains reads it. Repeatable"`
	Vendor             []string            `query:"vendor,explode" maxItems:"200" maxLength:"4096" doc:"Keep components from this vendor, matched whole and as the SBOM states it. Repeatable; any of them matches"`
	VendorAbsent       []core.LabelAbsence `query:"vendor_absent,explode" uniqueItems:"true" doc:"Keep components without a vendor, for this reason. Beside vendor, either matches"`
	ExcludeVendor      []string            `query:"exclude_vendor,explode" maxItems:"200" maxLength:"4096" doc:"Leave out components from this vendor, matched whole and as the SBOM states it. Repeatable"`
	ExcludeNoVendor    []core.LabelAbsence `query:"exclude_vendor_absent,explode" uniqueItems:"true" doc:"Leave out components without a vendor, for this reason"`
}

func absences[A ~string](asked []A) []graph.LabelAbsence {
	out := make([]graph.LabelAbsence, 0, len(asked))
	for _, one := range asked {
		out = append(out, graph.LabelAbsence(one))
	}
	return out
}

// asked is the filter the store reads.
func (f ComponentLicenseFilter) asked() graph.LabeledFilter {
	return graph.LabeledFilter{
		Names: f.Name, NotNames: f.ExcludeName,
		Ecosystem: graph.LabelFilter{
			Values: f.Ecosystem, Absent: absences(f.EcosystemAbsent),
			NotValues: f.ExcludeEcosystem, NotAbsent: absences(f.ExcludeNoEcosystem),
		},
		License: graph.LabelFilter{
			Values: f.License, Absent: absences(f.LicenseAbsent),
			NotValues: f.ExcludeLicense, NotAbsent: absences(f.ExcludeNoLicense),
		},
		SPDX: graph.LabelFilter{
			Values: f.SPDXLicense, Absent: absences(f.SPDXAbsent),
			NotValues: f.ExcludeSPDXLicense, NotAbsent: absences(f.ExcludeNoSPDX),
		},
		Holds: f.LicenseHolds, NotHolds: f.ExcludeHolds,
		Vendor: graph.LabelFilter{
			Values: f.Vendor, Absent: absences(f.VendorAbsent),
			NotValues: f.ExcludeVendor, NotAbsent: absences(f.ExcludeNoVendor),
		},
	}
}

// eitherOf is the values of one filter and the reasons beside them, in words.
func eitherOf(values []string, absent []graph.LabelAbsence) string {
	out := slices.Clone(values)
	for _, one := range absent {
		out = append(out, one.Said())
	}
	return strings.Join(out, "; ")
}

// stated is the filters in force, in words, for the head of a file. A filter
// left empty says nothing and is left out. A license looked for inside an
// expression says what it was found as in the build.
func (f ComponentLicenseFilter) stated(build *graph.LabeledBuild) []core.Stated {
	named := func(asked []string) string {
		var out []string
		for _, one := range build.Named(asked) {
			found := "none in this build"
			if len(one.Found) > 0 {
				found = strings.Join(one.Found, ", ")
			}
			out = append(out, one.Asked+" ("+found+")")
		}
		return strings.Join(out, "; ")
	}
	return []core.Stated{
		{Label: "name contains", Value: eitherOf(f.Name, nil)},
		{Label: "name does not contain", Value: eitherOf(f.ExcludeName, nil)},
		{Label: "type is", Value: eitherOf(f.Ecosystem, absences(f.EcosystemAbsent))},
		{Label: "type is not", Value: eitherOf(f.ExcludeEcosystem, absences(f.ExcludeNoEcosystem))},
		{Label: "license contains", Value: named(f.LicenseHolds)},
		{Label: "license does not contain", Value: named(f.ExcludeHolds)},
		{Label: "SPDX license is", Value: eitherOf(f.SPDXLicense, absences(f.SPDXAbsent))},
		{Label: "SPDX license is not", Value: eitherOf(f.ExcludeSPDXLicense, absences(f.ExcludeNoSPDX))},
		{Label: "license is", Value: eitherOf(f.License, absences(f.LicenseAbsent))},
		{Label: "license is not", Value: eitherOf(f.ExcludeLicense, absences(f.ExcludeNoLicense))},
		{Label: "vendor is", Value: eitherOf(f.Vendor, absences(f.VendorAbsent))},
		{Label: "vendor is not", Value: eitherOf(f.ExcludeVendor, absences(f.ExcludeNoVendor))},
	}
}

// ComponentLicenseOrder is the order a build's components are listed in.
type ComponentLicenseOrder struct {
	Sort       core.LabelField `query:"sort" doc:"The order to list in, by name where none is given. A component without the field sorts last either way"`
	Descending bool            `query:"desc" doc:"Order the other way"`
}

// labeledBuild reads the build named, as its reader sees it.
func labeledBuild(ctx context.Context, in core.Deps, product, branchOrTag, variant string) (*graph.LabeledBuild, error) {
	subject, named, err := core.ReadableBuild(ctx, in, product, branchOrTag, variant)
	if err != nil {
		return nil, err
	}
	build, err := catalog.NewStore(in.DB.DB).ExistingBuild(ctx, named.BranchOrTagID, named.VariantID)
	switch {
	case errors.Is(err, catalog.ErrNotFound):
		// Declared, and nothing has ever been filed against it.
		return &graph.LabeledBuild{}, nil
	case err != nil:
		return nil, core.WentWrong(in.Logger, "the build's components could not be read", err)
	}
	held, err := graph.NewStore(in.DB.DB).Labeled(ctx, subject, build.ID)
	switch {
	case errors.Is(err, access.ErrDenied):
		return nil, core.NothingScannedThere()
	case err != nil:
		return nil, core.WentWrong(in.Logger, "the build's components could not be read", err)
	}
	return held, nil
}

const componentLicensesPath = "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/component-licenses"

// registerComponentLicenses answers what a build ships, with the vendor and
// license its own inventory states for each component.
func registerComponentLicenses(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "list-component-licenses", Method: http.MethodGet,
		Path:    componentLicensesPath,
		Summary: "List a build's components with their licenses",
		Description: "Returns the components the build holds now, each with the vendor and the " +
			"license its own SBOM states. Another product shipping the same package may state " +
			"others.\n\n" +
			"`license` is as the SBOM's producer wrote it, so `Apache-2.0` and `Apache 2.0` are " +
			"two. `spdx_license` is the same license by its SPDX License List identifier, " +
			"`Apache-2.0` for both. A name the list does not know keeps the producer's wording, " +
			"and one that does not settle which license or version it is has no SPDX name: `GPL`, or " +
			"`GPLv3`, which says neither only nor or later.\n\n" +
			"Filters on different fields all apply; values of one filter are alternatives, and " +
			"an excluded value is left out whatever else matches.",
		Tags: []string{"Analytics"},
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		Product     string `path:"product"`
		BranchOrTag string `path:"branch_or_tag"`
		Variant     string `path:"variant"`
		ComponentLicenseFilter
		ComponentLicenseOrder
		Limit  int `query:"limit" default:"200" minimum:"1" maximum:"500" doc:"The number returned"`
		Offset int `query:"offset" minimum:"0" doc:"The number skipped"`
	}) (*componentLicensesOutput, error) {
		in := core.Of(ctx, in)
		build, err := labeledBuild(ctx, in, input.Product, input.BranchOrTag, input.Variant)
		if err != nil {
			return nil, err
		}
		counts := build.Counts()
		listed := build.Components(input.asked(), graph.LabelField(input.Sort), input.Descending)
		out := &componentLicensesOutput{Body: ComponentLicensesBody{
			Components: counts.Components, WithoutLicense: counts.NoLicense,
			WithoutVendor: counts.NoVendor, NotRecorded: counts.NotRecorded,
			WithoutSPDX: counts.NoSPDX, PartlySPDX: counts.PartlySPDX,
			Total: len(listed), Items: []ComponentLicenseBody{},
		}}
		for _, one := range build.Named(slices.Concat(input.LicenseHolds, input.ExcludeHolds)) {
			out.Body.Named = append(out.Body.Named, LicenseNamedBody{Asked: one.Asked, Found: append([]string{}, one.Found...)})
		}
		for _, one := range core.Window(listed, input.Limit, input.Offset) {
			out.Body.Items = append(out.Body.Items, ComponentLicenseBody{
				Name: one.Name, Version: one.Version, Ecosystem: one.Ecosystem, Purl: one.Purl,
				Vendor: one.Vendor.Value, VendorAbsent: core.LabelAbsence(one.Vendor.Absent),
				License: one.License.Value, LicenseAbsent: core.LabelAbsence(one.License.Absent),
				SPDXLicense: one.SPDX.Value, SPDXAbsent: core.SPDXAbsence(one.SPDX.Absent),
				Unlisted: one.Read.Unlisted(),
			})
		}
		return out, nil
	})
}

// registerComponentLicenseGroups counts a build's components by license,
// vendor or package type.
func registerComponentLicenseGroups(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "group-component-licenses", Method: http.MethodGet,
		Path:    "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/component-license-groups",
		Summary: "Count a build's components by license",
		Description: "Returns each distinct SPDX license, license, vendor or package type the build's " +
			"components carry, with how many carry it, the most common first. Components without " +
			"one are a group of their own for each reason. A group by SPDX license names what the " +
			"SBOM states for it, and a group by license names its SPDX license.\n\n" +
			"Takes the filters the component list takes, and counts what that list holds.",
		Tags: []string{"Analytics"},
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		Product     string             `path:"product"`
		BranchOrTag string             `path:"branch_or_tag"`
		Variant     string             `path:"variant"`
		By          core.LabelGrouping `query:"by" doc:"The field to group by, spdx_license where none is given"`
		Search      string             `query:"search" maxLength:"191" doc:"Keep groups whose value holds this, or whose reason for having none does, such as \"not stated\" or \"no SPDX name\", without regard to capitals. What a group counts does not change"`
		ComponentLicenseFilter
		Limit  int `query:"limit" default:"200" minimum:"1" maximum:"500" doc:"The number returned"`
		Offset int `query:"offset" minimum:"0" doc:"The number skipped"`
	}) (*ListedLicenseGroups, error) {
		in := core.Of(ctx, in)
		build, err := labeledBuild(ctx, in, input.Product, input.BranchOrTag, input.Variant)
		if err != nil {
			return nil, err
		}
		by := graph.LabelField(input.By)
		if by == "" {
			by = graph.BySPDX
		}
		groups := build.Groups(input.asked(), by, input.Search)
		out := &ListedLicenseGroups{}
		out.Body.Total = len(groups)
		out.Body.Items = []LicenseGroupBody{}
		for _, one := range core.Window(groups, input.Limit, input.Offset) {
			out.Body.Items = append(out.Body.Items, LicenseGroupBody{
				Value: one.Value, Absent: core.SPDXAbsence(one.Absent), Components: one.Components,
				SPDXLicense: one.SPDX.Value, SPDXAbsent: core.SPDXAbsence(one.SPDX.Absent),
				Unlisted: one.Read.Unlisted(), Wordings: one.Wordings, Worded: one.Worded,
			})
		}
		return out, nil
	})
}

// spdxMatch says how much of a stated license the SPDX License List knows, or
// why there is none to say it of.
func spdxMatch(one graph.Labeled) string {
	switch {
	case one.SPDX.Absent == graph.NoSPDXName:
		return "none"
	case one.SPDX.Absent != "":
		return one.SPDX.Said()
	case one.Partly():
		return "partial"
	}
	return "full"
}

// licenseColumn is one column of the file.
type licenseColumn struct {
	name  string
	value func(graph.Labeled) string
}

// licenseColumns is every column, in the order a file writes them.
var licenseColumns = []licenseColumn{
	{"name", func(one graph.Labeled) string { return one.Name }},
	{"version", func(one graph.Labeled) string { return one.Version }},
	{"type", func(one graph.Labeled) string { return one.Ecosystem }},
	{"vendor", func(one graph.Labeled) string { return one.Vendor.Said() }},
	{"license", func(one graph.Labeled) string { return one.License.Said() }},
	{"spdx_license", func(one graph.Labeled) string { return one.SPDX.Said() }},
	{"spdx_match", spdxMatch},
	{"purl", func(one graph.Labeled) string { return one.Purl }},
}

// licenseColumnName is a column of the file, as a request names it.
type licenseColumnName string

// Schema offers every column, in the order a file writes them.
func (licenseColumnName) Schema(huma.Registry) *huma.Schema {
	offered := make([]any, 0, len(licenseColumns))
	for _, column := range licenseColumns {
		offered = append(offered, column.name)
	}
	return &huma.Schema{Type: huma.TypeString, Enum: offered}
}

// registerComponentLicensesExport writes out the component list, whole and as
// it is filtered.
func registerComponentLicensesExport(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "export-component-licenses", Method: http.MethodGet,
		Path:    componentLicensesPath + ".{format}",
		Summary: "Export a build's components with their licenses",
		Description: "Every component the list returns for the same filters and order, as a CSV, JSON " +
			"or Excel file. The file states the build, the filters and when it was taken.\n\n" +
			"A vendor or license the SBOM does not state reads `not stated`, and one that is not " +
			"known reads `not recorded`. A license with no SPDX name reads `no SPDX name`, and " +
			"`spdx_match` says whether the SPDX License List knows the whole license, part of it " +
			"or none.\n\n" +
			"An Excel file holds the components on one sheet and what the file states about " +
			"itself on a second. A value or a row past what Excel holds is cut, and the second " +
			"sheet says so.",
		Tags: []string{"Analytics"},
	}, core.AnyPerson, "Exports only what you may see."), func(ctx context.Context, input *struct {
		Product     string `path:"product"`
		BranchOrTag string `path:"branch_or_tag"`
		Variant     string `path:"variant"`
		Format      string `path:"format" enum:"csv,json,xlsx"`
		ComponentLicenseFilter
		ComponentLicenseOrder
		Column []licenseColumnName `query:"column,explode" uniqueItems:"true" doc:"The columns the file holds, every one where none is given. Repeatable. They are written in the order offered here, whatever order they are asked for in"`
	}) (*huma.StreamResponse, error) {
		in := core.Of(ctx, in)
		// Read whole before the response starts, so a build out of reach is
		// refused with a status rather than a file cut short. It is bounded by
		// what one build holds now.
		build, err := labeledBuild(ctx, in, input.Product, input.BranchOrTag, input.Variant)
		if err != nil {
			return nil, err
		}
		listed := build.Components(input.asked(), graph.LabelField(input.Sort), input.Descending)
		columns := make([]licenseColumn, 0, len(licenseColumns))
		header := make([]string, 0, len(licenseColumns))
		for _, column := range licenseColumns {
			if len(input.Column) == 0 || slices.Contains(input.Column, licenseColumnName(column.name)) {
				columns = append(columns, column)
				header = append(header, column.name)
			}
		}
		rows := make([][]string, 0, len(listed))
		for _, one := range listed {
			row := make([]string, 0, len(columns))
			for _, column := range columns {
				row = append(row, column.value(one))
			}
			rows = append(rows, row)
		}
		out := core.Exporting{
			What: "components with their vendors and licenses",
			About: append([]core.Stated{
				{Label: "build", Value: input.Product + " " + input.BranchOrTag + " (" + input.Variant + ")"},
				{Label: "components", Value: fmt.Sprintf("%d of %d", len(listed), build.Counts().Components)},
			}, input.stated(build)...),
			Header: header,
			Held:   rows,
		}
		return core.Export(in, input.Format, "licenses-"+core.DownloadName(input.Product)+"-"+
			core.DownloadName(input.BranchOrTag)+"-"+core.DownloadName(input.Variant), out)
	})
}
