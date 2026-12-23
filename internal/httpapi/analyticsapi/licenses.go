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
}

// ComponentLicensesBody is what a build ships, a page at a time.
type ComponentLicensesBody struct {
	Components     int                    `json:"components" doc:"The number of components the build holds, whatever was asked for"`
	WithoutLicense int                    `json:"without_license" doc:"The number of those whose license the SBOM does not state"`
	WithoutVendor  int                    `json:"without_vendor" doc:"The number of those whose vendor the SBOM does not state"`
	NotRecorded    int                    `json:"not_recorded" doc:"The number of those whose vendor and license are not known, because the build's SBOM was read before they were kept for each build"`
	Items          []ComponentLicenseBody `json:"items" doc:"The components matching every filter, in the order asked for"`
	Total          int                    `json:"total" doc:"The number of items across every page"`
}

type componentLicensesOutput struct {
	Body ComponentLicensesBody
}

// LicenseGroupBody is the components sharing one license, vendor or package
// type.
type LicenseGroupBody struct {
	Value      string            `json:"value,omitempty" doc:"The license or vendor as the SBOM states it, or the package type. Absent for the components without one"`
	Absent     core.LabelAbsence `json:"absent,omitempty" doc:"Why these components have none. Absent where value is given"`
	Components int               `json:"components" doc:"The number of components in the group. Asked for with the same filters and this value, the component list has this total"`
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
	Vendor             []string            `query:"vendor,explode" maxItems:"200" maxLength:"4096" doc:"Keep components from this vendor, matched whole and as the SBOM states it. Repeatable; any of them matches"`
	VendorAbsent       []core.LabelAbsence `query:"vendor_absent,explode" uniqueItems:"true" doc:"Keep components without a vendor, for this reason. Beside vendor, either matches"`
	ExcludeVendor      []string            `query:"exclude_vendor,explode" maxItems:"200" maxLength:"4096" doc:"Leave out components from this vendor, matched whole and as the SBOM states it. Repeatable"`
	ExcludeNoVendor    []core.LabelAbsence `query:"exclude_vendor_absent,explode" uniqueItems:"true" doc:"Leave out components without a vendor, for this reason"`
}

func absences(asked []core.LabelAbsence) []graph.LabelAbsence {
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
		Vendor: graph.LabelFilter{
			Values: f.Vendor, Absent: absences(f.VendorAbsent),
			NotValues: f.ExcludeVendor, NotAbsent: absences(f.ExcludeNoVendor),
		},
	}
}

// absentWords is what a file says where a component has no label.
var absentWords = map[graph.LabelAbsence]string{
	graph.NotStated:   "not stated",
	graph.NotRecorded: "not recorded",
}

// labelSaid is a label as a file writes it.
func labelSaid(label graph.Label) string {
	if label.Absent != "" {
		return absentWords[label.Absent]
	}
	return label.Value
}

// stated is the filters in force, in words, for the head of a file. A filter
// left empty says nothing and is left out.
func (f ComponentLicenseFilter) stated() []core.Stated {
	either := func(values []string, absent []core.LabelAbsence) string {
		out := slices.Clone(values)
		for _, one := range absent {
			out = append(out, absentWords[graph.LabelAbsence(one)])
		}
		return strings.Join(out, "; ")
	}
	return []core.Stated{
		{Label: "name contains", Value: either(f.Name, nil)},
		{Label: "name does not contain", Value: either(f.ExcludeName, nil)},
		{Label: "type is", Value: either(f.Ecosystem, f.EcosystemAbsent)},
		{Label: "type is not", Value: either(f.ExcludeEcosystem, f.ExcludeNoEcosystem)},
		{Label: "license is", Value: either(f.License, f.LicenseAbsent)},
		{Label: "license is not", Value: either(f.ExcludeLicense, f.ExcludeNoLicense)},
		{Label: "vendor is", Value: either(f.Vendor, f.VendorAbsent)},
		{Label: "vendor is not", Value: either(f.ExcludeVendor, f.ExcludeNoVendor)},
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
			"A license is as the producer wrote it, so `Apache-2.0` and `Apache 2.0` are two. " +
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
			Total: len(listed), Items: []ComponentLicenseBody{},
		}}
		for _, one := range core.Window(listed, input.Limit, input.Offset) {
			out.Body.Items = append(out.Body.Items, ComponentLicenseBody{
				Name: one.Name, Version: one.Version, Ecosystem: one.Ecosystem, Purl: one.Purl,
				Vendor: one.Vendor.Value, VendorAbsent: core.LabelAbsence(one.Vendor.Absent),
				License: one.License.Value, LicenseAbsent: core.LabelAbsence(one.License.Absent),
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
		Description: "Returns each distinct license, vendor or package type the build's components " +
			"carry, with how many carry it, the most common first. Components without one are a " +
			"group of their own for each reason.\n\n" +
			"Takes the filters the component list takes, and counts what that list holds.",
		Tags: []string{"Analytics"},
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		Product     string             `path:"product"`
		BranchOrTag string             `path:"branch_or_tag"`
		Variant     string             `path:"variant"`
		By          core.LabelGrouping `query:"by" doc:"The field to group by, license where none is given"`
		Search      string             `query:"search" maxLength:"191" doc:"Keep groups whose value holds this, without regard to capitals. What a group counts does not change"`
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
			by = graph.ByLicense
		}
		groups := build.Groups(input.asked(), by, input.Search)
		out := &ListedLicenseGroups{}
		out.Body.Total = len(groups)
		out.Body.Items = []LicenseGroupBody{}
		for _, one := range core.Window(groups, input.Limit, input.Offset) {
			out.Body.Items = append(out.Body.Items, LicenseGroupBody{
				Value: one.Value, Absent: core.LabelAbsence(one.Absent), Components: one.Components,
			})
		}
		return out, nil
	})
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
	{"vendor", func(one graph.Labeled) string { return labelSaid(one.Vendor) }},
	{"license", func(one graph.Labeled) string { return labelSaid(one.License) }},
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
			"known reads `not recorded`.\n\n" +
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
			}, input.stated()...),
			Header: header,
			Held:   rows,
		}
		return core.Export(in, input.Format, "licenses-"+core.DownloadName(input.Product)+"-"+
			core.DownloadName(input.BranchOrTag)+"-"+core.DownloadName(input.Variant), out)
	})
}
