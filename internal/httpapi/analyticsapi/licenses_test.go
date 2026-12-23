// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/analyticsapi"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
	"github.com/nexthop-ai/openpsirt/internal/sbom"
)

const (
	licensesAt      = "/v1/products/mine/branches-and-tags/master/variants/broadcom/component-licenses"
	licenseGroupsAt = "/v1/products/mine/branches-and-tags/master/variants/broadcom/component-license-groups"
)

// shipsLicensed files a build whose names and licenses are chosen to be
// misread.
func shipsLicensed(t *testing.T, r *httpapitest.Reach) {
	t.Helper()
	of := func(kind, name, vendor, license string) graph.Described {
		purl := ""
		if kind != "" {
			purl = "pkg:" + kind + "/" + name + "@1"
		}
		return graph.Described{Purl: purl, Name: name, Version: "1", Supplier: vendor, License: license}
	}
	held := []graph.Described{
		of("deb/debian", "libssl", "Debian", "Apache-2.0"),
		of("deb/debian", "zlib", "Debian, \"the\" project", "Zlib"),
		of("deb/debian", "bash", "", "GPL-3.0-or-later"),
		of("golang", "mux", "", ""),
		of("golang", "yaml", "Acme & Söhne; GmbH", "MIT AND Apache-2.0"),
		of("", "=HYPERLINK(\"http://x\")", "@cmd", "+MIT"),
		of("", "blob", "not stated", "</t><f>1+1</f>"),
	}
	snap := graph.Snapshot{Root: httpapitest.SeededRoot, Components: held}
	for _, d := range held {
		snap.Dependencies = append(snap.Dependencies, graph.Dependency{Parent: httpapitest.SeededRoot, Child: d})
	}
	r.Scan(t, "component-licenses", snap, nil)
}

func TestABuildListsItsComponentsWithVendorAndLicense(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		shipsLicensed(t, r)
		var all analyticsapi.ComponentLicensesBody
		httpapitest.Read(t, r, "reader", licensesAt, &all)
		if all.Components != 7 || all.Total != 7 || all.WithoutLicense != 1 || all.WithoutVendor != 2 || all.NotRecorded != 0 {
			t.Errorf("the build reads %+v, want 7 components, 1 without a license and 2 without a vendor", all)
		}
		byName := map[string]analyticsapi.ComponentLicenseBody{}
		for _, one := range all.Items {
			byName[one.Name] = one
		}
		want := analyticsapi.ComponentLicenseBody{Name: "libssl", Version: "1", Ecosystem: "deb",
			Purl: "pkg:deb/debian/libssl@1", Vendor: "Debian", License: "Apache-2.0", SPDXLicense: "Apache-2.0"}
		if got := byName["libssl"]; !reflect.DeepEqual(got, want) {
			t.Errorf("libssl reads %+v, want %+v", got, want)
		}
		if got := byName["mux"]; got.VendorAbsent != "not-stated" || got.LicenseAbsent != "not-stated" ||
			got.Vendor != "" || got.License != "" {
			t.Errorf("mux states neither and reads %+v", got)
		}
		// The component whose vendor is the word for none is one with a vendor.
		if got := byName["blob"]; got.Vendor != "not stated" || got.VendorAbsent != "" {
			t.Errorf("blob reads %+v", got)
		}

		for query, names := range map[string][]string{
			"?name=LIB&name=yaml":                                {"libssl", "yaml", "zlib"},
			"?name=lib&exclude_name=z":                           {"libssl"},
			"?license=Zlib&license=GPL-3.0-or-later":             {"bash", "zlib"},
			"?license_absent=not-stated&license=Zlib":            {"mux", "zlib"},
			"?exclude_license_absent=not-stated&ecosystem=deb":   {"bash", "libssl", "zlib"},
			"?vendor_absent=not-stated&exclude_ecosystem=deb":    {"mux"},
			"?exclude_vendor_absent=not-stated&ecosystem=golang": {"yaml"},
			"?vendor=" + url.QueryEscape("Acme & Söhne; GmbH"):   {"yaml"},
			"?exclude_vendor=Debian&ecosystem=deb":               {"bash", "zlib"},
			"?exclude_license=Zlib&ecosystem=deb":                {"bash", "libssl"},
			"?vendor=not+stated":                                 {"blob"},
			"?ecosystem=deb&sort=license&desc=true":              {"zlib", "bash", "libssl"},
			"?ecosystem=deb&limit=1&offset=2":                    {"zlib"},
			"?license_absent=not-recorded":                       {},
		} {
			var narrowed analyticsapi.ComponentLicensesBody
			httpapitest.Read(t, r, "reader", licensesAt+query, &narrowed)
			got := []string{}
			for _, one := range narrowed.Items {
				got = append(got, one.Name)
			}
			if !slices.Equal(got, names) {
				t.Errorf("%s lists %q, want %q", query, got, names)
			}
			if narrowed.Components != 7 || narrowed.WithoutVendor != 2 {
				t.Errorf("%s: the build's own counts read %+v", query, narrowed)
			}
		}
		for _, refused := range []string{"?sort=purl", "?license_absent=none", "?limit=0"} {
			if got := r.As(t, "reader", http.MethodGet, licensesAt+refused); got != http.StatusUnprocessableEntity {
				t.Errorf("%s answered %d, want it refused", refused, got)
			}
		}
	})
}

// shipsWorded files a build stating the same licenses in different words, and
// some the SPDX License List does not know.
func shipsWorded(t *testing.T, r *httpapitest.Reach) {
	t.Helper()
	snap := graph.Snapshot{Root: httpapitest.SeededRoot}
	for name, license := range map[string]string{
		"a-mit": "MIT", "b-expat": "Expat", "c-gpl": "GPL", "d-choice": "Expat OR GPL-3.0",
		"e-later": "GPLv3+", "f-mixed": "Apache 2.0 AND GPL", "g-silent": "", "h-hostile": "=1+1 AND MIT",
	} {
		d := graph.Described{Purl: "pkg:deb/debian/" + name + "@1", Name: name, Version: "1", Supplier: "Debian", License: license}
		snap.Components = append(snap.Components, d)
		snap.Dependencies = append(snap.Dependencies, graph.Dependency{Parent: httpapitest.SeededRoot, Child: d})
	}
	r.Scan(t, "component-licenses", snap, nil)
}

func TestABuildsLicensesAreNamedByTheSPDXList(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		shipsWorded(t, r)
		var all analyticsapi.ComponentLicensesBody
		httpapitest.Read(t, r, "reader", licensesAt, &all)
		if all.Total != 8 || all.WithoutLicense != 1 || all.WithoutSPDX != 1 || all.PartlySPDX != 2 || all.Named != nil {
			t.Errorf("the build reads %+v", all)
		}
		says := map[string]string{}
		for _, one := range all.Items {
			says[one.Name] = one.License + "|" + one.SPDXLicense + "|" + string(one.SPDXAbsent) + "|" + strings.Join(one.Unlisted, ";")
		}
		for name, want := range map[string]string{
			"b-expat": "Expat|MIT||", "c-gpl": "GPL||no-spdx-name|", "d-choice": "Expat OR GPL-3.0|MIT OR GPL-3.0-only||",
			"f-mixed": "Apache 2.0 AND GPL|Apache-2.0 AND GPL||GPL", "g-silent": "||not-stated|",
		} {
			if says[name] != want {
				t.Errorf("%s reads %q, want %q", name, says[name], want)
			}
		}

		for query, names := range map[string][]string{
			"?spdx_license=MIT": {"a-mit", "b-expat"},
			"?spdx_license=" + url.QueryEscape("MIT OR GPL-3.0-only"):            {"d-choice"},
			"?spdx_license_absent=no-spdx-name":                                  {"c-gpl"},
			"?exclude_spdx_license_absent=no-spdx-name&exclude_spdx_license=MIT": {"d-choice", "e-later", "f-mixed", "g-silent", "h-hostile"},
			"?license_contains=GPL-3.0":                                          {"d-choice", "e-later"},
			"?license_contains=gpl":                                              {"c-gpl", "f-mixed"},
			"?exclude_license_contains=expat&exclude_license_contains=GPL":       {"e-later", "g-silent"},
			"?spdx_license=MIT&license=Expat":                                    {"b-expat"},
			"?sort=spdx_license&spdx_license=MIT&spdx_license_absent=no-spdx-name&license_contains=GPL-3.0&desc=true": {},
		} {
			var narrowed analyticsapi.ComponentLicensesBody
			httpapitest.Read(t, r, "reader", licensesAt+query, &narrowed)
			got := []string{}
			for _, one := range narrowed.Items {
				got = append(got, one.Name)
			}
			if !slices.Equal(got, names) {
				t.Errorf("%s lists %q, want %q", query, got, names)
			}
		}

		// What a name was found as is the build's, whatever else narrows it.
		var named analyticsapi.ComponentLicensesBody
		httpapitest.Read(t, r, "reader", licensesAt+"?name=nothing&license_contains=GPL-3.0&exclude_license_contains=ISC", &named)
		want := []analyticsapi.LicenseNamedBody{
			{Asked: "GPL-3.0", Found: []string{"GPL-3.0-only", "GPL-3.0-or-later"}}, {Asked: "ISC", Found: []string{}},
		}
		if !reflect.DeepEqual(named.Named, want) || named.Total != 0 {
			t.Errorf("the names were found as %+v, want %+v", named.Named, want)
		}
		if got := r.As(t, "reader", http.MethodGet, licensesAt+"?vendor_absent=no-spdx-name"); got != http.StatusUnprocessableEntity {
			t.Errorf("a reason no vendor has answered %d, want it refused", got)
		}

		// Counted by SPDX license where no field is given.
		var groups struct {
			Items []analyticsapi.LicenseGroupBody `json:"items"`
		}
		httpapitest.Read(t, r, "reader", licenseGroupsAt, &groups)
		if len(groups.Items) == 0 || groups.Items[0].Value != "MIT" || groups.Items[0].Components != 2 ||
			!slices.Equal(groups.Items[0].Wordings, []string{"Expat", "MIT"}) || groups.Items[0].Worded != 2 {
			t.Errorf("the build is counted as %+v", groups.Items)
		}
		groups.Items = nil
		httpapitest.Read(t, r, "reader", licenseGroupsAt+"?by=license&search=apache", &groups)
		if len(groups.Items) != 1 || groups.Items[0].SPDXLicense != "Apache-2.0 AND GPL" ||
			!slices.Equal(groups.Items[0].Unlisted, []string{"GPL"}) || groups.Items[0].Wordings != nil {
			t.Errorf("a group by license reads %+v", groups.Items)
		}
	})
}

// A file holds both wordings of a license by default, says how much of it the
// list knows, and what a license asked for was found as.
func TestAnExportHoldsTheLicenseInBothWords(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		shipsWorded(t, r)
		file := httpapitest.AsPerson(t, r, "reader", http.MethodGet, licensesAt+".xlsx?exclude_license_contains=GPL-3.0", "")
		if file.Code != http.StatusOK {
			t.Fatalf("the workbook answered %d: %s", file.Code, file.Body)
		}
		rows := sheetRowsOf(t, file.Body.Bytes(), "xl/worksheets/sheet1.xml")
		want := [][]string{
			{"name", "version", "type", "vendor", "license", "spdx_license", "spdx_match", "purl"},
			{"a-mit", "1", "deb", "Debian", "MIT", "MIT", "full", "pkg:deb/debian/a-mit@1"},
			{"b-expat", "1", "deb", "Debian", "Expat", "MIT", "full", "pkg:deb/debian/b-expat@1"},
			{"c-gpl", "1", "deb", "Debian", "GPL", "no SPDX name", "none", "pkg:deb/debian/c-gpl@1"},
			{"f-mixed", "1", "deb", "Debian", "Apache 2.0 AND GPL", "Apache-2.0 AND GPL", "partial", "pkg:deb/debian/f-mixed@1"},
			{"g-silent", "1", "deb", "Debian", "not stated", "not stated", "not stated", "pkg:deb/debian/g-silent@1"},
			{"h-hostile", "1", "deb", "Debian", "=1+1 AND MIT", "=1+1 AND MIT", "partial", "pkg:deb/debian/h-hostile@1"},
		}
		if !slices.EqualFunc(rows, want, slices.Equal[[]string]) {
			t.Errorf("the workbook holds %q, want %q", rows, want)
		}
		about := map[string]string{}
		for _, row := range sheetRowsOf(t, file.Body.Bytes(), "xl/worksheets/sheet2.xml") {
			about[row[0]] = strings.Join(row[1:], "")
		}
		if about["license does not contain"] != "GPL-3.0 (GPL-3.0-only, GPL-3.0-or-later)" {
			t.Errorf("the workbook states %q", about)
		}

		file = httpapitest.AsPerson(t, r, "reader", http.MethodGet,
			licensesAt+".csv?spdx_license_absent=no-spdx-name&license_contains=ISC&column=spdx_license", "")
		if body := file.Body.String(); !strings.Contains(body, "ISC (none in this build)") || !strings.Contains(body, "no SPDX name") {
			t.Errorf("the CSV states %q", body)
		}
		// A spreadsheet reads what the producer wrote as text in either column.
		file = httpapitest.AsPerson(t, r, "reader", http.MethodGet,
			licensesAt+".csv?name=hostile&column=license&column=spdx_license", "")
		if body := file.Body.String(); !strings.Contains(body, "'=1+1 AND MIT,'=1+1 AND MIT") {
			t.Errorf("the CSV holds %q", body)
		}
	})
}

// groupFilter is the filter a group's row opens the list with.
func groupFilter(by string, group analyticsapi.LicenseGroupBody) string {
	if group.Absent != "" {
		return url.Values{by + "_absent": {string(group.Absent)}}.Encode()
	}
	return url.Values{by: {group.Value}}.Encode()
}

// eachGroupOpens reads the groups by each field and the list each one opens,
// and answers how many it compared.
func eachGroupOpens(t *testing.T, r *httpapitest.Reach, narrowed string) int {
	t.Helper()
	examined := 0
	var whole analyticsapi.ComponentLicensesBody
	httpapitest.Read(t, r, "reader", licensesAt+"?"+narrowed, &whole)
	for _, by := range []string{"spdx_license", "license", "vendor", "ecosystem"} {
		var groups struct {
			Items []analyticsapi.LicenseGroupBody `json:"items"`
			Total int                             `json:"total"`
		}
		httpapitest.Read(t, r, "reader", licenseGroupsAt+"?limit=500&by="+by+"&"+narrowed, &groups)
		if groups.Total != len(groups.Items) {
			t.Errorf("by %s, %d groups of %d", by, len(groups.Items), groups.Total)
		}
		counted := 0
		for _, group := range groups.Items {
			counted += group.Components
			var rows analyticsapi.ComponentLicensesBody
			httpapitest.Read(t, r, "reader", licensesAt+"?limit=1&"+narrowed+"&"+groupFilter(by, group), &rows)
			if rows.Total != group.Components {
				t.Errorf("by %s, %+v opens %d rows", by, group, rows.Total)
			}
			examined++
		}
		if counted != whole.Total {
			t.Errorf("the groups by %s hold %d of %d components", by, counted, whole.Total)
		}
	}
	return examined
}

func TestAGroupOfABuildsComponentsCountsTheRowsItOpens(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		shipsLicensed(t, r)
		for _, narrowed := range []string{"", "name=l", "license_contains=GPL-3.0&license_contains=mit", "exclude_ecosystem=golang&exclude_name=bash"} {
			if eachGroupOpens(t, r, narrowed) == 0 {
				t.Fatalf("%q: no group was examined", narrowed)
			}
		}
	})
}

// Every inventory a supported producer wrote, filed as a build, lists every
// component it names, in groups that hold them all.
func TestEveryProducersInventoryIsListedByLicense(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		files, err := filepath.Glob("../../sbom/testdata/*.*")
		if err != nil {
			t.Fatal(err)
		}
		read, licensed := 0, 0
		for _, file := range files {
			name := filepath.Base(file)
			if !strings.HasSuffix(name, ".cdx.json") && !strings.HasSuffix(name, ".cdx.xml") &&
				!strings.HasSuffix(name, ".spdx.json") && !strings.HasSuffix(name, ".spdx3.json") {
				continue
			}
			held, err := os.Open(file) //nolint:gosec // G304: a fixture of this repository
			if err != nil {
				t.Fatal(err)
			}
			doc, err := sbom.Read(held, sbom.Limits{})
			_ = held.Close()
			if err != nil || len(doc.Components) == 0 {
				// A fixture for a refusal, or one shipping nothing.
				continue
			}
			r.Scan(t, "license-"+name, doc.Snapshot(httpapitest.SeededRoot), nil)
			var all analyticsapi.ComponentLicensesBody
			httpapitest.Read(t, r, "reader", licensesAt, &all)
			if all.Components == 0 || all.NotRecorded != 0 || all.Total != all.Components {
				t.Errorf("%s: the build reads %d components, %d listed, %d not recorded",
					name, all.Components, all.Total, all.NotRecorded)
			}
			if all.WithoutLicense < all.Components {
				licensed++
			}
			var groups struct {
				Items []analyticsapi.LicenseGroupBody `json:"items"`
			}
			httpapitest.Read(t, r, "reader", licenseGroupsAt+"?limit=500", &groups)
			counted := 0
			for _, group := range groups.Items {
				counted += group.Components
			}
			if counted != all.Components {
				t.Errorf("%s: the licenses hold %d of %d components", name, counted, all.Components)
			}
			read++
		}
		if read == 0 || licensed == 0 {
			t.Fatalf("%d inventories were read and %d state a license, so this checked nothing", read, licensed)
		}
	})
}

// sheetRowsOf is the text of every row of one sheet of a workbook.
func sheetRowsOf(t *testing.T, book []byte, part string) [][]string {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(book), int64(len(book)))
	if err != nil {
		t.Fatalf("the file is no workbook: %v", err)
	}
	file, err := archive.Open(part)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	var sheet struct {
		Rows []struct {
			Cells []struct {
				At      string `xml:"r,attr"`
				Text    string `xml:"is>t"`
				Formula string `xml:"f"`
			} `xml:"c"`
		} `xml:"sheetData>row"`
	}
	if err := xml.Unmarshal(body, &sheet); err != nil {
		t.Fatal(err)
	}
	var out [][]string
	for _, row := range sheet.Rows {
		var cells []string
		for _, cell := range row.Cells {
			if cell.Formula != "" {
				t.Errorf("cell %s holds a formula: %q", cell.At, cell.Formula)
			}
			// An empty value has no cell, so a cell goes where it says.
			for at := int(cell.At[0] - 'A'); len(cells) < at; {
				cells = append(cells, "")
			}
			cells = append(cells, cell.Text)
		}
		out = append(out, cells)
	}
	return out
}

// The three files hold the rows the list holds for the same filters and
// order, with the columns asked for.
func TestAnExportHoldsWhatTheListShows(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		shipsLicensed(t, r)
		const asked = "?exclude_ecosystem=deb&sort=vendor&desc=true"
		var list analyticsapi.ComponentLicensesBody
		httpapitest.Read(t, r, "reader", licensesAt+asked, &list)
		want := [][]string{{"name", "vendor", "license"}}
		for _, one := range list.Items {
			vendor, license := one.Vendor, one.License
			if one.VendorAbsent != "" {
				vendor = "not stated"
			}
			if one.LicenseAbsent != "" {
				license = "not stated"
			}
			want = append(want, []string{one.Name, vendor, license})
		}
		if len(want) != 5 {
			t.Fatalf("the list holds %d rows, want 4", len(want)-1)
		}
		// Asked for out of order, and written in the file's own.
		const columns = "&column=license&column=name&column=vendor"

		file := httpapitest.AsPerson(t, r, "reader", http.MethodGet, licensesAt+".xlsx"+asked+columns, "")
		if file.Code != http.StatusOK {
			t.Fatalf("the workbook answered %d: %s", file.Code, file.Body)
		}
		if got := file.Header().Get("Content-Disposition"); !strings.Contains(got, "licenses-mine-master-broadcom") ||
			!strings.Contains(got, ".xlsx") {
			t.Errorf("the workbook is named %q", got)
		}
		same := func(what string, got [][]string) {
			t.Helper()
			if !slices.EqualFunc(got, want, slices.Equal[[]string]) {
				t.Errorf("the %s holds %q, want %q", what, got, want)
			}
		}
		same("workbook", sheetRowsOf(t, file.Body.Bytes(), "xl/worksheets/sheet1.xml"))
		about := map[string]string{}
		for _, row := range sheetRowsOf(t, file.Body.Bytes(), "xl/worksheets/sheet2.xml") {
			about[row[0]] = strings.Join(row[1:], "")
		}
		if about["build"] != "mine master (broadcom)" || about["components"] != "4 of 7" ||
			about["type is not"] != "deb" || about["taken on"] == "" {
			t.Errorf("the workbook states %q", about)
		}

		file = httpapitest.AsPerson(t, r, "reader", http.MethodGet, licensesAt+".csv"+asked+columns, "")
		lines, err := csv.NewReader(strings.NewReader(file.Body.String())).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		rows := httpapitest.RowsUnder(lines)
		if got := rows[len(rows)-1]; len(rows) != 5 {
			t.Errorf("the CSV holds %d rows, the last %q", len(rows)-1, got)
		}
		for i, row := range rows {
			for j, cell := range row {
				// What a spreadsheet would evaluate is led by an apostrophe.
				if bare := strings.TrimPrefix(cell, "'"); bare != want[i][j] ||
					(cell == bare && strings.ContainsAny(cell[:1], "=+@")) {
					t.Errorf("the CSV holds %q for %q", cell, want[i][j])
				}
			}
		}

		file = httpapitest.AsPerson(t, r, "reader", http.MethodGet, licensesAt+".json"+asked+columns, "")
		var held struct {
			Items []map[string]string `json:"items"`
		}
		if err := json.Unmarshal(file.Body.Bytes(), &held); err != nil {
			t.Fatalf("the JSON does not parse: %v: %s", err, file.Body)
		}
		got := want[:1:1]
		for _, item := range held.Items {
			if len(item) != 3 {
				t.Errorf("an item holds %v, want the three columns asked for", item)
			}
			got = append(got, []string{item["name"], item["vendor"], item["license"]})
		}
		same("JSON", got)

		if got := r.As(t, "reader", http.MethodGet, licensesAt+".csv?column=supplier"); got != http.StatusUnprocessableEntity {
			t.Errorf("a column there is not answered %d", got)
		}
	})
}

// Excel is offered where the shared writer is given it and nowhere else.
func TestAnotherExportOffersNoWorkbook(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		const other = "/v1/products/mine/branches-and-tags/master/variants/broadcom/unmatched-components.xlsx"
		if got := r.As(t, "reader", http.MethodGet, other); got != http.StatusUnprocessableEntity {
			t.Errorf("another list's workbook answered %d, want it refused", got)
		}
	})
}
