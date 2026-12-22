// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package sbom_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/sbom"
)

func TestWhatWeStoredCanBeScanned(t *testing.T) {
	// The scanner is fed from the graph rather than from the file a build
	// sent, because that file is not kept. Whatever survives this round trip
	// is what can ever be matched against a vulnerability database.
	held := []graph.Described{
		{Name: "libc6", Version: "2.41", Purl: "pkg:deb/debian/libc6@2.41",
			CPE: "cpe:2.3:a:gnu:glibc:2.41:*:*:*:*:*:*:*"},
		{Name: "frr", Version: "10.5.4-sonic-0", Purl: "pkg:deb/sonic/frr@10.5.4-sonic-0",
			UpstreamName: "frr", UpstreamVersion: "10.5.4"},
	}

	var out bytes.Buffer
	if err := sbom.WriteInventory(&out, held); err != nil {
		t.Fatalf("write: %v", err)
	}

	// It has to read back as the format a scanner accepts, which our own
	// reader is the nearest thing to hand for checking.
	doc, err := sbom.Read(bytes.NewReader(out.Bytes()), sbom.Limits{})
	if err != nil {
		t.Fatalf("what we wrote does not read back: %v", err)
	}
	if len(doc.Components) != 2 {
		t.Errorf("read back %d components, wrote 2", len(doc.Components))
	}
	// It names no product of its own. The product is not a package any
	// database has heard of, and including it invites a match on a name that
	// happens to collide.
	if doc.RootDeclared {
		t.Error("an inventory for scanning named a product of its own")
	}

	var written struct {
		BomFormat  string `json:"bomFormat"`
		Components []struct {
			BomRef  string `json:"bom-ref"`
			Name    string `json:"name"`
			Version string `json:"version"`
			Purl    string `json:"purl"`
			CPE     string `json:"cpe"`
		} `json:"components"`
	}
	if err := json.Unmarshal(out.Bytes(), &written); err != nil {
		t.Fatal(err)
	}
	if written.BomFormat != "CycloneDX" || len(written.Components) != 2 {
		t.Fatalf("wrote %d components in %q", len(written.Components), written.BomFormat)
	}

	// Sorted, so two runs over the same inventory produce the same bytes and a
	// scanner's own caching is not defeated by our ordering.
	if written.Components[0].Name != "frr" {
		t.Errorf("written in %q order", written.Components[0].Name)
	}
	// Both identifier schemes survive: one of them is what matches components
	// a package identifier alone would miss.
	for _, c := range written.Components {
		if c.Name == "libc6" && c.CPE == "" {
			t.Error("the platform enumeration was dropped on the way to the scanner")
		}
		if c.Purl == "" {
			t.Errorf("%s went to the scanner with no package identifier", c.Name)
		}
		if c.BomRef == "" {
			t.Errorf("%s went to the scanner with nothing to match it back by", c.Name)
		}
	}
}

func TestTheScannerIsToldADistributionStatedAsANameAndAVersion(t *testing.T) {
	held := []graph.Described{
		{Name: "acl", Version: "2.3.2-2",
			Purl: "pkg:deb/debian/acl@2.3.2-2?os_distro=trixie&os_name=debian&os_version=13"},
		{Name: "bash", Version: "5.2", Purl: "pkg:deb/debian/bash@5.2?distro=debian-12"},
		{Name: "zlib", Version: "1.3", Purl: "pkg:deb/debian/zlib@1.3"},
	}
	var out bytes.Buffer
	if err := sbom.WriteInventory(&out, held); err != nil {
		t.Fatalf("write: %v", err)
	}
	var written struct {
		Components []struct {
			Name string `json:"name"`
			Purl string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(out.Bytes(), &written); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"acl":  "pkg:deb/debian/acl@2.3.2-2?os_distro=trixie&os_name=debian&os_version=13&distro=debian-13",
		"bash": "pkg:deb/debian/bash@5.2?distro=debian-12",
		"zlib": "pkg:deb/debian/zlib@1.3",
	}
	for _, c := range written.Components {
		if c.Purl != want[c.Name] {
			t.Errorf("%s went to the scanner as %q, want %q", c.Name, c.Purl, want[c.Name])
		}
	}
}

func TestTheDistributionIsAddedBeforeTheSubpath(t *testing.T) {
	// A subpath follows the qualifiers, so a qualifier appended after it
	// would be read as part of the subpath.
	held := []graph.Described{{Name: "x", Version: "1",
		Purl: "pkg:deb/debian/x@1?os_name=debian&os_version=12#sub/dir"}}
	var out bytes.Buffer
	if err := sbom.WriteInventory(&out, held); err != nil {
		t.Fatalf("write: %v", err)
	}
	var written struct {
		Components []struct {
			Purl string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(out.Bytes(), &written); err != nil {
		t.Fatal(err)
	}
	want := "pkg:deb/debian/x@1?os_name=debian&os_version=12&distro=debian-12#sub/dir"
	if len(written.Components) != 1 || written.Components[0].Purl != want {
		t.Errorf("wrote %+v, want %s", written.Components, want)
	}
}

func TestComponentsOfOneNameAreWrittenInVersionOrder(t *testing.T) {
	// The document is written the same way every time, so the same inventory
	// is the same bytes.
	held := []graph.Described{
		{Name: "libc", Version: "2.41", Purl: "pkg:deb/debian/libc@2.41"},
		{Name: "libc", Version: "2.36", Purl: "pkg:deb/debian/libc@2.36"},
	}
	var out bytes.Buffer
	if err := sbom.WriteInventory(&out, held); err != nil {
		t.Fatalf("write: %v", err)
	}
	var written struct {
		Components []struct {
			Version string `json:"version"`
		} `json:"components"`
	}
	if err := json.Unmarshal(out.Bytes(), &written); err != nil {
		t.Fatal(err)
	}
	if len(written.Components) != 2 || written.Components[0].Version != "2.36" {
		t.Errorf("wrote %+v, want 2.36 before 2.41", written.Components)
	}
}

// writtenAs is what an inventory holds of each component: its reference and
// its CPE.
func writtenAs(t *testing.T, held ...graph.Described) (refs, cpes []string) {
	t.Helper()
	var out bytes.Buffer
	if err := sbom.WriteInventory(&out, held); err != nil {
		t.Fatal(err)
	}
	var written struct {
		Components []struct {
			BomRef string `json:"bom-ref"`
			CPE    string `json:"cpe"`
		} `json:"components"`
	}
	if err := json.Unmarshal(out.Bytes(), &written); err != nil {
		t.Fatal(err)
	}
	for _, c := range written.Components {
		refs, cpes = append(refs, c.BomRef), append(cpes, c.CPE)
	}
	return refs, cpes
}

func TestAComponentIsWrittenOnceMoreUnderEachOtherName(t *testing.T) {
	refs, cpes := writtenAs(t, graph.Described{Name: "7zip", Version: "22.01", Purl: "pkg:generic/7zip@22.01",
		CPE: "cpe:2.3:a:7-zip:7zip:22.01:*:*:*:*:*:*:*"})
	want := []string{"cpe:2.3:a:7-zip:7zip:22.01:*:*:*:*:*:*:*", "cpe:2.3:a:7-zip:7-zip:22.01:*:*:*:*:*:*:*"}
	if !slices.Equal(cpes, want) {
		t.Fatalf("written under %v, want %v", cpes, want)
	}
	if got := sbom.NamedIn(refs[0]); got != "" {
		t.Errorf("the component itself reads as written under %q", got)
	}
	if got := sbom.NamedIn(refs[1]); got != "7-zip:7-zip" {
		t.Errorf("the copy reads as written under %q, want 7-zip:7-zip", got)
	}
}

// FreeRTOS is filed as an application and as an operating system under one
// vendor and product, so two copies of its TCP stack state one name.
func TestEveryCopyHasAReferenceOfItsOwn(t *testing.T) {
	refs, _ := writtenAs(t, graph.Described{Name: "freertos-plus-tcp", Version: "2.3.1",
		Purl: "pkg:generic/freertos-plus-tcp@2.3.1", CPE: "cpe:2.3:a:amazon:freertos-plus-tcp:2.3.1:*:*:*:*:*:*:*"})
	stated := 0
	for _, ref := range refs {
		if sbom.NamedIn(ref) == "amazon:freertos" {
			stated++
		}
	}
	if stated != 2 {
		t.Fatalf("written under amazon:freertos %d times in %v, want once for each part", stated, refs)
	}
	slices.Sort(refs)
	if once := slices.Compact(slices.Clone(refs)); len(once) != len(refs) {
		t.Errorf("two components share a reference in %v", refs)
	}
}

// Copying a component whose matcher reads its package alone would report each
// of its issues again under every name.
func TestAComponentWhoseMatcherReadsNoCPEIsWrittenOnce(t *testing.T) {
	refs, _ := writtenAs(t, graph.Described{Name: "curl", Version: "8.0.0-1", Purl: "pkg:deb/debian/curl@8.0.0-1",
		CPE: "cpe:2.3:a:haxx:curl:8.0.0:*:*:*:*:*:*:*"})
	if len(refs) != 1 {
		t.Errorf("a Debian package is written %d times, want once", len(refs))
	}
}
