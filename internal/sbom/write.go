// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package sbom

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"github.com/nexthop-ai/openpsirt/internal/cpename"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// WriteInventory writes what a variant contains, in the form a scanner reads.
//
// The scanner is fed from what we stored rather than from the file a build
// sent, because that file is not kept: a nightly scan is superseded the next
// night and its documents go. Re-scanning a year-old release against today's
// vulnerability data has to work from the inventory, which means whatever was
// not stored cannot be scanned — that is why a component's second identifier
// scheme is captured at ingest rather than when a scanner first wants it.
//
// Only what identifies a component is written. A scanner matches on identity,
// not on structure; the structure is ours, and it is what turns one reported
// issue into the occurrences it occupies.
//
// A component whose matcher reads its CPE is written once more under each other
// name the vulnerability database files its product under (REQ-93), because a
// component carries one CPE. A copy differs in its CPE and its reference alone;
// NamedIn reads the reference back.
//
// The product itself is left out. It is not a package any database has heard
// of, and including it invites a match on a name that happens to collide.
func WriteInventory(w io.Writer, components []graph.Described) error {
	sorted := make([]graph.Described, len(components))
	copy(sorted, components)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Name != sorted[j].Name {
			return sorted[i].Name < sorted[j].Name
		}
		return sorted[i].Version < sorted[j].Version
	})

	type written struct {
		BomRef  string `json:"bom-ref"`
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Purl    string `json:"purl,omitempty"`
		CPE     string `json:"cpe,omitempty"`
	}

	out := struct {
		BomFormat   string    `json:"bomFormat"`
		SpecVersion string    `json:"specVersion"`
		Version     int       `json:"version"`
		Components  []written `json:"components"`
	}{BomFormat: string(CycloneDX), SpecVersion: "1.6", Version: 1}

	for _, c := range sorted {
		out.Components = append(out.Components, written{
			// Our own identity, so that what comes back can be matched to what
			// went in without depending on a name being unique.
			BomRef: c.Identity(), Type: "library",
			Name: c.Name, Version: c.Version, Purl: withDistro(c.Purl), CPE: c.CPE,
		})
		if !c.ReadsCPE() {
			continue
		}
		for _, other := range cpename.Others(c.CPE) {
			out.Components = append(out.Components, written{
				BomRef: c.Identity() + copied + other.Part + copied + other.Name, Type: "library",
				Name: c.Name, Version: c.Version, Purl: withDistro(c.Purl), CPE: other.CPE,
			})
		}
	}

	if err := json.NewEncoder(w).Encode(out); err != nil {
		return fmt.Errorf("write the inventory for scanning: %w", err)
	}
	return nil
}

// copied separates a component's identity from the other name a copy of it is
// written under. An identity is hexadecimal, so it holds none.
const copied = ":"

// NamedIn is the other name a component's copy was written under, by the
// reference WriteInventory gave it, or empty for the component itself.
func NamedIn(ref string) string {
	_, partAndName, _ := strings.Cut(ref, copied)
	_, name, _ := strings.Cut(partAndName, copied)
	return name
}

// withDistro is a package identifier with its distribution stated in the one
// qualifier the scanner reads, where the identifier states it another way.
//
// A distribution's package is matched against that distribution's advisories
// only when the scanner knows which release it is. An identifier spelling the
// release as `os_name` and `os_version` left the scanner matching a Debian
// image by its package names alone: 3 matches against 66 for 142 packages of
// one real image.
func withDistro(purl string) string {
	parts := graph.PartsOfPurl(purl)
	if parts.Distro == "" || parts.DistroStated {
		return purl
	}
	body, subpath, _ := strings.Cut(purl, "#")
	joiner := "?"
	if strings.Contains(body, "?") {
		joiner = "&"
	}
	body += joiner + "distro=" + url.QueryEscape(parts.Distro)
	if subpath != "" {
		body += "#" + subpath
	}
	return body
}
