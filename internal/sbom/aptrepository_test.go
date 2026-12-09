// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package sbom_test

import "testing"

// A Debian package from a third-party apt repository states the repository as
// a distribution reference, its suite and component in the comment, as
// sonic-buildimage's inventory does. Either encoding reads it, on a Debian
// package alone.
func TestADebianPackageStatesTheAptRepositoryItCameFrom(t *testing.T) {
	json := `{"bomFormat":"CycloneDX","specVersion":"1.6",
"metadata":{"component":{"type":"operating-system","name":"sonic","version":"1.0","bom-ref":"root"}},
"components":[
 {"type":"library","name":"containerd.io","version":"1.7.27-1","bom-ref":"a",
  "externalReferences":[
   {"type":"distribution","url":"https://github.com/example/releases/containerd.io_1.7.27-1.deb"},
   {"comment":"bookworm/stable","url":"https://download.docker.com/linux/debian","type":"distribution"},
   {"type":"distribution","url":"https://elsewhere.example/debian","comment":"trixie/main"}],
  "purl":"pkg:deb/docker/containerd.io@1.7.27-1"},
 {"type":"library","name":"left-pad","version":"1.3.0","bom-ref":"b","purl":"pkg:npm/left-pad@1.3.0",
  "externalReferences":[{"type":"distribution","url":"https://registry.example/left-pad","comment":"stable/main"}]}
],
"dependencies":[{"ref":"root","dependsOn":["a","b"]}]}`
	xml := `<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <metadata><component type="operating-system" bom-ref="root"><name>sonic</name><version>1.0</version></component></metadata>
  <components>
    <component type="library" bom-ref="a">
      <name>containerd.io</name><version>1.7.27-1</version>
      <purl>pkg:deb/docker/containerd.io@1.7.27-1</purl>
      <externalReferences>
        <reference type="distribution"><url>https://github.com/example/releases/containerd.io_1.7.27-1.deb</url></reference>
        <reference type="distribution"><url>https://download.docker.com/linux/debian</url><comment>bookworm/stable</comment></reference>
        <reference type="distribution"><url>https://elsewhere.example/debian</url><comment>trixie/main</comment></reference>
      </externalReferences>
    </component>
    <component type="library" bom-ref="b">
      <name>left-pad</name><version>1.3.0</version>
      <purl>pkg:npm/left-pad@1.3.0</purl>
      <externalReferences>
        <reference type="distribution"><url>https://registry.example/left-pad</url><comment>stable/main</comment></reference>
      </externalReferences>
    </component>
  </components>
  <dependencies><dependency ref="root"><dependency ref="a"/><dependency ref="b"/></dependency></dependencies>
</bom>`
	for name, body := range map[string]string{"JSON": json, "XML": xml} {
		stated := map[string][2]string{}
		for _, c := range read(t, body).Components {
			stated[c.Name] = [2]string{c.AptRepository, c.AptSuite}
		}
		if got := stated["containerd.io"]; got != [2]string{"https://download.docker.com/linux/debian", "bookworm/stable"} {
			t.Errorf("%s: containerd.io states %q, want the first distribution reference with a comment", name, got)
		}
		if got := stated["left-pad"]; got != [2]string{} {
			t.Errorf("%s: an npm package states the apt repository %q", name, got)
		}
	}
}
