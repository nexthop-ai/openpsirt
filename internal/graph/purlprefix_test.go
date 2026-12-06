// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package graph_test

import (
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/graph"
)

func TestAPurlPrefixMatchesOnePackageOrAPathWithTheVersionAndQualifiersCut(t *testing.T) {
	cases := []struct {
		prefix, purl string
		want         bool
	}{
		{"pkg:github/sonic-net/sonic-swss", "pkg:github/sonic-net/sonic-swss@2126d2752826", true},
		{"pkg:github/sonic-net/sonic-swss", "pkg:github/sonic-net/sonic-swss-common@1a2b", false},
		// A package is not a path: what sits under it is a package of its own.
		{"pkg:golang/go.opentelemetry.io/otel", "pkg:golang/go.opentelemetry.io/otel/trace@v1.2.0", false},
		{"pkg:golang/go.opentelemetry.io/otel/", "pkg:golang/go.opentelemetry.io/otel/trace@v1.2.0", true},
		{"pkg:github/sonic-net/", "pkg:github/sonic-net/sonic-swss-common@1a2b", true},
		{"pkg:github/sonic-net/", "pkg:github/sonic-netx/thing@1", false},
		{"pkg:golang/github.com/sonic-net/", "pkg:golang/github.com/sonic-net/sonic-gnmi@v0.1.0", true},
		// The qualifiers and the version a typed prefix carries are cut too.
		{"pkg:deb/debian/curl@8.1?arch=amd64", "pkg:deb/debian/curl@7.0?distro=debian-12", true},
		// Capitals are ignored on both sides, and an escape reads as what it spells.
		{"PKG:GitHub/Sonic-Net/", "pkg:github/sonic-net/sonic-swss@1", true},
		{"pkg:npm/@babel/core", "pkg:npm/%40babel/core@7.0.0", true},
		// A component with no identifier and a prefix naming no package match nothing.
		{"pkg:github/sonic-net/", "", false},
		{"sonic-swss", "pkg:github/sonic-net/sonic-swss@1", false},
		{"pkg:", "pkg:github/sonic-net/sonic-swss@1", false},
	}
	for _, c := range cases {
		if got := graph.ParsePurlPrefix(c.prefix).Matches(c.purl); got != c.want {
			t.Errorf("%q against %q: got %v, want %v", c.prefix, c.purl, got, c.want)
		}
	}
}

func TestAPurlStartChoosesEveryPackageBeginningWithTheTextBeforeTheStar(t *testing.T) {
	cases := []struct {
		start, purl string
		want        bool
	}{
		{"pkg:deb/debian/linux-image-*", "pkg:deb/debian/linux-image-6.12.41+deb13-sonic-amd64@6.12.41", true},
		{"PKG:Deb/Debian/Linux-Image-*", "pkg:deb/debian/linux-image-6.1.0@6.1.0?arch=amd64", true},
		{"pkg:deb/debian/linux-image-*", "pkg:deb/debian/linux-headers-6.1.0@6.1.0", false},
		{"pkg:deb/debian/linux-image-*", "pkg:deb/ubuntu/linux-image-6.1.0@6.1.0", false},
		{"pkg:deb/debian/*", "pkg:deb/debian/curl@8.1", true},
		{"pkg:golang/github.com/sonic-*", "pkg:golang/github.com/sonic-net/sonic-gnmi@v0.1.0", true},
		{"pkg:npm/@babel/co*", "pkg:npm/%40babel/core@7.0.0", true},
		{"pkg:deb/debian/linux-image-*", "", false},
		// Without a star a value is a prefix as ParsePurlPrefix reads it.
		{"pkg:deb/debian/curl", "pkg:deb/debian/curl@8.1", true},
		{"pkg:deb/debian/curl", "pkg:deb/debian/curl-dev@8.1", false},
		// No type, a second star, a version or qualifiers name nothing.
		{"pkg:*", "pkg:deb/debian/curl@8.1", false},
		{"pkg:deb*", "pkg:deb/debian/curl@8.1", false},
		{"pkg:deb/*/cu*", "pkg:deb/debian/curl@8.1", false},
		{"pkg:deb/debian/curl@8*", "pkg:deb/debian/curl@8.1", false},
		{"pkg:deb/debian/curl?arch=*", "pkg:deb/debian/curl@8.1?arch=amd64", false},
	}
	for _, c := range cases {
		if got := graph.ParsePurlStart(c.start).Matches(c.purl); got != c.want {
			t.Errorf("%q against %q: got %v, want %v", c.start, c.purl, got, c.want)
		}
	}
	// A start naming a version or qualifiers names nothing at all, so a
	// condition on it is refused rather than matching nothing.
	for _, start := range []string{"pkg:*", "pkg:deb*", "pkg:deb/*/cu*", "pkg:deb/debian/curl@8*",
		"pkg:deb/debian/curl@*", "pkg:deb/debian/curl?arch=*", "pkg:deb/debian/curl#sub*"} {
		if !graph.ParsePurlStart(start).Empty() {
			t.Errorf("%q read as a start", start)
		}
	}
	if graph.ParsePurlStart("pkg:npm/@babel/co*").Empty() {
		t.Error("a scope after a slash read as a version")
	}
	// A star is matched as itself where a prefix is read without one.
	if graph.ParsePurlPrefix("pkg:deb/debian/linux-image-*").Matches("pkg:deb/debian/linux-image-6.1.0@6.1.0") {
		t.Error("ParsePurlPrefix took a star as the start of a name")
	}
}
