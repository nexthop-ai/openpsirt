// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package graph

import "strings"

// PurlPrefix is a package identifier somebody typed to choose components by:
// a whole package such as `pkg:github/sonic-net/sonic-swss`, everything
// under a path such as `pkg:github/sonic-net/`, or, read by ParsePurlStart,
// every package starting with the text before a closing `*`, such as
// `pkg:deb/debian/linux-image-*`.
//
// Matched against the package a component's identifier names, reduced the
// way identity reduces it: version, qualifiers and subpath cut, escapes
// decoded, the type lowercased. Compared without regard to capitals, as every
// name people type is. It is never part of a statement: no stored column holds
// an identifier reduced and folded this way, so each one is read and tested
// here.
type PurlPrefix struct {
	// wanted is the typed prefix reduced and folded, and under says it ends
	// on a separator or a `*`, so it is the start of every package it
	// chooses rather than one package.
	wanted string
	under  bool
}

// ParsePurlStart is ParsePurlPrefix taking a closing `*` as the start of
// every package it chooses. One ending in `*` that holds another `*`, a
// version, qualifiers or a subpath names nothing, since a start of a package
// names none of those.
func ParsePurlStart(typed string) PurlPrefix {
	typed = strings.TrimSpace(typed)
	before, start := strings.CutSuffix(typed, "*")
	if !start {
		return ParsePurlPrefix(typed)
	}
	if strings.ContainsAny(before, "*?#") || !named(before) {
		return PurlPrefix{}
	}
	// A version separator, even with nothing after it, starts a version:
	// PackageOf cuts a bare trailing one and reports no version.
	if at := strings.LastIndex(before, "@"); at > 0 && before[at-1] != '/' {
		return PurlPrefix{}
	}
	return PurlPrefix{wanted: strings.ToLower(canonicalPurl(before)), under: true}
}

// ParsePurlPrefix reads a typed prefix. A prefix with no `pkg:` scheme or
// nothing after the type names nothing, and reads as the zero value.
func ParsePurlPrefix(typed string) PurlPrefix {
	typed = strings.TrimSpace(typed)
	if cut := strings.IndexAny(typed, "?#"); cut >= 0 {
		typed = typed[:cut]
	}
	if !named(typed) {
		return PurlPrefix{}
	}
	if strings.HasSuffix(typed, "/") {
		return PurlPrefix{wanted: strings.ToLower(canonicalPurl(typed)), under: true}
	}
	base, _ := PackageOf(typed)
	return PurlPrefix{wanted: strings.ToLower(base)}
}

// named is whether a typed prefix has the `pkg:` scheme and something after
// the type.
func named(typed string) bool {
	scheme, rest, found := strings.Cut(typed, ":")
	return found && strings.EqualFold(scheme, "pkg") && strings.Contains(rest, "/")
}

// Empty is whether the prefix names nothing.
func (p PurlPrefix) Empty() bool { return p.wanted == "" }

// String is the prefix as it is matched.
func (p PurlPrefix) String() string { return p.wanted }

// Matches says whether a component's package identifier names a package the
// prefix chooses: one under the path a prefix ending on a separator names, one
// starting with the text before a closing `*`, or else that package alone, so `pkg:golang/go.opentelemetry.io/otel` takes
// neither `otel/trace`, which is its own package, nor a component with no
// identifier.
func (p PurlPrefix) Matches(purl string) bool {
	if p.wanted == "" {
		return false
	}
	base, _ := PackageOf(purl)
	if base == "" {
		return false
	}
	base = strings.ToLower(base)
	if p.under {
		return strings.HasPrefix(base, p.wanted)
	}
	return base == p.wanted
}

// PackageName is a component's identifier reduced to the package it names,
// with the version and qualifiers cut, or empty where it has none.
func PackageName(purl string) string {
	base, _ := PackageOf(purl)
	return base
}

// Ecosystem is the type a component's identifier names, lowercased, or empty
// where it has none.
func Ecosystem(purl string) string {
	return PartsOfPurl(purl).Type
}
