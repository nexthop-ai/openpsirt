// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package graph_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/bound"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	fixtures "github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

func TestWhatAPackageWasBuiltFromIsReadFromItsIdentifier(t *testing.T) {
	for _, c := range []struct {
		purl    string
		name    string
		version string
	}{
		{"pkg:deb/debian/acl@2.3.2-2%2Bb1?arch=amd64&upstream=acl%402.3.2-2", "acl", "2.3.2-2"},
		// A binary cut from a differently named source package. The bare name
		// is the whole of what is knowable, and it is the half that matching a
		// build's own claims needs.
		{"pkg:deb/debian/apt-transport-https@3.0.3?arch=amd64&upstream=apt", "apt", ""},
		{"pkg:deb/debian/bsdextrautils@2.41.5?upstream=util-linux", "util-linux", ""},
		// An epoch contains a colon, and a version may contain more besides —
		// so the name is cut at the last separator, not the first.
		{"pkg:deb/debian/auditd@1:4.0.2-2%2Bb2?upstream=audit%401:4.0.2-2", "audit", "1:4.0.2-2"},
		// Nothing to say.
		{"pkg:deb/debian/acl@2.3.2-2", "", ""},
		{"pkg:deb/debian/acl@2.3.2-2?arch=amd64&distro=debian-13", "", ""},
		{"", "", ""},
		// A qualifier that only looks like it.
		{"pkg:deb/debian/acl@2.3.2-2?upstreamish=no", "", ""},
	} {
		name, version := graph.UpstreamFromPurl(c.purl)
		if name != c.name || version != c.version {
			t.Errorf("%s\n  read as (%q, %q), want (%q, %q)", c.purl, name, version, c.name, c.version)
		}
	}
}

func TestOneDescriptionFillsWhatAnotherLeftOut(t *testing.T) {
	// Two descriptions of one package, which is what a merged inventory
	// produces. What the first said stands — two producers disagreeing is not
	// something this can settle — and what it did not say is taken.
	kept := graph.Described{Name: "acl", Version: "2.3.2-2+b1"}
	kept.FillFrom(graph.Described{
		CPE: "cpe:2.3:a:acl:acl:2.3.2:*:*:*:*:*:*:*", UpstreamName: "acl", UpstreamVersion: "2.3.2-2",
	})
	if kept.CPE == "" || kept.UpstreamName != "acl" || kept.UpstreamVersion != "2.3.2-2" {
		t.Errorf("gaps were not filled: %+v", kept)
	}

	stated := graph.Described{
		Name: "acl", Version: "2.3.2-2+b1",
		CPE: "cpe:first", UpstreamName: "first", UpstreamVersion: "1",
	}
	stated.FillFrom(graph.Described{CPE: "cpe:second", UpstreamName: "second", UpstreamVersion: "2"})
	if stated.CPE != "cpe:first" || stated.UpstreamName != "first" || stated.UpstreamVersion != "1" {
		t.Errorf("a later description overwrote an earlier one: %+v", stated)
	}
}

func TestAPackageIdentifierKeepsWhatIdentityThrowsAway(t *testing.T) {
	// Identity deliberately drops qualifiers, because they qualify rather than
	// identify. Somebody looking a package up needs exactly those: which
	// distribution release it was built for is what tells a package browser
	// which branch to answer from.
	for _, c := range []struct {
		purl string
		want graph.Parts
	}{
		{
			// An "@" straight after a slash begins a scoped name, and no
			// version follows it.
			purl: "pkg:npm/@babel/core",
			want: graph.Parts{Type: "npm", Namespace: "@babel", Name: "core"},
		},
		{
			purl: "pkg:apk/alpine/busybox@1.37.0-r31?arch=x86_64&distro=alpine-3.24.1",
			want: graph.Parts{Type: "apk", Namespace: "alpine", Name: "busybox", Version: "1.37.0-r31", Distro: "alpine-3.24.1", DistroStated: true},
		},
		{
			// A module path is several segments, and all but the last are the
			// namespace. Escapes are resolved: the same version arrives
			// spelled both ways from two producers.
			purl: "pkg:golang/github.com/docker/docker@v28.5.2%2Bincompatible",
			want: graph.Parts{Type: "golang", Namespace: "github.com/docker", Name: "docker", Version: "v28.5.2+incompatible"},
		},
		{
			// The type is case-insensitive by the specification; nothing else
			// is.
			purl: "pkg:GOLANG/Example.COM/Pkg@v1",
			want: graph.Parts{Type: "golang", Namespace: "Example.COM", Name: "Pkg", Version: "v1"},
		},
		{
			// A subpath follows the qualifiers and is neither one.
			purl: "pkg:deb/debian/busybox@1.35.0-4?distro=debian-12#src/main",
			want: graph.Parts{Type: "deb", Namespace: "debian", Name: "busybox", Version: "1.35.0-4", Distro: "debian-12", DistroStated: true},
		},
		{
			// The distribution as Docker Scout and BuildKit state it: a name
			// and a version, joined into the spelling the qualifier uses.
			purl: "pkg:deb/debian/acl@2.3.2-2?os_distro=trixie&os_name=debian&os_version=13",
			want: graph.Parts{Type: "deb", Namespace: "debian", Name: "acl", Version: "2.3.2-2", Distro: "debian-13"},
		},
		{
			// Stated both ways, the qualifier made for it wins.
			purl: "pkg:deb/debian/acl@2.3.2-2?os_name=debian&os_version=13&distro=debian-13.1",
			want: graph.Parts{Type: "deb", Namespace: "debian", Name: "acl", Version: "2.3.2-2", Distro: "debian-13.1", DistroStated: true},
		},
		{
			// A name with no version is not a release.
			purl: "pkg:deb/debian/acl@2.3.2-2?os_name=debian",
			want: graph.Parts{Type: "deb", Namespace: "debian", Name: "acl", Version: "2.3.2-2"},
		},
		{purl: "pkg:cargo/openssl@0.10.55", want: graph.Parts{Type: "cargo", Name: "openssl", Version: "0.10.55"}},
		{purl: "pkg:apk/busybox", want: graph.Parts{Type: "apk", Name: "busybox"}},
		// Nothing readable rather than a guess: an identifier of another
		// scheme describes something this cannot resolve.
		{purl: "https://example.com/busybox", want: graph.Parts{}},
		{purl: "pkg:apk", want: graph.Parts{}},
		{purl: "", want: graph.Parts{}},
	} {
		if got := graph.PartsOfPurl(c.purl); got != c.want {
			t.Errorf("PartsOfPurl(%q) = %+v, want %+v", c.purl, got, c.want)
		}
	}
}

// Two writers describing the same component are agreeing, not colliding.
//
// The lookup is inside the caller's transaction, which says nothing about
// another transaction against another build finding the same component
// absent at the same moment. A unique violation is not retryable, so the
// loser did not retry: its whole scan apply failed and the producer was told
// its upload could not be read, for a component that is now present. Two
// replicas reading two scans at once is the shipped arrangement, and a
// portfolio first meeting a shared dependency is exactly when it happens.
//
// The race is staged rather than run: the row is written directly, the way
// the other writer would have written it, and then a set still believing it
// absent is written over the top.
func TestTwoWritersInterningOneComponentBothSucceed(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		shared := graph.Described{
			Purl: "pkg:deb/debian/openssl@3.0.11-1", Name: "openssl", Version: "3.0.11-1",
		}
		fresh := graph.Described{
			Purl: "pkg:deb/debian/zlib1g@1.3", Name: "zlib1g", Version: "1.3",
		}

		components := graph.NewComponents(f.db.DB)
		written, err := components.Intern(ctx, []graph.Described{shared})
		if err != nil {
			t.Fatal(err)
		}
		theirs := written[shared.Identity()]
		if theirs == 0 {
			t.Fatal("the first writer recorded nothing")
		}

		// The loser of the race read before that row existed,
		// so it writes both, and one of them is already there.
		if err := database.InBatchesKeeping(ctx, f.db.DB, []graph.Component{
			{
				Identity: shared.Identity(), Purl: shared.Purl, Name: shared.Name,
				Version: shared.Version, NameFolded: graph.Folded(shared.Name),
				FoldKey: shared.FoldKey(), FirstSeenAt: time.Now().UTC(),
			},
			{
				Identity: fresh.Identity(), Purl: fresh.Purl, Name: fresh.Name,
				Version: fresh.Version, NameFolded: graph.Folded(fresh.Name),
				FoldKey: fresh.FoldKey(), FirstSeenAt: time.Now().UTC(),
			},
		}); err != nil {
			t.Fatalf("the writer that lost the race failed: %v", err)
		}

		// One row for the shared component, still the first writer's, and the
		// new one written.
		after, err := components.Intern(ctx, []graph.Described{shared, fresh})
		if err != nil {
			t.Fatal(err)
		}
		if after[shared.Identity()] != theirs {
			t.Errorf("the shared component is now %d, was %d: a second row was written",
				after[shared.Identity()], theirs)
		}
		if after[fresh.Identity()] == 0 {
			t.Error("the component that was new was not written")
		}
	})
}

func TestALaterReportFillsInWhoSuppliedAComponent(t *testing.T) {
	// Reports arrive in an order nobody controls, and one producer states a
	// supplier where another states none. Written only on the insert that first
	// interns a component, a component first seen through the quieter producer
	// never got one however many later scans said who it was — and the screen
	// read "not stated" permanently.
	//
	// The rule every other field two reports can disagree about already
	// follows: a later one fills in what an earlier one did not know, and
	// overwrites nothing.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		quiet := graph.Described{
			Purl: "pkg:deb/debian/curl@8.5.0", Name: "curl", Version: "8.5.0",
		}
		components := graph.NewComponents(f.db.DB)
		if _, err := components.Intern(ctx, []graph.Described{quiet}); err != nil {
			t.Fatal(err)
		}

		said := quiet
		said.Supplier = "Debian Curl Maintainers"
		if _, err := components.Intern(ctx, []graph.Described{said}); err != nil {
			t.Fatal(err)
		}
		if got := supplierOf(t, f, quiet.Identity()); got != "Debian Curl Maintainers" {
			t.Errorf("after a report stating one, the supplier is %q", got)
		}

		// And nothing overwrites it: a third report naming somebody else leaves
		// what is stored alone, or what is held would depend on which scan ran
		// last.
		other := quiet
		other.Supplier = "Somebody else"
		if _, err := components.Intern(ctx, []graph.Described{other}); err != nil {
			t.Fatal(err)
		}
		if got := supplierOf(t, f, quiet.Identity()); got != "Debian Curl Maintainers" {
			t.Errorf("a later report overwrote the supplier with %q", got)
		}
	})
}

// supplierOf reads back who a component is recorded as supplied by.
func supplierOf(t *testing.T, f *fixture, identity string) string {
	t.Helper()
	var said string
	err := f.db.DB.NewSelect().
		TableExpr("\"component\" AS \"c\"").
		ColumnExpr(`COALESCE("c"."supplier", '')`).
		Where(`"c"."identity" = ?`, identity).
		Scan(t.Context(), &said)
	if err != nil {
		t.Fatalf("read the supplier: %v", err)
	}
	return said
}

func TestWhatAProducerStatesInWordsIsBoundedOnACharacter(t *testing.T) {
	// A document is bounded in bytes alone, so one component can list
	// licenses to the size of the document. Cut, the scan applies; and cut on
	// a character, the stored value is text.
	each(t, func(t *testing.T, f *fixture) {
		long := graph.Described{
			Purl: "pkg:generic/archive@1", Name: "archive", Version: "1",
			License:  strings.Repeat("é", 10_000),
			Supplier: strings.Repeat("ß", 10_000),
		}
		if _, err := graph.NewComponents(f.db.DB).Intern(t.Context(), []graph.Described{long}); err != nil {
			t.Fatal(err)
		}
		license := licenseOf(t, f, long.Identity())
		if n := utf8.RuneCountInString(license); n == 0 || n >= 10_000 || !utf8.ValidString(license) {
			t.Errorf("the license is stored at %d characters, valid %t", n, utf8.ValidString(license))
		}
		supplier := supplierOf(t, f, long.Identity())
		if n := utf8.RuneCountInString(supplier); n == 0 || n >= 10_000 || !utf8.ValidString(supplier) {
			t.Errorf("the supplier is stored at %d characters, valid %t", n, utf8.ValidString(supplier))
		}
	})
}

func TestALicenseIsWrittenOnTheInsertAndFilledInByALaterReport(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		components := graph.NewComponents(f.db.DB)

		stated := graph.Described{
			Purl: "pkg:deb/debian/zlib@1.3", Name: "zlib", Version: "1.3", License: "Zlib",
		}
		quiet := graph.Described{
			Purl: "pkg:deb/debian/curl@8.5.0", Name: "curl", Version: "8.5.0",
		}
		if _, err := components.Intern(ctx, []graph.Described{stated, quiet}); err != nil {
			t.Fatal(err)
		}
		if got := licenseOf(t, f, stated.Identity()); got != "Zlib" {
			t.Errorf("a new component carries the license %q", got)
		}

		said := quiet
		said.License = "curl"
		if _, err := components.Intern(ctx, []graph.Described{said}); err != nil {
			t.Fatal(err)
		}
		if got := licenseOf(t, f, quiet.Identity()); got != "curl" {
			t.Errorf("after a report stating one, the license is %q", got)
		}

		// Nothing overwrites it, for the reason a supplier is not overwritten.
		other := quiet
		other.License = "MIT"
		if _, err := components.Intern(ctx, []graph.Described{other}); err != nil {
			t.Fatal(err)
		}
		if got := licenseOf(t, f, quiet.Identity()); got != "curl" {
			t.Errorf("a later report overwrote the license with %q", got)
		}
	})
}

// licenseOf reads back the license a component is recorded under.
func licenseOf(t *testing.T, f *fixture, identity string) string {
	t.Helper()
	var said string
	err := f.db.DB.NewSelect().
		TableExpr("\"component\" AS \"c\"").
		ColumnExpr(`COALESCE("c"."license", '')`).
		Where(`"c"."identity" = ?`, identity).
		Scan(t.Context(), &said)
	if err != nil {
		t.Fatalf("read the license: %v", err)
	}
	return said
}

// One component row serves every build and product shipping it, so what an
// inventory says it is follows the supplier's rule: the first statement stands
// and a later one fills it only where none was stated.
func TestADescriptionIsCutWrittenOnTheInsertAndFilledInByALaterReport(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		components := graph.NewComponents(f.db.DB)

		stated := graph.Described{
			Purl: "pkg:generic/option-rom-0x8086-0x1533-x86-legacy@1.5.89",
			Name: "option-rom-0x8086-0x1533-x86-legacy", Version: "1.5.89",
			Description: "Intel Boot Agent v1.5.89 (x86 legacy)\nfor Intel I210 " +
				"Gigabit Network Connection" + strings.Repeat(" and more", 100),
		}
		quiet := graph.Described{Purl: "pkg:generic/firmware@2", Name: "firmware", Version: "2"}
		if _, err := components.Intern(ctx, []graph.Described{stated, quiet}); err != nil {
			t.Fatal(err)
		}
		got := descriptionOf(t, f, stated.Identity())
		if !strings.HasPrefix(got, "Intel Boot Agent v1.5.89 (x86 legacy) for Intel I210") {
			t.Errorf("a new component is described as %q, want it on one line", got)
		}
		// A cut landing on a space keeps one character fewer.
		if n := utf8.RuneCountInString(got); n > bound.MostLine || n < bound.MostLine-1 {
			t.Errorf("the description is stored at %d characters, want %d", n, bound.MostLine)
		}
		if got := descriptionOf(t, f, quiet.Identity()); got != "" {
			t.Errorf("a component no inventory described is described as %q", got)
		}

		said := quiet
		said.Description = "Board firmware"
		if _, err := components.Intern(ctx, []graph.Described{said}); err != nil {
			t.Fatal(err)
		}
		if got := descriptionOf(t, f, quiet.Identity()); got != "Board firmware" {
			t.Errorf("after a report describing it, the description is %q", got)
		}

		other := quiet
		other.Description = "Something else"
		if _, err := components.Intern(ctx, []graph.Described{other}); err != nil {
			t.Fatal(err)
		}
		if got := descriptionOf(t, f, quiet.Identity()); got != "Board firmware" {
			t.Errorf("a later report overwrote the description with %q", got)
		}
	})
}

// descriptionOf reads back what a component is recorded as being.
func descriptionOf(t *testing.T, f *fixture, identity string) string {
	t.Helper()
	var said string
	err := f.db.DB.NewSelect().
		TableExpr(`"component" AS "c"`).
		ColumnExpr(`COALESCE("c"."description", '')`).
		Where(`"c"."identity" = ?`, identity).
		Scan(t.Context(), &said)
	if err != nil {
		t.Fatalf("read the description: %v", err)
	}
	return said
}

func TestAQualifierOneDescriptionLacksIsTakenFromAnother(t *testing.T) {
	// Identity drops qualifiers, so two descriptions of one package can
	// differ in them, and they are what a scanner picks advisories with.
	for _, c := range []struct {
		kept, other, want string
	}{
		// What the build's own record lacks, from the installed copy.
		{
			"pkg:deb/sonic/linux-image@6.12.41-1?arch=amd64",
			"pkg:deb/debian/linux-image@6.12.41-1?arch=amd64&distro=debian-13&upstream=linux",
			"pkg:deb/sonic/linux-image@6.12.41-1?arch=amd64&distro=debian-13&upstream=linux",
		},
		// A qualifier already stated stands, whatever the other says, and a
		// key is compared without regard to capitals.
		{
			"pkg:deb/debian/acl@2.3.2-2?Distro=debian-12",
			"pkg:deb/debian/acl@2.3.2-2?distro=debian-13&arch=amd64",
			"pkg:deb/debian/acl@2.3.2-2?Distro=debian-12&arch=amd64",
		},
		// None stated yet, and a subpath stays last.
		{
			"pkg:deb/debian/acl@2.3.2-2#src",
			"pkg:deb/debian/acl@2.3.2-2?distro=debian-13#other",
			"pkg:deb/debian/acl@2.3.2-2?distro=debian-13#src",
		},
		// An empty value says nothing.
		{"pkg:deb/debian/acl@2.3.2-2", "pkg:deb/debian/acl@2.3.2-2?distro=", "pkg:deb/debian/acl@2.3.2-2"},
		// Nothing to add.
		{"pkg:deb/debian/acl@2.3.2-2?arch=amd64", "pkg:deb/debian/acl@2.3.2-2", "pkg:deb/debian/acl@2.3.2-2?arch=amd64"},
		// A component with no identifier is not given one.
		{"", "pkg:deb/debian/acl@2.3.2-2?distro=debian-13", ""},
	} {
		kept := graph.Described{Purl: c.kept, Name: "x", Version: "1"}
		kept.FillFrom(graph.Described{Purl: c.other})
		if kept.Purl != c.want {
			t.Errorf("%s filled from %s\n  is %s\n  want %s", c.kept, c.other, kept.Purl, c.want)
		}
	}
}

func TestALaterReportLeavesTheSharedRowAsFirstStored(t *testing.T) {
	// A component row is shared by every product shipping the package. What a
	// later report states about matching it belongs to that report's build,
	// and written onto the shared row it would reach another product's
	// scanner.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		components := graph.NewComponents(f.db.DB)
		bare := graph.Described{
			Purl: "pkg:deb/sonic/linux-image@6.12.41-1?arch=amd64",
			Name: "linux-image", Version: "6.12.41-1",
		}
		if _, err := components.Intern(ctx, []graph.Described{bare}); err != nil {
			t.Fatal(err)
		}
		stated := bare
		stated.Purl = "pkg:deb/sonic/linux-image@6.12.41-1?arch=amd64&distro=debian-13&upstream=linux"
		stated.CPE = "cpe:2.3:a:linux-image:linux-image:6.12.41-1:*:*:*:*:*:*:*"
		stated.UpstreamName = "Linux"
		if _, err := components.Intern(ctx, []graph.Described{stated}); err != nil {
			t.Fatal(err)
		}
		got := identifiedBy(t, f, bare.Identity())
		if got.Purl != bare.Purl || got.CPE != "" || got.UpstreamName != "" ||
			got.UpstreamFolded != "" || got.FoldKey != bare.FoldKey() {
			t.Errorf("a later report rewrote the shared row: %+v", got)
		}
	})
}

// identifiedBy reads back what a component is stored as.
func identifiedBy(t *testing.T, f *fixture, identity string) graph.Component {
	t.Helper()
	var row graph.Component
	err := f.db.DB.NewSelect().Model(&row).
		Column("purl", "cpe", "upstream_name", "upstream_folded", "fold_key").
		Where(`"identity" = ?`, identity).
		Scan(t.Context())
	if err != nil {
		t.Fatalf("read the component: %v", err)
	}
	return row
}

func TestTheScannerIsHandedWhatALaterInventoryStated(t *testing.T) {
	// The symptom rather than the row: a build whose inventory once described
	// its kernel without a distribution is scanned from what is stored, and a
	// later inventory stating one is what that scan has to see.
	each(t, func(t *testing.T, f *fixture) {
		kernel := func(purl string) graph.Snapshot {
			image := graph.Described{Purl: purl, Name: "linux-image", Version: "6.12.41-1"}
			return graph.Snapshot{
				Root:         root,
				Components:   []graph.Described{image},
				Dependencies: []graph.Dependency{{Parent: root, Child: image}},
			}
		}
		applied(t, f, kernel("pkg:deb/sonic/linux-image@6.12.41-1?arch=amd64"))
		stated := "pkg:deb/sonic/linux-image@6.12.41-1?arch=amd64&distro=debian-13&upstream=linux"
		applied(t, f, kernel(stated))

		listed, err := f.store.CurrentComponents(t.Context(), f.buildID)
		if err != nil {
			t.Fatal(err)
		}
		if len(listed) != 1 || listed[0].Purl != stated {
			t.Errorf("the scanner is handed %+v, want the one component as %s", listed, stated)
		}
	})
}

func TestOneProductsScanLeavesAnotherProductsScannerInputAlone(t *testing.T) {
	// A pipeline key is scoped to one product. What its scans state about a
	// package reaches that product's builds and no other's: a distribution
	// qualifier another product stated would match this product against the
	// wrong release's advisories, where the missing one is a gap it can see.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		other := f.world.DeclareProduct("edge", "Edge")
		otherBranchOrTag := f.world.DeclareBranchOrTag(other, "main", catalog.Branch, nil)
		otherVariant := f.world.DeclareVariant(other, "box", true)
		theirs := f.world.BuildFor(otherBranchOrTag, otherVariant).ID
		sibling := f.world.BuildFor(f.world.Branch, f.world.Internal).ID

		holding := func(d graph.Described) graph.Snapshot {
			return graph.Snapshot{
				Root:         root,
				Components:   []graph.Described{d},
				Dependencies: []graph.Dependency{{Parent: root, Child: d}},
			}
		}
		bare := graph.Described{Purl: "pkg:deb/debian/openssl@3.0.11-1", Name: "openssl", Version: "3.0.11-1"}
		if _, err := fixtures.ApplyGraph(ctx, f.db, f.buildID, f.scan(t), holding(bare)); err != nil {
			t.Fatal(err)
		}
		stated := bare
		stated.Purl = "pkg:deb/debian/openssl@3.0.11-1?distro=debian-13&upstream=openssl"
		stated.UpstreamName, stated.UpstreamVersion = "openssl", "3.0.11"
		if _, err := fixtures.ApplyGraph(ctx, f.db, theirs, f.scanOf(t, theirs), holding(stated)); err != nil {
			t.Fatal(err)
		}

		held := func(build int64) graph.Described {
			t.Helper()
			listed, err := f.store.CurrentComponents(ctx, build)
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) != 1 {
				t.Fatalf("the build holds %+v, want openssl alone", listed)
			}
			return listed[0]
		}
		if got := held(f.buildID); got.Purl != bare.Purl || got.UpstreamName != "" {
			t.Errorf("another product's scan changed what this build's scanner is given: %+v", got)
		}
		if got := held(theirs); got.Purl != stated.Purl || got.UpstreamVersion != "3.0.11" {
			t.Errorf("the stating product's scanner is given %+v", got)
		}

		// Another build of the same product stating it fills in what this
		// build did not.
		if _, err := fixtures.ApplyGraph(ctx, f.db, sibling, f.scanOf(t, sibling), holding(stated)); err != nil {
			t.Fatal(err)
		}
		if got := held(f.buildID); got.Purl != stated.Purl || got.UpstreamName != "openssl" {
			t.Errorf("a build of the same product stating it left this build's scanner given %+v", got)
		}
	})
}

func TestABuildHoldsTheRepositoryItsNewestInventoryStates(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		holding := func(d graph.Described) graph.Snapshot {
			return graph.Snapshot{
				Root:         root,
				Components:   []graph.Described{d},
				Dependencies: []graph.Dependency{{Parent: root, Child: d}},
			}
		}
		held := func() []string {
			t.Helper()
			var got []string
			if err := f.db.NewSelect().TableExpr(`"graph_node" AS "n"`).ColumnExpr(`"n"."repository"`).
				Where(`"n"."build_id" = ?`, f.buildID).Where(`"n"."closed_scan_id" IS NULL`).
				Where(`"n"."repository" IS NOT NULL`).Scan(ctx, &got); err != nil {
				t.Fatal(err)
			}
			return got
		}
		bare := graph.Described{Purl: "pkg:deb/debian/frr@10.2", Name: "frr", Version: "10.2"}
		stating := bare
		stating.Repository = "https://github.com/FRRouting/frr"
		for _, step := range []struct {
			described graph.Described
			want      int
		}{{bare, 0}, {stating, 1}, {bare, 0}} {
			if _, err := fixtures.ApplyGraph(ctx, f.db, f.buildID, f.scan(t), holding(step.described)); err != nil {
				t.Fatal(err)
			}
			if got := held(); len(got) != step.want {
				t.Errorf("after an inventory stating %q the build holds %q", step.described.Repository, got)
			}
		}
	})
}

func TestABuildHoldsTheAptRepositoryItsNewestInventoryStates(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		held := func() [][2]string {
			t.Helper()
			var rows []struct {
				Repository string `bun:"apt_repository"`
				Suite      string `bun:"apt_suite"`
			}
			if err := f.db.NewSelect().TableExpr(`"graph_node" AS "n"`).
				ColumnExpr(`"n"."apt_repository", "n"."apt_suite"`).
				Where(`"n"."build_id" = ?`, f.buildID).Where(`"n"."closed_scan_id" IS NULL`).
				Where(`"n"."apt_repository" IS NOT NULL`).Scan(ctx, &rows); err != nil {
				t.Fatal(err)
			}
			var got [][2]string
			for _, row := range rows {
				got = append(got, [2]string{row.Repository, row.Suite})
			}
			return got
		}
		bare := graph.Described{Purl: "pkg:deb/docker/containerd.io@1.7.27-1", Name: "containerd.io", Version: "1.7.27-1"}
		stating := bare
		stating.AptRepository, stating.AptSuite = "https://me:secret@download.docker.com/linux/debian", " bookworm/stable "
		for _, step := range []struct {
			described graph.Described
			want      [][2]string
		}{
			{bare, nil},
			// Held without the credential, and trimmed.
			{stating, [][2]string{{"https://download.docker.com/linux/debian", "bookworm/stable"}}},
			{bare, nil},
		} {
			snap := graph.Snapshot{Root: root, Components: []graph.Described{step.described},
				Dependencies: []graph.Dependency{{Parent: root, Child: step.described}}}
			if _, err := fixtures.ApplyGraph(ctx, f.db, f.buildID, f.scan(t), snap); err != nil {
				t.Fatal(err)
			}
			if got := held(); !slices.Equal(got, step.want) {
				t.Errorf("after an inventory stating %q %q the build holds %q, want %q",
					step.described.AptRepository, step.described.AptSuite, got, step.want)
			}
		}
	})
}

// A component's row holds every text a producer stated with surrounding space
// taken off, so an engine ignoring trailing spaces in an equality and one
// comparing them answer alike, and alike with a decision keyed trimmed.
func TestAComponentIsStoredWithoutSurroundingSpace(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		spaced := graph.Described{
			Purl: " pkg:deb/debian/libz@1.0?upstream=zlib%401.0 ", CPE: " cpe:2.3:a:zlib:zlib:1.0:*:*:*:*:*:*:* ",
			Name: " libz ", Version: " 1.0 ", UpstreamName: " zlib ", UpstreamVersion: " 1.0 ",
			Supplier: " Debian ", License: " Zlib ",
		}
		ids, err := graph.NewComponents(f.db.DB).Intern(ctx, []graph.Described{spaced})
		if err != nil {
			t.Fatal(err)
		}
		var row graph.Component
		if err := f.db.DB.NewSelect().Model(&row).Where(`"id" = ?`, ids[spaced.Identity()]).Scan(ctx); err != nil {
			t.Fatal(err)
		}
		for column, got := range map[string]string{
			"purl": row.Purl, "cpe": row.CPE, "name": row.Name, "version": row.Version,
			"upstream name": row.UpstreamName, "upstream version": row.UpstreamVersion,
			"supplier": row.Supplier, "license": row.License,
		} {
			if got != strings.TrimSpace(got) || got == "" {
				t.Errorf("the %s is stored as %q", column, got)
			}
		}
	})
}

// A package identifier names one component whatever version field a report
// puts beside it, so the component row holds what the first report stated.
// Another product's pipeline key stating it first decides neither the name
// and version this build is scanned at nor the ones its screens show.
func TestAnotherProductsScanDecidesNeitherTheNameNorTheVersionABuildIsScannedAt(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		other := f.world.DeclareProduct("edge", "Edge")
		theirs := f.world.BuildFor(f.world.DeclareBranchOrTag(other, "main", catalog.Branch, nil),
			f.world.DeclareVariant(other, "box", true)).ID
		holding := func(d graph.Described) graph.Snapshot {
			return graph.Snapshot{
				Root:         root,
				Components:   []graph.Described{d},
				Dependencies: []graph.Dependency{{Parent: root, Child: d}},
			}
		}
		const purl = "pkg:deb/debian/openssl@3.0.11-1?distro=debian-12"
		first := graph.Described{Purl: purl, Name: "nothing", Version: "99.0"}
		if _, err := fixtures.ApplyGraph(ctx, f.db, theirs, f.scanOf(t, theirs), holding(first)); err != nil {
			t.Fatal(err)
		}
		ours := graph.Described{Purl: purl, Name: "openssl", Version: "3.0.11-1"}
		if _, err := fixtures.ApplyGraph(ctx, f.db, f.buildID, f.scan(t), holding(ours)); err != nil {
			t.Fatal(err)
		}

		for build, want := range map[int64]graph.Described{f.buildID: ours, theirs: first} {
			listed, err := f.store.CurrentComponents(ctx, build)
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) != 1 || listed[0].Name != want.Name || listed[0].Version != want.Version {
				t.Errorf("build %d is scanned as %+v, want %s at %s", build, listed, want.Name, want.Version)
			}
		}
		_, kids, err := f.store.Roots(ctx, everyone(f), f.buildID)
		if err != nil {
			t.Fatal(err)
		}
		if len(kids) != 1 || kids[0].Name != "openssl" || kids[0].Version != "3.0.11-1" {
			t.Errorf("the build's tree shows %+v, want openssl at 3.0.11-1", kids)
		}

		// A name somebody types finds the component by the build's own word,
		// in any capitals, and by the row's.
		for _, typed := range []string{"OpenSSL", "nothing"} {
			id, err := f.store.ComponentAs(ctx, f.buildID, typed, graph.Choice{})
			if err != nil || id != listed(t, f, f.buildID) {
				t.Errorf("typed %q, the build's component lookup answered %d, %v", typed, id, err)
			}
		}
		found, err := f.store.Search(ctx, everyone(f), f.buildID, "openss", 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(found) != 1 || found[0].Name != "openssl" {
			t.Errorf("searching the build for the name it stated answered %+v", found)
		}

		// Restated, the build's own word moves with it.
		ours.Version = "3.0.11-2"
		if _, err := fixtures.ApplyGraph(ctx, f.db, f.buildID, f.scan(t), holding(ours)); err != nil {
			t.Fatal(err)
		}
		listed, err := f.store.CurrentComponents(ctx, f.buildID)
		if err != nil {
			t.Fatal(err)
		}
		if len(listed) != 1 || listed[0].Version != "3.0.11-2" {
			t.Errorf("restated, the build is scanned as %+v", listed)
		}
	})
}

// listed is the one component a build holds.
func listed(t *testing.T, f *fixture, build int64) int64 {
	t.Helper()
	var held []int64
	if err := f.db.DB.NewSelect().Table("graph_node").Column("component_id").
		Where(`"build_id" = ?`, build).Where(`"is_root" = ?`, false).
		Where(`"closed_scan_id" IS NULL`).Scan(t.Context(), &held); err != nil || len(held) != 1 {
		t.Fatalf("the build holds %v, %v, want one component", held, err)
	}
	return held[0]
}

// nodeUpdates counts the statements updating graph nodes one at a time.
type nodeUpdates struct{ n atomic.Int64 }

func (h *nodeUpdates) BeforeQuery(ctx context.Context, e *bun.QueryEvent) context.Context {
	// Matched with its quoting folded, because MySQL and MariaDB quote with
	// backticks.
	query := strings.ReplaceAll(e.Query, "`", `"`)
	if strings.HasPrefix(query, `UPDATE "graph_node"`) && strings.Contains(query, `WHERE ("id" =`) {
		h.n.Add(1)
	}
	return ctx
}

func (h *nodeUpdates) AfterQuery(context.Context, *bun.QueryEvent) {}

// A node written before it held the name and version its build stated reads
// the component row's. The next inventory restates only those the build
// states differently, rather than every node it holds.
func TestANodeHoldingNoStatedNameIsRestatedOnlyWhereTheBuildDiffers(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		snap := graph.Snapshot{Root: root}
		for i := range 5 {
			d := graph.Described{Name: fmt.Sprintf("lib%d", i), Version: "1.0",
				Purl: fmt.Sprintf("pkg:deb/debian/lib%d@1.0", i)}
			snap.Components = append(snap.Components, d)
			snap.Dependencies = append(snap.Dependencies, graph.Dependency{Parent: root, Child: d})
		}
		if _, err := fixtures.ApplyGraph(ctx, f.db, f.buildID, f.scan(t), snap); err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.DB.NewUpdate().TableExpr(`"graph_node"`).
			Set(`"name" = NULL`).Set(`"version" = NULL`).Set(`"name_folded" = NULL`).
			Set(`"source_folded" = NULL`).
			Where(`"build_id" = ?`, f.buildID).Exec(ctx); err != nil {
			t.Fatal(err)
		}

		snap.Components[0].Version = "1.0-1"
		counted := &nodeUpdates{}
		hooked := dbtest.Hooked(f.db, counted)
		if _, err := fixtures.ApplyGraph(ctx, hooked, f.buildID, f.scan(t), snap); err != nil {
			t.Fatal(err)
		}
		if got := counted.n.Load(); got != 1 {
			t.Errorf("%d nodes were restated one at a time, want the one the build states differently", got)
		}
		listed, err := f.store.CurrentComponents(ctx, f.buildID)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range listed {
			want := "1.0"
			if d.Name == "lib0" {
				want = "1.0-1"
			}
			if d.Version != want {
				t.Errorf("%s is scanned at %q, want %q", d.Name, d.Version, want)
			}
		}
		unsourced, err := f.db.DB.NewSelect().TableExpr(`"graph_node"`).
			Where(`"build_id" = ?`, f.buildID).Where(`"closed_scan_id" IS NULL`).
			Where(`"is_root" = ?`, false).
			Where(`("source_folded" IS NULL OR "source_folded" = '')`).Count(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if unsourced != 0 {
			t.Errorf("%d nodes hold no source fold after the next inventory", unsourced)
		}
	})
}

// A qualifier naming an address keeps the address and loses any credential
// in it, on the shared row and on the build's node, because both reach every
// reader of the component.
func TestAPackageIdentifierIsStoredWithoutACredentialInAQualifier(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		stated := graph.Described{
			Purl: "pkg:golang/example.com/x@v1.2.0?vcs_url=git%2Bhttps://oauth2:glpat-SECRET@gitlab.example.com/x.git" +
				"&download_url=https://user:pass@example.com/x.zip&arch=amd64",
			Name: "x", Version: "v1.2.0",
		}
		snap := graph.Snapshot{
			Root:         root,
			Components:   []graph.Described{stated},
			Dependencies: []graph.Dependency{{Parent: root, Child: stated}},
		}
		if _, err := fixtures.ApplyGraph(ctx, f.db, f.buildID, f.scan(t), snap); err != nil {
			t.Fatal(err)
		}
		const want = "pkg:golang/example.com/x@v1.2.0?vcs_url=git%2Bhttps://gitlab.example.com/x.git" +
			"&download_url=https://example.com/x.zip&arch=amd64"
		held, err := f.store.CurrentComponents(ctx, f.buildID)
		if err != nil {
			t.Fatal(err)
		}
		if len(held) != 1 || held[0].Purl != want {
			t.Errorf("the scanner is given %+v, want the identifier %s", held, want)
		}
		var row []string
		if err := f.db.NewSelect().TableExpr(`"component" AS "c"`).ColumnExpr(`"c"."purl"`).
			Where(`"c"."name" = ?`, "x").Scan(ctx, &row); err != nil {
			t.Fatal(err)
		}
		if len(row) != 1 || row[0] != want {
			t.Errorf("the component row holds %q, want %s", row, want)
		}
	})
}

// An identifier written with slashes after its scheme is stored as one
// without, so a narrowing by its type reads it.
func TestAPackageIdentifierIsStoredWithoutSlashesAfterItsScheme(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		slashed := graph.Described{Purl: "pkg://deb/debian/curl@8.5.0", Name: "curl", Version: "8.5.0"}
		plain := graph.Described{Purl: "pkg:deb/debian/curl@8.5.0", Name: "curl", Version: "8.5.0"}
		ids, err := graph.NewComponents(f.db.DB).Intern(ctx, []graph.Described{slashed})
		if err != nil {
			t.Fatal(err)
		}
		again, err := graph.NewComponents(f.db.DB).Intern(ctx, []graph.Described{plain})
		if err != nil {
			t.Fatal(err)
		}
		if ids[slashed.Identity()] != again[plain.Identity()] {
			t.Errorf("two spellings of one identifier were stored as components %d and %d",
				ids[slashed.Identity()], again[plain.Identity()])
		}
		snap := graph.Snapshot{
			Root:         root,
			Components:   []graph.Described{slashed},
			Dependencies: []graph.Dependency{{Parent: root, Child: slashed}},
		}
		if _, err := fixtures.ApplyGraph(ctx, f.db, f.buildID, f.scan(t), snap); err != nil {
			t.Fatal(err)
		}
		id, err := graph.ComponentAsIn(ctx, f.db.DB, f.buildID, "curl", graph.Choice{Ecosystem: "deb"})
		if err != nil || id != ids[slashed.Identity()] {
			t.Errorf("chosen by its ecosystem the build answers component %d, %v; want %d",
				id, err, ids[slashed.Identity()])
		}
	})
}

// The scheme is read in any case, so slashes after a scheme written in
// capitals are dropped from identity too.
func TestSlashesAfterASchemeInCapitalsLeaveOnePackage(t *testing.T) {
	capitals := graph.Described{Purl: "PKG://deb/debian/curl@8.5.0", Name: "curl", Version: "8.5.0"}
	plain := graph.Described{Purl: "pkg:deb/debian/curl@8.5.0", Name: "curl", Version: "8.5.0"}
	if capitals.Identity() != plain.Identity() {
		t.Errorf("%s and %s are identified as two packages", capitals.Purl, plain.Purl)
	}
}

// A qualifier's address loses its credential and its query however it is
// written: escaped as the specification asks, or plain with its query running
// on into the pairs after it.
func TestAQualifierAddressIsStoredWithoutItsCredentialOrQuery(t *testing.T) {
	//nolint:gosec // G101: the credentials this takes out
	for _, c := range []struct{ stated, want string }{
		{"pkg:golang/example.com/e@v1?vcs_url=git%2Bhttps%3A%2F%2Foauth2%3Aglpat-SECRET%40gitlab.example.com%2Fe.git",
			"pkg:golang/example.com/e@v1?vcs_url=git%2Bhttps://gitlab.example.com/e.git"},
		{"pkg:generic/fw@1?download_url=https%3A%2F%2Fexample.com%2Ffw.bin%3Fprivate_token%3DSECRET&arch=arm64",
			"pkg:generic/fw@1?download_url=https://example.com/fw.bin&arch=arm64"},
		{"pkg:generic/s3@1?download_url=https://bucket.example.com/s3.bin?X-Amz-Credential=A&X-Amz-Signature=SECRET",
			"pkg:generic/s3@1?download_url=https://bucket.example.com/s3.bin"},
		{"pkg:golang/example.com/p@v1?vcs_url=git%2Bhttps%3A//oauth2:glpat-SECRET@gitlab.example.com/p.git",
			"pkg:golang/example.com/p@v1?vcs_url=git%2Bhttps://gitlab.example.com/p.git"},
		{"pkg:generic/frag@1?download_url=https%3A%2F%2Fexample.com%2Ff.bin%23access_token%3DSECRET",
			"pkg:generic/frag@1?download_url=https://example.com/f.bin"},
		{"pkg:generic/f@1?download_url=https://example.com/f.bin#access_token=SECRET",
			"pkg:generic/f@1?download_url=https://example.com/f.bin"},
		{"pkg:golang/example.com/b@v1?vcs_url=git%2Bhttps%3A%2F%2Foauth2%3Aglpat-SECRET%40gitlab.example.com%2Fx%ZZ&arch=amd64",
			"pkg:golang/example.com/b@v1"},
		{"pkg:golang/example.com/s@v1?vcs_url=git%2Bhttps://github.com/s.git#sub/dir",
			"pkg:golang/example.com/s@v1?vcs_url=git%2Bhttps://github.com/s.git#sub/dir"},
		{"pkg:generic/q@1?download_url=https://b.example.com/q.bin%3FX-Amz-Credential=A&X-Amz-Signature=SECRET",
			"pkg:generic/q@1?download_url=https://b.example.com/q.bin"},
		{"pkg:golang/example.com/g@v1?vcs_url=git%2Bssh://git@github.com/org/g.git",
			"pkg:golang/example.com/g@v1?vcs_url=git%2Bssh://git@github.com/org/g.git"},
		{"pkg:golang/example.com/t@v1?vcs_url=git%2Bhttps://glpat-SECRET@gitlab.example.com/t.git",
			"pkg:golang/example.com/t@v1?vcs_url=git%2Bhttps://gitlab.example.com/t.git"},
		{"pkg:maven/org/x@1?repository_url=deploy:SECRET@repo.example.com/maven&type=jar",
			"pkg:maven/org/x@1?repository_url=repo.example.com/maven&type=jar"},
		{"pkg:maven/org/z@1?repository_url=deploy%3ASECRET%40repo.example.com%2Fmaven",
			"pkg:maven/org/z@1?repository_url=repo.example.com/maven"},
		{"pkg:golang/example.com/p@v1?vcs_url=git@github.com:org/p.git",
			"pkg:golang/example.com/p@v1?vcs_url=git@github.com:org/p.git"},
		{"pkg:generic/c@1?checksum=sha256:abc123", "pkg:generic/c@1?checksum=sha256:abc123"},
		{"pkg:generic/bu@1?arch=amd64&vcs_url=https://to&SECRET@host.example.com/x", "pkg:generic/bu@1?arch=amd64"},
		{"pkg:generic/am@1?vcs_url=https://u:SEC&RET@host.example.com/x", "pkg:generic/am@1"},
		{"pkg:generic/ae@1?vcs_url=https://u:SEC&x=RET@host.example.com/x", "pkg:generic/ae@1"},
		{"pkg:generic/ah@1?vcs_url=https://u:SEC#a&RET@host.example.com/x", "pkg:generic/ah@1"},
		{"pkg:maven/org/rh@1?repository_url=user:pa#SECRET@repo.example.com/maven",
			"pkg:maven/org/rh@1?repository_url=repo.example.com/maven"},
		{"pkg:golang/example.com/vh@v1?vcs_url=git%2Bhttps://user:pa#SECRET@github.com/x",
			"pkg:golang/example.com/vh@v1"},
		{"pkg:maven/org/hp@1?repository_url=deploy:pa%23SECRET@repo.example.com/maven&type=jar",
			"pkg:maven/org/hp@1?repository_url=repo.example.com/maven&type=jar"},
		{"pkg:maven/org/qp@1?repository_url=deploy:pa%3FSECRET@repo.example.com/maven&type=jar",
			"pkg:maven/org/qp@1?repository_url=repo.example.com/maven&type=jar"},
		{"pkg:golang/example.com/ls@v1?repository_url=user:SECRET@github.com/o/https://r",
			"pkg:golang/example.com/ls@v1?repository_url=github.com/o/https://r"},
		{"pkg:golang/example.com/pr@v1?vcs_url=//user:SECRET@host.example.com/x",
			"pkg:golang/example.com/pr@v1?vcs_url=//host.example.com/x"},
		{"pkg:generic/ux@1?download_url=https://h.example.com/a%zz?x=1&token=SECRET&arch=amd64",
			"pkg:generic/ux@1"},
		{"pkg:golang/example.com/sl@v1?repository_url=deploy:ab%2FSECRET@gitlab.example.com:grp/x.git&arch=amd64",
			"pkg:golang/example.com/sl@v1"},
		{"pkg:golang/example.com/fr@v1?repository_url=gitlab.example.com/x.git#private_token=SECRET",
			"pkg:golang/example.com/fr@v1?repository_url=gitlab.example.com/x.git"},
		{"pkg:generic/bp@1?download_url=https://b.example.com:abc/s3.bin?X-Amz-Credential=A&X-Amz-Signature=SECRET",
			"pkg:generic/bp@1"},
		{"pkg:maven/org/rq@1?repository_url=repo.example.com/maven?private_token=SECRET&type=jar",
			"pkg:maven/org/rq@1?repository_url=repo.example.com/maven"},
		{"pkg:maven/org/re@1?repository_url=repo.example.com/maven%3Fprivate_token%3DSECRET&type=jar",
			"pkg:maven/org/re@1?repository_url=repo.example.com/maven&type=jar"},
		{"pkg:generic/h@1?download_url=https://h.example.com/a=b/f.tgz%3Ftoken%3Dx&upstream=openssl%403.0",
			"pkg:generic/h@1?download_url=https://h.example.com/a%3Db/f.tgz&upstream=openssl%403.0"},
		{"pkg:generic/pk@1?download_url=https://h.example.com/a&b/c%3Ftoken=SECRET",
			"pkg:generic/pk@1"},
		{"pkg:generic/de@1?download_url=https%253A%252F%252Fuser%253ASECRET%2540h.example.com%252Ff.bin",
			"pkg:generic/de@1?download_url=https://h.example.com/f.bin"},
		{"pkg:generic/sx@1?download_url=https://h.example.com/a%zz#SECRETTOKEN", "pkg:generic/sx@1"},
		{"pkg:generic/sf@1?download_url=https://h.example.com/f.bin#access_token%3DSECRET",
			"pkg:generic/sf@1?download_url=https://h.example.com/f.bin"},
		{"pkg:maven/org/nc@1?repository_url=repo.example.com/maven%23SECRET&type=jar",
			"pkg:maven/org/nc@1?repository_url=repo.example.com/maven&type=jar"},
		{"pkg:golang/example.com/tu@v1?vcs_url=//glpat-SECRET@host.example.com/x",
			"pkg:golang/example.com/tu@v1?vcs_url=//host.example.com/x"},
		{"pkg:maven/org/ru@1?repository_url=to&ken@repo.example.com/maven", "pkg:maven/org/ru@1"},
		{"pkg:npm/%40scope/y@2?vcs_url=git%2Bhttps://github.com/scope/y.git",
			"pkg:npm/%40scope/y@2?vcs_url=git%2Bhttps://github.com/scope/y.git"},
		// Another scheme is not a package identifier, and its slashes are
		// its own.
		{"https://example.com/x", "https://example.com/x"},
	} {
		got := graph.StoredPurl(c.stated)
		if got != c.want {
			t.Errorf("%s is stored as %s, want %s", c.stated, got, c.want)
		}
		// A stored identifier read again is stored as it stands, which is
		// what lets the upgrade leave a clean row alone.
		if again := graph.StoredPurl(got); again != got {
			t.Errorf("%s, stored again, is stored as %s", got, again)
		}
	}
}
