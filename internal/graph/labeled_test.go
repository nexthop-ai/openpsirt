// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package graph_test

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	fixtures "github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// flat is a build shipping these components and nothing beneath them.
func flat(components ...graph.Described) graph.Snapshot {
	snap := graph.Snapshot{Root: root, Components: components}
	for _, d := range components {
		snap.Dependencies = append(snap.Dependencies, graph.Dependency{Parent: root, Child: d})
	}
	return snap
}

// labeled is a component with a vendor and a license stated for it.
func labeled(d graph.Described, vendor, license string) graph.Described {
	d.Supplier, d.License = vendor, license
	return d
}

// unrecord puts the open nodes of every build, or those of one name, back to
// what a release that kept no vendors or licenses wrote.
func (f *fixture) unrecord(t *testing.T, name string) {
	t.Helper()
	q := f.db.DB.NewUpdate().TableExpr(`"graph_node"`).
		Set(`"supplier" = NULL`).Set(`"license" = NULL`).Where(`"closed_scan_id" IS NULL`)
	if name != "" {
		q = q.Where(`"name" = ?`, name)
	}
	if _, err := q.Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// labelWrites counts the statements writing a label onto nodes already open.
type labelWrites struct{ n atomic.Int64 }

func (h *labelWrites) BeforeQuery(ctx context.Context, e *bun.QueryEvent) context.Context {
	query := strings.ReplaceAll(e.Query, "`", `"`)
	if strings.HasPrefix(query, `UPDATE "graph_node"`) && strings.Contains(query, `"license" =`) {
		h.n.Add(1)
	}
	return ctx
}

func (h *labelWrites) AfterQuery(context.Context, *bun.QueryEvent) {}

func (f *fixture) apply(t *testing.T, buildID int64, snap graph.Snapshot) graph.Applied {
	t.Helper()
	applied, err := fixtures.ApplyGraph(t.Context(), f.db.DB, buildID, f.scanOf(t, buildID), snap)
	if err != nil {
		t.Fatal(err)
	}
	return applied
}

// shipped is what a build ships as somebody reading its product reads it, by
// name.
func (f *fixture) shipped(t *testing.T, buildID int64) (*graph.LabeledBuild, map[string]graph.Labeled) {
	t.Helper()
	build, err := f.store.Labeled(t.Context(), everyone(f), buildID)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]graph.Labeled{}
	for _, one := range build.Components(graph.LabeledFilter{}, graph.ByName, false) {
		byName[one.Name] = one
	}
	return build, byName
}

// Two builds shipping one package each show the vendor and the license their
// own inventory states, whichever was read first.
func TestABuildShowsTheLicenseItsOwnInventoryStates(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		other := f.world.BuildFor(f.world.Tag, f.world.Customer).ID
		f.apply(t, f.buildID, flat(labeled(zlib, "Debian", "Zlib"), labeled(curl, "Debian", "curl")))
		f.apply(t, other, flat(labeled(zlib, "Acme", "LicenseRef-Acme"), curl))

		_, first := f.shipped(t, f.buildID)
		if got := first["zlib"]; got.Vendor.Value != "Debian" || got.License.Value != "Zlib" {
			t.Errorf("the first build shows zlib from %+v under %+v", got.Vendor, got.License)
		}
		_, second := f.shipped(t, other)
		if got := second["zlib"]; got.Vendor.Value != "Acme" || got.License.Value != "LicenseRef-Acme" {
			t.Errorf("the second build shows zlib from %+v under %+v, want its own statement", got.Vendor, got.License)
		}
		// The second inventory states nothing of curl, and the first one's
		// words are not given to it.
		if got := second["curl"]; got.Vendor.Absent != graph.NotStated || got.License.Absent != graph.NotStated {
			t.Errorf("curl reads %+v and %+v in a build that states neither", got.Vendor, got.License)
		}
	})
}

// A license corrected, dropped or first stated by the next upload is what the
// build shows, and a component whose license moved is the same node.
func TestTheNextUploadCorrectsALicense(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.apply(t, f.buildID, flat(labeled(zlib, "Debian", "GPL"), labeled(curl, "Debian", "curl"), openssl))
		applied := f.apply(t, f.buildID,
			flat(labeled(zlib, "Debian", "Zlib"), curl, labeled(openssl, "OpenSSL", "Apache-2.0")))
		if applied != (graph.Applied{}) {
			t.Errorf("a changed license moved the graph: %+v", applied)
		}
		_, now := f.shipped(t, f.buildID)
		if got := now["zlib"].License.Value; got != "Zlib" {
			t.Errorf("zlib is under %q after the correction, want Zlib", got)
		}
		if got := now["curl"]; got.License.Absent != graph.NotStated || got.Vendor.Absent != graph.NotStated {
			t.Errorf("curl reads %+v and %+v after an upload that states neither", got.Vendor, got.License)
		}
		if got := now["openssl"]; got.Vendor.Value != "OpenSSL" || got.License.Value != "Apache-2.0" {
			t.Errorf("openssl reads %+v and %+v after an upload that states both", got.Vendor, got.License)
		}
	})
}

// A component the next upload no longer names is gone from the list, the
// counts and the groups.
func TestAComponentABuildDroppedIsNotListed(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.apply(t, f.buildID, flat(labeled(zlib, "Debian", "Zlib"), labeled(curl, "Debian", "curl")))
		f.apply(t, f.buildID, flat(labeled(zlib, "Debian", "Zlib")))
		build, now := f.shipped(t, f.buildID)
		if _, held := now["curl"]; held || len(now) != 1 {
			t.Errorf("the build lists %v after an upload naming zlib alone", now)
		}
		if got := build.Counts().Components; got != 1 {
			t.Errorf("the build counts %d components, want 1", got)
		}
		if got := build.Groups(graph.LabeledFilter{}, graph.ByLicense, ""); len(got) != 1 {
			t.Errorf("the build is grouped under %v, want zlib's license alone", got)
		}
	})
}

// An unchanged rebuild writes no label again.
func TestAnUnchangedRebuildWritesNoLabel(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		snap := flat(labeled(zlib, "Debian", "Zlib"), curl)
		f.apply(t, f.buildID, snap)
		for _, c := range []struct {
			what string
			snap graph.Snapshot
			want int64
		}{
			{"an unchanged rebuild", snap, 0},
			{"one changed license", flat(labeled(zlib, "Debian", "GPL"), curl), 1},
		} {
			counted := &labelWrites{}
			hooked := dbtest.Hooked(f.db, counted)
			if _, err := fixtures.ApplyGraph(t.Context(), hooked, f.buildID, f.scan(t), c.snap); err != nil {
				t.Fatal(err)
			}
			if got := counted.n.Load(); got != c.want {
				t.Errorf("%s wrote labels %d times, want %d", c.what, got, c.want)
			}
		}
	})
}

// A node written before vendors and licenses were kept reads as not recorded,
// which is neither stated nor left out by its inventory, until the build's
// next upload records what it states.
func TestANodeFromBeforeLicensesWereKeptIsNotRecorded(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.apply(t, f.buildID, flat(labeled(zlib, "Debian", "Zlib"), curl))
		f.unrecord(t, "")

		build, before := f.shipped(t, f.buildID)
		for _, name := range []string{"zlib", "curl"} {
			if got := before[name]; got.License.Absent != graph.NotRecorded || got.Vendor.Absent != graph.NotRecorded {
				t.Errorf("%s reads %+v and %+v, want neither recorded", name, got.Vendor, got.License)
			}
		}
		if got, want := build.Counts(), (graph.LabeledCounts{Components: 2, NotRecorded: 2}); got != want {
			t.Errorf("the build counts %+v, want %+v", got, want)
		}
		missing := graph.LabeledFilter{License: graph.LabelFilter{Absent: []graph.LabelAbsence{graph.NotStated}}}
		if got := build.Components(missing, graph.ByName, false); len(got) != 0 {
			t.Errorf("%d components are listed as stating no license, which is not known", len(got))
		}

		f.apply(t, f.buildID, flat(labeled(zlib, "Debian", "Zlib"), curl))
		build, after := f.shipped(t, f.buildID)
		if after["zlib"].License.Value != "Zlib" || after["curl"].License.Absent != graph.NotStated {
			t.Errorf("after an upload zlib reads %+v and curl %+v", after["zlib"].License, after["curl"].License)
		}
		if got, want := build.Counts(), (graph.LabeledCounts{Components: 2, NoLicense: 1, NoVendor: 1}); got != want {
			t.Errorf("the build counts %+v, want %+v", got, want)
		}
	})
}

// What a producer states in words is cut on a character and stored without
// surrounding space, on a node opened and on one kept.
func TestALabelIsBoundedOnACharacterAndTrimmed(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		long := labeled(zlib, " "+strings.Repeat("ß", 10_000), " "+strings.Repeat("é", 10_000))
		for _, state := range []string{"opened", "kept"} {
			_, now := func() (*graph.LabeledBuild, map[string]graph.Labeled) {
				f.apply(t, f.buildID, flat(long))
				return f.shipped(t, f.buildID)
			}()
			for what, got := range map[string]string{
				"vendor": now["zlib"].Vendor.Value, "license": now["zlib"].License.Value,
			} {
				if n := utf8.RuneCountInString(got); n != 4096 || !utf8.ValidString(got) || strings.TrimSpace(got) != got {
					t.Errorf("%s, the %s is held at %d characters, valid %t", state, what, n, utf8.ValidString(got))
				}
			}
			f.unrecord(t, "")
		}
	})
}

// An image held by its name is listed at the version the build states for it
// now, with its identifier whole.
func TestAnImageIsListedAtTheVersionTheBuildStates(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		image := func(version string) graph.Described {
			return labeled(graph.Described{Purl: "pkg:oci/docker-fpm@" + version, Name: "docker-fpm", Version: version}, "SONiC", "Apache-2.0")
		}
		f.apply(t, f.buildID, flat(image("1")))
		f.apply(t, f.buildID, flat(image("2")))
		build, now := f.shipped(t, f.buildID)
		if got := build.Counts().Components; got != 1 {
			t.Errorf("the image is listed %d times, want once at the version it is at now", got)
		}
		if got := now["docker-fpm"]; got.Version != "2" || got.Purl != "pkg:oci/docker-fpm@2" ||
			got.Ecosystem != "oci" || got.License.Value != "Apache-2.0" || len(now) != 1 {
			t.Errorf("the image is listed as %+v among %d", got, len(now))
		}
	})
}

// Recorded onto nodes that hold none, a build's vendors and licenses are what
// applying the inventory writes: on an image held by its name, and on two of
// one name, each held at its version.
func TestRecordingLabelsWritesWhatAnApplyWrites(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		image := func(name, version, license string) graph.Described {
			return labeled(graph.Described{Purl: "pkg:oci/" + name + "@" + version, Name: name, Version: version}, "SONiC", license)
		}
		snap := flat(image("docker-fpm", "2", "Apache-2.0"), image("layer", "1", "MIT"), image("layer", "2", "GPL"), labeled(zlib, "Debian", "Zlib"), curl)
		f.apply(t, f.buildID, snap)
		applied, _ := f.shipped(t, f.buildID)
		want := applied.Components(graph.LabeledFilter{}, graph.ByName, false)
		f.unrecord(t, "")
		if err := database.InTransaction(t.Context(), f.db.DB, func(ctx context.Context, tx bun.Tx) error {
			return graph.RelabelWithin(ctx, tx, f.buildID, snap)
		}); err != nil {
			t.Fatal(err)
		}
		recorded, _ := f.shipped(t, f.buildID)
		if got := recorded.Components(graph.LabeledFilter{}, graph.ByName, false); !slices.Equal(got, want) {
			t.Errorf("recorded as %+v, want %+v", got, want)
		}
	})
}

// hostile is a build of names and licenses chosen to be misread.
func hostile() graph.Snapshot {
	debian := func(name, version, vendor, license string) graph.Described {
		return labeled(graph.Described{Purl: "pkg:deb/debian/" + name + "@" + version, Name: name, Version: version}, vendor, license)
	}
	golang := func(name, vendor, license string) graph.Described {
		return labeled(graph.Described{Purl: "pkg:golang/" + name + "@v1", Name: name, Version: "v1"}, vendor, license)
	}
	return flat(
		debian("libssl", "3", "Debian", "Apache-2.0"),
		debian("LibCurl", "8", "Debian", "curl"),
		debian("zlib", "1", "debian", "zlib"),
		debian("bash", "5", "", "GPL-3.0-or-later"),
		golang("lib_a", "", ""),
		golang("libxa", "Acme", ""),
		golang("a%b", "=HYPERLINK(\"http://x\")", "MIT"),
		labeled(graph.Described{Name: "' OR 1=1 --", Version: "1"}, "not stated", "MIT"),
		labeled(graph.Described{Name: "Ünicode", Version: "1"}, "Ünicode GmbH", "MIT*"),
	)
}

func namesOfAll(held []graph.Labeled) []string {
	out := make([]string, 0, len(held))
	for _, one := range held {
		out = append(out, one.Name)
	}
	return out
}

func TestTheComponentsOfABuildAreFilteredByWhatTheyAre(t *testing.T) {
	absent := []graph.LabelAbsence{graph.NotStated}
	each(t, func(t *testing.T, f *fixture) {
		f.apply(t, f.buildID, hostile())
		build, _ := f.shipped(t, f.buildID)
		for _, c := range []struct {
			what  string
			asked graph.LabeledFilter
			want  []string
		}{
			{"part of a name, without capitals", graph.LabeledFilter{Names: []string{" LIB "}},
				[]string{"lib_a", "LibCurl", "libssl", "libxa", "zlib"}},
			{"either of two names", graph.LabeledFilter{Names: []string{"bash", "ünicode"}}, []string{"bash", "Ünicode"}},
			{"a wildcard character is itself", graph.LabeledFilter{Names: []string{"lib_"}}, []string{"lib_a"}},
			{"a percent sign is itself", graph.LabeledFilter{Names: []string{"%"}}, []string{"a%b"}},
			{"a blank name narrows nothing", graph.LabeledFilter{Names: []string{" "}, NotNames: []string{""}},
				[]string{"' OR 1=1 --", "a%b", "bash", "lib_a", "LibCurl", "libssl", "libxa", "zlib", "Ünicode"}},
			{"a name kept and another left out", graph.LabeledFilter{Names: []string{"lib"}, NotNames: []string{"CURL", "z"}},
				[]string{"lib_a", "libssl", "libxa"}},
			{"a package type", graph.LabeledFilter{Ecosystem: graph.LabelFilter{Values: []string{"Golang"}}}, []string{"a%b", "lib_a", "libxa"}},
			{"a package type left out, which keeps what has none", graph.LabeledFilter{Ecosystem: graph.LabelFilter{NotValues: []string{"deb", "golang"}}},
				[]string{"' OR 1=1 --", "Ünicode"}},
			{"a license whole, as written", graph.LabeledFilter{License: graph.LabelFilter{Values: []string{"MIT"}}},
				[]string{"' OR 1=1 --", "a%b"}},
			{"no license stated", graph.LabeledFilter{License: graph.LabelFilter{Absent: absent}}, []string{"lib_a", "libxa"}},
			{"a license, or none stated", graph.LabeledFilter{License: graph.LabelFilter{Values: []string{"MIT"}, Absent: absent}},
				[]string{"' OR 1=1 --", "a%b", "lib_a", "libxa"}},
			{"a license left out, which keeps what states none",
				graph.LabeledFilter{License: graph.LabelFilter{NotValues: []string{"MIT", "curl"}}},
				[]string{"bash", "lib_a", "libssl", "libxa", "zlib", "Ünicode"}},
			{"what states no license left out", graph.LabeledFilter{License: graph.LabelFilter{NotAbsent: absent},
				Ecosystem: graph.LabelFilter{Values: []string{"golang"}}}, []string{"a%b"}},
			{"left out wins over kept", graph.LabeledFilter{License: graph.LabelFilter{
				Values: []string{"MIT", "curl"}, NotValues: []string{"MIT"}}}, []string{"LibCurl"}},
			{"a vendor as written", graph.LabeledFilter{Vendor: graph.LabelFilter{Values: []string{"Debian"}}},
				[]string{"LibCurl", "libssl"}},
			{"a vendor named as the word for none", graph.LabeledFilter{Vendor: graph.LabelFilter{Values: []string{"not stated"}}},
				[]string{"' OR 1=1 --"}},
			{"no vendor and no license", graph.LabeledFilter{Vendor: graph.LabelFilter{Absent: absent},
				License: graph.LabelFilter{Absent: absent}}, []string{"lib_a"}},
			{"a vendor nothing carries", graph.LabeledFilter{Vendor: graph.LabelFilter{Values: []string{"nobody"}}}, []string{}},
		} {
			if got := namesOfAll(build.Components(c.asked, graph.ByName, false)); !slices.Equal(got, c.want) {
				t.Errorf("%s: %q, want %q", c.what, got, c.want)
			}
		}
	})
}

// Every group's count is the total of the list its value opens, under filters
// already in force, and the groups of one field hold every component once.
func TestAGroupCountsWhatItsListHolds(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.apply(t, f.buildID, hostile())
		f.unrecord(t, "libssl")
		build, _ := f.shipped(t, f.buildID)
		examined := 0
		for _, held := range []graph.LabeledFilter{{}, {Names: []string{"lib"}}, {Ecosystem: graph.LabelFilter{NotValues: []string{"golang"}}}} {
			whole := len(build.Components(held, graph.ByName, false))
			for _, by := range graph.LabelGroupings() {
				counted := 0
				for _, group := range build.Groups(held, by, "") {
					opened := held
					only := graph.LabelFilter{Values: []string{group.Value}}
					if group.Absent != "" {
						only = graph.LabelFilter{Absent: []graph.LabelAbsence{group.Absent}}
					}
					switch by {
					case graph.ByLicense:
						opened.License = only
					case graph.ByVendor:
						opened.Vendor = only
					case graph.ByEcosystem:
						only.NotValues = held.Ecosystem.NotValues
						opened.Ecosystem = only
					}
					if got := len(build.Components(opened, graph.ByName, false)); got != group.Components {
						t.Errorf("the %s group %+v counts %d and opens %d", by, group.Label, group.Components, got)
					}
					counted += group.Components
					examined++
				}
				if counted != whole {
					t.Errorf("the %s groups hold %d of %d components", by, counted, whole)
				}
			}
		}
		if examined == 0 {
			t.Fatal("no group was examined")
		}
	})
}

// A group without a value is found by the words that say why, and every reason
// has some.
func TestGroupsWithoutAValueAreSearchedByTheReason(t *testing.T) {
	for _, why := range graph.LabelAbsences() {
		if why.Said() == "" {
			t.Errorf("%q is said in no words", why)
		}
	}
	each(t, func(t *testing.T, f *fixture) {
		f.apply(t, f.buildID, flat(labeled(zlib, "Debian", "Zlib"), curl))
		build, _ := f.shipped(t, f.buildID)
		for _, by := range []graph.LabelField{graph.ByVendor, graph.ByLicense} {
			got := build.Groups(graph.LabeledFilter{}, by, "Not Stated")
			if len(got) != 1 || got[0].Absent != graph.NotStated || got[0].Components != 1 {
				t.Errorf("searching by %s for what is not stated answers %+v", by, got)
			}
		}
	})
}

// Searching the groups narrows which are answered and leaves their counts.
func TestGroupsAreSearchedByTheirValue(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.apply(t, f.buildID, hostile())
		build, _ := f.shipped(t, f.buildID)
		got := map[string]int{}
		for _, group := range build.Groups(graph.LabeledFilter{}, graph.ByVendor, " DEB ") {
			got[group.Value+string(group.Absent)] = group.Components
		}
		if want := map[string]int{"Debian": 2, "debian": 1}; !maps.Equal(got, want) {
			t.Errorf("the vendors holding deb are %v, want %v", got, want)
		}
	})
}

func TestTheComponentsOfABuildAreOrderedByAFieldWithTheMissingLast(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.apply(t, f.buildID, hostile())
		build, _ := f.shipped(t, f.buildID)
		only := graph.LabeledFilter{Ecosystem: graph.LabelFilter{Values: []string{"deb", "golang"}}}
		for _, c := range []struct {
			by         graph.LabelField
			descending bool
			want       []string
		}{
			{graph.ByName, true, []string{"zlib", "libxa", "libssl", "LibCurl", "lib_a", "bash", "a%b"}},
			{graph.ByLicense, false, []string{"libssl", "LibCurl", "bash", "a%b", "zlib", "lib_a", "libxa"}},
			{graph.ByLicense, true, []string{"zlib", "a%b", "bash", "LibCurl", "libssl", "lib_a", "libxa"}},
			{graph.ByVendor, false, []string{"a%b", "libxa", "LibCurl", "libssl", "zlib", "bash", "lib_a"}},
			{graph.ByEcosystem, false, []string{"bash", "LibCurl", "libssl", "zlib", "a%b", "lib_a", "libxa"}},
		} {
			if got := namesOfAll(build.Components(only, c.by, c.descending)); !slices.Equal(got, c.want) {
				t.Errorf("by %s, descending %t: %q, want %q", c.by, c.descending, got, c.want)
			}
		}
	})
}

// A build is read by whoever may read what it sent, and by nobody else. The
// refusal comes before the build is read.
func TestTheComponentsOfABuildAreReadWithinItsProduct(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.apply(t, f.buildID, hostile())
		outsider := access.NewPerson(99, "outsider", false, nil, 0)
		if build, err := f.store.Labeled(t.Context(), outsider, f.buildID); !errors.Is(err, access.ErrDenied) || build != nil {
			t.Errorf("somebody with no role reads %+v, %v; want a refusal", build, err)
		}
	})
}

// Every field offered is one the components carry, and every grouping is a
// field.
func TestEveryLabelFieldOfferedIsRead(t *testing.T) {
	one := graph.LabelFields()
	for _, by := range graph.LabelGroupings() {
		if !slices.Contains(one, by) {
			t.Errorf("components are grouped by %q, which is no field", by)
		}
	}
	if reflect.DeepEqual(one, graph.LabelGroupings()) || len(one) == 0 {
		t.Errorf("the fields read %v", one)
	}
}
