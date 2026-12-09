// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package distrorecord_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/cverecord"
	"github.com/nexthop-ai/openpsirt/internal/distrorecord"
	"github.com/nexthop-ai/openpsirt/internal/distrorecord/distrotest"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

// urllib3Deb is Debian 13's python3-urllib3, cut from the source package
// python-urllib3, which is what Debian's record is kept against.
var urllib3Deb = graph.Component{
	Purl:         "pkg:deb/debian/python3-urllib3@2.3.0-3%2Bdeb13u2?arch=all&distro=debian-13&upstream=python-urllib3",
	Name:         "python3-urllib3",
	Version:      "2.3.0-3+deb13u2",
	UpstreamName: "python-urllib3",
}

// debian13 is an entry of Debian 13's record of python-urllib3.
func debian13(issue string, affected bool, ranges string) distrotest.Entry {
	return distrotest.Entry{Issue: issue, Distribution: "debian", Major: "13",
		Ecosystem: "deb", Package: "python-urllib3", Affected: affected, Ranges: ranges}
}

const (
	fixedAt      = `{"ranges":[{"version":{"type":"dpkg","constraint":"< %s"},"fix":{"version":"%s","state":"fixed"}}]}`
	notFixed     = `{"ranges":[{"version":{"type":"dpkg"},"fix":{"state":"not-fixed"}}]}`
	notAffected  = `{"ranges":[{"version":{"type":"dpkg"},"fix":{"state":"not-affected"}}]}`
	unreadable   = `{"ranges":[{"version":{"type":"dpkg","constraint":"~> 2.3"},"fix":{"version":"2.3.0-3","state":"fixed"}}]}`
	introduced   = `{"ranges":[{"version":{"type":"dpkg","constraint":">= 2.4.0, < 2.5.0-1"},"fix":{"version":"2.5.0-1","state":"fixed"}}]}`
	modular      = `{"qualifiers":{"rpm_modularity":"python39:3.9"},"ranges":[{"version":{"type":"rpm","constraint":"< 1.26.5-6.el8"},"fix":{"version":"1.26.5-6.el8","state":"fixed"}}]}`
	fixedOnBuild = `{"ranges":[{"version":{"type":"rpm","constraint":"< 1.26.5-6.el9"},"fix":{"version":"1.26.5-6.el9","state":"fixed"}}]}`
)

func fixed(version string) string {
	return strings.ReplaceAll(fixedAt, "%s", version)
}

// open writes a database holding the entries and reads it.
func open(t *testing.T, db distrotest.Database) *distrorecord.Data {
	t.Helper()
	data := distrorecord.NewHeld(db.Write(t, t.TempDir())).Reading()
	t.Cleanup(func() { _ = data.Close() })
	return data
}

// lines reads what Excludes answered as the lines a closure keeps.
func lines(t *testing.T, said string) []cverecord.Stated {
	t.Helper()
	if said == "" {
		return nil
	}
	var out []cverecord.Stated
	if err := json.Unmarshal([]byte(said), &out); err != nil {
		t.Fatalf("the answer %q is not in the shape a CVE record's lines are kept in: %v", said, err)
	}
	return out
}

func TestTheVersionInstalledIsAnswered(t *testing.T) {
	for _, c := range []struct {
		name    string
		entries []distrotest.Entry
		names   []string
		want    []cverecord.Stated
	}{
		{"a fix arrived at the version installed or before it, so the record excludes it",
			[]distrotest.Entry{debian13("CVE-2025-50181", true, fixed("2.3.0-3"))},
			[]string{"GHSA-pq67-6m6q-mj2v", "CVE-2025-50181"},
			[]cverecord.Stated{{Entry: "debian-13 python-urllib3",
				Line: cverecord.Line{Status: "unaffected", Version: "2.3.0-3", LessThanOrEqual: "*"}}}},
		{"a fix arrives after the version installed, so the record covers it",
			[]distrotest.Entry{debian13("CVE-2026-44431", true, fixed("2.3.0-3+deb13u3"))},
			[]string{"CVE-2026-44431"}, nil},
		{"the distribution states the package not affected",
			[]distrotest.Entry{debian13("CVE-2025-50182", false, notAffected)},
			[]string{"CVE-2025-50182"},
			[]cverecord.Stated{{Entry: "debian-13 python-urllib3",
				Line: cverecord.Line{Status: "unaffected", Version: "0", LessThanOrEqual: "*"}}}},
		{"an entry stating it affected with no fix outweighs one stating it not affected",
			[]distrotest.Entry{debian13("CVE-2025-1", false, notAffected), debian13("CVE-2025-1", true, notFixed)},
			[]string{"CVE-2025-1"}, nil},
		{"a range nothing can order might cover the version",
			[]distrotest.Entry{debian13("CVE-2025-2", true, unreadable)},
			[]string{"CVE-2025-2"}, nil},
		{"a range the version falls below says nothing of the version",
			[]distrotest.Entry{debian13("CVE-2025-6", true, introduced)},
			[]string{"CVE-2025-6"}, nil},
		{"the record holds nothing under the issue's names",
			[]distrotest.Entry{debian13("CVE-2025-50181", true, fixed("2.3.0-3"))},
			[]string{"CVE-2099-1"}, nil},
		{"the name is matched whatever its capitals",
			[]distrotest.Entry{debian13("GHSA-pq67-6m6q-mj2v", false, notAffected)},
			[]string{"GHSA-PQ67-6M6Q-MJ2V"},
			[]cverecord.Stated{{Entry: "debian-13 python-urllib3",
				Line: cverecord.Line{Status: "unaffected", Version: "0", LessThanOrEqual: "*"}}}},
		{"another release's record says nothing of this one",
			[]distrotest.Entry{{Issue: "CVE-2025-50181", Distribution: "debian", Major: "12", Ecosystem: "deb",
				Package: "python-urllib3", Affected: false, Ranges: notAffected}},
			[]string{"CVE-2025-50181"}, nil},
		{"the binary package's own name is not the one the record is kept against",
			[]distrotest.Entry{{Issue: "CVE-2025-50181", Distribution: "debian", Major: "13", Ecosystem: "deb",
				Package: "python3-requests", Affected: false, Ranges: notAffected}},
			[]string{"CVE-2025-50181"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			data := open(t, distrotest.Database{Entries: c.entries})
			said, err := data.Excludes(t.Context(), urllib3Deb, c.names)
			if err != nil {
				t.Fatal(err)
			}
			got := lines(t, said)
			if len(got) != len(c.want) {
				t.Fatalf("answered %+v, want %+v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Errorf("line %d is %+v, want %+v", i, got[i], c.want[i])
				}
			}
		})
	}
}

func TestAReleaseIsReadAsTheDatabaseNamesIt(t *testing.T) {
	rhel := func(issue, ranges string) distrotest.Entry {
		return distrotest.Entry{Issue: issue, Distribution: "rhel", Major: "9", Ecosystem: "rpm",
			Package: "python-urllib3", Affected: true, Ranges: ranges}
	}
	data := open(t, distrotest.Database{
		Entries: []distrotest.Entry{
			rhel("CVE-2025-3", fixedOnBuild),
			rhel("CVE-2025-4", modular),
			{Issue: "CVE-2025-5", Distribution: "ubuntu", Major: "24", Minor: "4", Ecosystem: "deb",
				Package: "python-urllib3", Ranges: notAffected},
		},
	})
	rocky := graph.Component{
		Purl: "pkg:rpm/rocky/python3-urllib3@1.26.5-6.el9?arch=noarch&distro=rocky-9.4&upstream=python-urllib3-1.26.5-6.el9.src.rpm",
		Name: "python3-urllib3", Version: "1.26.5-6.el9",
		UpstreamName: "python-urllib3-1.26.5-6.el9.src.rpm",
	}
	said, err := data.Excludes(t.Context(), rocky, []string{"CVE-2025-3"})
	if err != nil {
		t.Fatal(err)
	}
	if got := lines(t, said); len(got) != 1 || got[0].Entry != "rhel-9 python-urllib3" {
		t.Errorf("Rocky Linux read through Red Hat's record, by the source file's package, answered %q", said)
	}
	for _, other := range []string{"almalinux-9.4", "alma-9.4", "centos-9"} {
		rebuilt := rocky
		rebuilt.Purl = strings.Replace(rocky.Purl, "distro=rocky-9.4", "distro="+other, 1)
		said, err := data.Excludes(t.Context(), rebuilt, []string{"CVE-2025-3"})
		if err != nil {
			t.Fatal(err)
		}
		if said != "" {
			t.Errorf("%s, which does not reproduce Red Hat's build, closed on Red Hat's record: %q", other, said)
		}
	}
	said, err = data.Excludes(t.Context(), rocky, []string{"CVE-2025-4"})
	if err != nil {
		t.Fatal(err)
	}
	if said != "" {
		t.Errorf("an entry for one module stream excluded every build: %q", said)
	}
	noble := graph.Component{
		Purl: "pkg:deb/ubuntu/python3-urllib3@2.0.7-1?distro=ubuntu-24.04&upstream=python-urllib3",
		Name: "python3-urllib3", Version: "2.0.7-1", UpstreamName: "python-urllib3",
	}
	said, err = data.Excludes(t.Context(), noble, []string{"CVE-2025-5"})
	if err != nil {
		t.Fatal(err)
	}
	if got := lines(t, said); len(got) != 1 || got[0].Entry != "ubuntu-24.04 python-urllib3" {
		t.Errorf("Ubuntu 24.04 read as the database's 24 and 4 answered %q", said)
	}
}

func TestADistributionsAdvisoryIsReadUnderTheIssuesName(t *testing.T) {
	data := open(t, distrotest.Database{Entries: []distrotest.Entry{{
		Issue: "ALSA-2025:1", Aliases: []string{"CVE-2025-8"}, Distribution: "almalinux", Major: "9",
		Ecosystem: "rpm", Package: "python-urllib3",
		Ranges: `{"ranges":[{"version":{"type":"rpm","constraint":">= 1.26.5-6.el9"},` +
			`"fix":{"version":"1.26.5-6.el9","state":"fixed"}}]}`,
	}}})
	alma := graph.Component{
		Purl: "pkg:rpm/almalinux/python3-urllib3@1.26.5-6.el9?arch=noarch&distro=almalinux-9.4" +
			"&upstream=python-urllib3-1.26.5-6.el9.src.rpm",
		Name: "python3-urllib3", Version: "1.26.5-6.el9",
	}
	want := cverecord.Stated{Entry: "almalinux-9 python-urllib3",
		Line: cverecord.Line{Status: "unaffected", Version: "1.26.5-6.el9", LessThanOrEqual: "*"}}
	for _, distro := range []string{"almalinux-9.4", "alma-9.4"} {
		spelled := alma
		spelled.Purl = strings.Replace(alma.Purl, "distro=almalinux-9.4", "distro="+distro, 1)
		said, err := data.Excludes(t.Context(), spelled, []string{"CVE-2025-8"})
		if err != nil {
			t.Fatal(err)
		}
		if got := lines(t, said); len(got) != 1 || got[0] != want {
			t.Errorf("AlmaLinux's advisory naming the issue as an alias answered %s %q", distro, said)
		}
	}
	said, err := data.Excludes(t.Context(), alma, []string{"CVE-2025-9"})
	if err != nil {
		t.Fatal(err)
	}
	if said != "" {
		t.Errorf("an advisory naming another issue answered %q", said)
	}
}

func TestAModuleStreamsBuildIsExcludedByNoOtherStreamsAdvisory(t *testing.T) {
	// AlmaLinux 8's advisories for two ruby streams, neither naming its
	// stream: ruby:2.5 fixed at 2.5.9-112, ruby:3.1 at 3.1.5-143.
	alma := func(issue, constraint string) distrotest.Entry {
		return distrotest.Entry{Issue: issue, Aliases: []string{"CVE-2024-27280"}, Distribution: "almalinux",
			Major: "8", Ecosystem: "rpm", Package: "ruby",
			Ranges: `{"ranges":[{"version":{"type":"rpm","constraint":"` + constraint + `"}}]}`}
	}
	data := open(t, distrotest.Database{Entries: []distrotest.Entry{
		alma("ALSA-2024:4499", ">= 2.5.9-112.module_el8.10.0+3871+342e2c2f"),
		alma("ALSA-2024:3500", ">= 3.1.5-143.module_el8.10.0+3812+8f2fef84"),
		alma("ALSA-2024:9000", ">= 3.0"),
	}})
	for _, c := range []struct{ name, version string }{
		{"a ruby:3.1 build below its own stream's fix", "3.1.2-141.module_el8.6.0+1316+7a1c2ea4"},
		{"a build of no stream above a stream's fix", "2.6.0-1.el8"},
	} {
		t.Run(c.name, func(t *testing.T) {
			libs := graph.Component{
				Purl: "pkg:rpm/almalinux/ruby-libs@" + c.version + "?arch=x86_64&distro=almalinux-8.10" +
					"&upstream=ruby-" + c.version + ".src.rpm",
				Name: "ruby-libs", Version: c.version,
			}
			said, err := data.Excludes(t.Context(), libs, []string{"CVE-2024-27280"})
			if err != nil {
				t.Fatal(err)
			}
			if said != "" {
				t.Errorf("%s was excluded by %q", c.version, said)
			}
		})
	}
}

func TestAPackageNamingNoReleaseIsAnsweredByNothing(t *testing.T) {
	data := open(t, distrotest.Database{Entries: []distrotest.Entry{
		debian13("CVE-2025-50181", false, notAffected),
	}})
	bare := urllib3Deb
	bare.Purl = "pkg:deb/debian/python3-urllib3@2.3.0-3%2Bdeb13u2?arch=all&upstream=python-urllib3"
	said, err := data.Excludes(t.Context(), bare, []string{"CVE-2025-50181"})
	if err != nil {
		t.Fatal(err)
	}
	if said != "" {
		t.Errorf("a package naming no release was answered %q", said)
	}
}

func TestAnRPMSourceVersionCarriesThePackagesEpoch(t *testing.T) {
	data := open(t, distrotest.Database{Entries: []distrotest.Entry{{
		Issue: "CVE-2025-7", Distribution: "rhel", Major: "9", Ecosystem: "rpm", Package: "openssl",
		Affected: true, Ranges: `{"ranges":[{"version":{"type":"rpm","constraint":"< 1:3.0.7-27.el9"},` +
			`"fix":{"version":"1:3.0.7-27.el9","state":"fixed"}}]}`,
	}}})
	for _, c := range []struct{ name, purl, version string }{
		{"stated in the version", "pkg:rpm/redhat/openssl-libs@1:3.0.7-27.el9?arch=x86_64" +
			"&upstream=openssl-3.0.7-27.el9.src.rpm&distro=rhel-9.4", "1:3.0.7-27.el9"},
		{"stated in the identifier's qualifier", "pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?arch=x86_64" +
			"&epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm&distro=rhel-9.4", "3.0.7-27.el9"},
	} {
		t.Run(c.name, func(t *testing.T) {
			libs := graph.Component{Purl: c.purl, Name: "openssl-libs", Version: c.version}
			said, err := data.Excludes(t.Context(), libs, []string{"CVE-2025-7"})
			if err != nil {
				t.Fatal(err)
			}
			want := cverecord.Stated{Entry: "rhel-9 openssl",
				Line: cverecord.Line{Status: "unaffected", Version: "1:3.0.7-27.el9", LessThanOrEqual: "*"}}
			if got := lines(t, said); len(got) != 1 || got[0] != want {
				t.Errorf("openssl at the fix, with epoch 1, answered %q", said)
			}
		})
	}
}

func TestADatabaseThatCannotBeReadIsAnError(t *testing.T) {
	ask := func(held *distrorecord.Held, installer graph.Component) (string, error) {
		data := held.Reading()
		defer func() { _ = data.Close() }()
		return data.Excludes(t.Context(), installer, []string{"CVE-2025-50181"})
	}
	if _, err := ask(distrorecord.NewHeld(t.TempDir()), urllib3Deb); err == nil ||
		!strings.Contains(err.Error(), "not held") {
		t.Errorf("a missing database was read: %v", err)
	}
	dir := distrotest.Database{Model: 7}.Write(t, t.TempDir())
	if _, err := ask(distrorecord.NewHeld(dir), urllib3Deb); err == nil ||
		!strings.Contains(err.Error(), "schema 7") {
		t.Errorf("a database of another schema was read: %v", err)
	}
	if said, err := ask(nil, urllib3Deb); said != "" || err != nil {
		t.Errorf("no database answered %q, %v", said, err)
	}
}

func TestADatabaseIsReadOnlyWhenAReleaseIsNamed(t *testing.T) {
	missing := distrorecord.NewHeld(t.TempDir())
	for _, c := range []struct{ name, purl string }{
		{"a package of no distribution", "pkg:pypi/urllib3@2.3.0"},
		{"a distribution's package naming no release", "pkg:deb/debian/python3-urllib3@2.3.0-3?upstream=python-urllib3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			data := missing.Reading()
			defer func() { _ = data.Close() }()
			said, err := data.Excludes(t.Context(), graph.Component{Purl: c.purl, Version: "2.3.0-3"},
				[]string{"CVE-2025-50181"})
			if said != "" || err != nil {
				t.Errorf("a question no record answers read the database: %q, %v", said, err)
			}
		})
	}
}
