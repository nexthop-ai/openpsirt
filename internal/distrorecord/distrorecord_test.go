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

// open writes a database holding the entries and opens it.
func open(t *testing.T, db distrotest.Database) *distrorecord.Data {
	t.Helper()
	data, err := distrorecord.NewHeld(db.Write(t, t.TempDir())).Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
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
		Aliases: map[string]string{"rocky": "rhel"},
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
	if len(lines(t, said)) != 1 {
		t.Errorf("Rocky Linux read through Red Hat's record, by the source file's package, answered %q", said)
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
	if len(lines(t, said)) != 1 {
		t.Errorf("Ubuntu 24.04 read as the database's 24 and 4 answered %q", said)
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

func TestADatabaseThatCannotBeReadIsAnError(t *testing.T) {
	if _, err := distrorecord.NewHeld(t.TempDir()).Open(t.Context()); err == nil ||
		!strings.Contains(err.Error(), "not held") {
		t.Errorf("a missing database opened: %v", err)
	}
	dir := distrotest.Database{Model: 7}.Write(t, t.TempDir())
	if _, err := distrorecord.NewHeld(dir).Open(t.Context()); err == nil ||
		!strings.Contains(err.Error(), "schema 7") {
		t.Errorf("a database of another schema opened: %v", err)
	}
	var none *distrorecord.Held
	if data, err := none.Open(t.Context()); data != nil || err != nil {
		t.Errorf("no database opened %v, %v", data, err)
	}
}
