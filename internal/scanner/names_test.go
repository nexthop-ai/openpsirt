// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"slices"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/cverecord"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
)

var curl = graph.Described{Name: "curl", Version: "8.0.0", Purl: "pkg:generic/curl@8.0.0",
	CPE: "cpe:2.3:a:haxx:curl:8.0.0:*:*:*:*:*:*:*"}

// under is a match of curl for an issue, under another name or its own.
func under(name, issue string, aliases ...string) finding.Reported {
	return finding.Reported{Issue: finding.Named{Identifier: issue, Aliases: aliases},
		Component: curl, MatchedNames: name}
}

func TestAnIssueUnderBothNamesIsReportedOnceUnderTheComponentsOwn(t *testing.T) {
	for what, reported := range map[string][]finding.Reported{
		"own first":  {under("", "CVE-1"), under("haxx:libcurl", "CVE-1")},
		"copy first": {under("haxx:libcurl", "CVE-1"), under("", "CVE-1")},
		"by alias":   {under("haxx:libcurl", "GHSA-1", "cve-1"), under("", "CVE-1")},
	} {
		got := folded(reported)
		if len(got) != 1 || got[0].MatchedNames != "" || got[0].Issue.Identifier != "CVE-1" {
			t.Errorf("%s: reported as %+v, want once under its own name", what, got)
			continue
		}
		if got[0].MatchedUnder != "haxx:libcurl" {
			t.Errorf("%s: read under %q, want haxx:libcurl beside its own name", what, got[0].MatchedUnder)
		}
	}
}

func TestAnIssueUnderOtherNamesAloneNamesEachOnce(t *testing.T) {
	want := "curl:libcurl\nhaxx:libcurl"
	for _, order := range [][]string{
		{"haxx:libcurl", "curl:libcurl", "haxx:libcurl"}, {"curl:libcurl", "haxx:libcurl", "haxx:libcurl"},
	} {
		var reported []finding.Reported
		for _, name := range order {
			reported = append(reported, under(name, "CVE-1"))
		}
		if got := folded(reported); len(got) != 1 || got[0].MatchedNames != want ||
			got[0].MatchedUnder != want {
			t.Errorf("reported as %+v, want once under %q", got, want)
		}
	}
}

// A match can state an identifier no other of its issue's does, and the next
// may state that one alone.
// FreeRTOS is filed as an application and as an operating system, so two copies
// state one name, and each can match by a range and a fix of its own.
func TestTwoMatchesUnderOneNameReportTheSameEvidenceInEitherOrder(t *testing.T) {
	copyAt := func(fixed, matched string) finding.Reported {
		r := under("amazon:freertos", "CVE-1")
		r.FixedIn, r.MatchedRange = fixed, matched
		return r
	}
	for what, two := range map[string][2]finding.Reported{
		"by range": {copyAt("2.0", "< 2.0"), copyAt("2.0", ">= 1.0, < 2.0")},
		"by fix":   {copyAt("2.0", "< 3.0"), copyAt("3.0", "< 2.0")},
	} {
		for _, order := range [][]finding.Reported{{two[0], two[1]}, {two[1], two[0]}} {
			got := folded(order)
			if len(got) != 1 || got[0].FixedIn != two[0].FixedIn || got[0].MatchedRange != two[0].MatchedRange {
				t.Errorf("%s: reported as %+v, want once with the evidence of %+v", what, got, two[0])
			}
		}
	}
}

func TestAnIssueIsOneThroughEveryIdentifierItsMatchesState(t *testing.T) {
	for what, c := range map[string]struct {
		reported []finding.Reported
		names    string
	}{
		"beside its own": {[]finding.Reported{under("", "CVE-1"),
			under("curl:libcurl", "CVE-1", "GHSA-1"), under("haxx:libcurl", "GHSA-1")}, ""},
		"other names alone": {[]finding.Reported{under("curl:curl", "CVE-1"),
			under("curl:libcurl", "CVE-1", "GHSA-1"), under("haxx:libcurl", "GHSA-1")},
			"curl:curl\ncurl:libcurl\nhaxx:libcurl"},
	} {
		if got := folded(c.reported); len(got) != 1 || got[0].MatchedNames != c.names {
			t.Errorf("%s: reported as %+v, want once under %q", what, got, c.names)
		}
	}
}

// One component's own match says nothing about another component's.
func TestAnotherComponentsMatchDoesNotAnswerForThisOne(t *testing.T) {
	other := under("", "CVE-1")
	other.Component = graph.Described{Name: "curl", Version: "7.0.0", Purl: "pkg:generic/curl@7.0.0"}
	got := folded([]finding.Reported{other, under("haxx:libcurl", "CVE-1")})
	if len(got) != 2 || got[1].MatchedNames != "haxx:libcurl" {
		t.Errorf("reported as %+v, want both components", got)
	}
}

// parsedAs is the one match a component written under another name is reported
// with, matched by the details given.
func parsedAs(t *testing.T, details string) []finding.Reported {
	t.Helper()
	result, err := ParseGrype(strings.NewReader(`{"matches": [{
		"vulnerability": {"id": "CVE-1", "severity": "High"},
		"artifact": {"id": "`+curl.Identity()+`:a:haxx:libcurl", "name": "curl", "version": "8.0.0",
			"purl": "pkg:generic/curl@8.0.0"},
		"matchDetails": [`+details+`]}],
		"descriptor": {"name": "grype", "version": "0.122.1"}}`), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return result.Reported
}

func TestAMatchOnACopysCPENamesTheOtherName(t *testing.T) {
	got := parsedAs(t, `{"type": "cpe-match", "searchedBy": {"cpes": ["cpe:2.3:a:haxx:libcurl:8.0.0:*:*:*:*:*:*:*"]}}`)
	if len(got) != 1 || got[0].MatchedNames != "haxx:libcurl" {
		t.Errorf("reads as %+v, want one under haxx:libcurl", got)
	}
}

// A copy carries the component's own package, so an advisory naming the package
// matches it too. The component's own entry reports that one.
func TestAMatchOnACopysPackageIsLeftToTheComponentItself(t *testing.T) {
	const cpe = `{"type": "cpe-match", "searchedBy": {}}`
	const direct = `{"type": "exact-direct-match", "searchedBy": {"package": {"name": "curl"}}}`
	for what, details := range map[string]string{"a package": direct, "both": cpe + "," + direct, "nothing": ""} {
		if got := parsedAs(t, details); len(got) != 0 {
			t.Errorf("a copy matched by %s reads as %+v, want nothing", what, got)
		}
	}
}

// affecting is an entry of a haxx product affected before a version and
// unaffected from it.
func affecting(product, before string) cverecord.Entry {
	return cverecord.Entry{Vendor: "haxx", Product: product,
		CPEs: []string{"cpe:2.3:a:haxx:" + product + ":*:*:*:*:*:*:*:*"},
		Versions: []cverecord.Line{
			{Version: "7.0.0", LessThan: before, Status: "affected", VersionType: "semver"},
			{Version: before, LessThan: "9.0.0", Status: "unaffected", VersionType: "semver"},
		}}
}

// libcurlRecord states which versions of libcurl are affected, and nothing
// about curl.
func libcurlRecord(before string) cverecord.Record {
	return cverecord.Record{ID: "CVE-1", Affected: []cverecord.Entry{affecting("libcurl", before)}}
}

func TestARecordIsReadUnderTheNameTheMatchWasMadeUnder(t *testing.T) {
	for _, c := range []struct {
		what, name, less string
		cleared          bool
	}{
		{"excluded under the matched name", "haxx:libcurl", "7.5.0", true},
		{"affected under the matched name", "haxx:libcurl", "8.4.0", false},
		{"excluded under a name it was not matched under", "", "7.5.0", false},
	} {
		if got := cleared(t, libcurlRecord(c.less), under(c.name, "CVE-1")); got != c.cleared {
			t.Errorf("%s: cleared is %v, want %v", c.what, got, c.cleared)
		}
	}
}

// cleared reports whether a record clears an issue curl was matched for these
// ways, which make one report.
func cleared(t *testing.T, record cverecord.Record, matches ...finding.Reported) bool {
	t.Helper()
	reported := folded(matches)
	if len(reported) != 1 {
		t.Fatalf("%d reports, want one", len(reported))
	}
	if err := narrow(snapshotHolding(t, record), []graph.Described{curl}, reported); err != nil {
		t.Fatal(err)
	}
	return reported[0].Unaffected != ""
}

// A record can exclude this version of curl and affect it as libcurl. Matched
// under both names, the issue is read under both.
func TestAnIssueMatchedUnderBothNamesIsReadUnderBoth(t *testing.T) {
	record := libcurlRecord("8.4.0")
	record.Affected = append(record.Affected, affecting("curl", "7.5.0"))
	if !cleared(t, record, under("", "CVE-1")) {
		t.Fatal("the record does not exclude curl under its own name, so this checks nothing")
	}
	if cleared(t, record, under("", "CVE-1"), under("haxx:libcurl", "CVE-1")) {
		t.Error("a record affecting the other name it was matched under cleared the report")
	}
}

// An entry for the component's own name still blocks one that clears it under
// another.
func TestAnAffectedEntryUnderTheOwnNameKeepsTheReport(t *testing.T) {
	record := libcurlRecord("7.5.0")
	record.Affected = append(record.Affected, affecting("curl", "8.4.0"))
	if cleared(t, record, under("haxx:libcurl", "CVE-1")) {
		t.Error("a record affecting the component's own name cleared the report")
	}
}

func TestUnderNamesIsTheMatchedNamesAlone(t *testing.T) {
	got := underNames(curl, "haxx:libcurl")
	if !slices.Equal(got, []string{"cpe:2.3:a:haxx:libcurl:8.0.0:*:*:*:*:*:*:*"}) {
		t.Errorf("read under %v, want libcurl alone", got)
	}
}
