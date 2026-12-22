// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package cpename_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/cpename"
)

func namesOf(cpe string) []string {
	var out []string
	for _, other := range cpename.Others(cpe) {
		out = append(out, other.Name)
	}
	return out
}

func TestAProductFiledUnderSeveralNamesIsFoundUnderEach(t *testing.T) {
	for _, c := range []struct{ from, to string }{
		{"cpe:2.3:a:haxx:curl:7.60.0:*:*:*:*:*:*:*", "haxx:libcurl"},
		{"cpe:2.3:a:haxx:libcurl:7.60.0:*:*:*:*:*:*:*", "haxx:curl"},
		{"cpe:2.3:a:7-zip:7-zip:22.01:*:*:*:*:*:*:*", "7-zip:7zip"},
		{"cpe:2.3:a:7-zip:7zip:22.01:*:*:*:*:*:*:*", "7-zip:7-zip"},
		{"cpe:2.3:a:tianocore:edk2:202302:*:*:*:*:*:*:*", "tianocore:edk_ii"},
	} {
		if got := namesOf(c.from); !slices.Contains(got, c.to) {
			t.Errorf("%s is found under %v, want %s among them", c.from, got, c.to)
		}
	}
}

func TestANameWithNoOtherIsFoundUnderNone(t *testing.T) {
	for _, cpe := range []string{
		"", "curl", "cpe:2.3:a", "cpe:2.3:a:nobody:has_filed_this:1.0:*:*:*:*:*:*:*",
		"cpe:2.3:a:*:curl:1.0:*:*:*:*:*:*:*", "cpe:2.3:a:haxx:-:1.0:*:*:*:*:*:*:*",
		"cpe:2.3:a:haxx:curl:1:2:3:4:5:6:7:8:9:10",
	} {
		if got := cpename.Others(cpe); len(got) != 0 {
			t.Errorf("%q is found under %v, want none", cpe, got)
		}
	}
}

// Everything after the product is the component's own, its escapes included.
func TestAnotherNameKeepsTheRestOfTheCPE(t *testing.T) {
	for _, c := range []struct{ from, want string }{
		{`cpe:2.3:a:7-zip:7zip:22.01\:x\*:beta:*:en:*:windows:x64:*`,
			`cpe:2.3:a:7-zip:7-zip:22.01\:x\*:beta:*:en:*:windows:x64:*`},
		{"cpe:/a:7-zip:7zip:22.01", "cpe:2.3:a:7-zip:7-zip:22.01:*:*:*:*:*:*:*"},
		{"cpe:/a:7-zip:7zip:22.01%3ax:beta:~~pro~windows~x64~:en",
			`cpe:2.3:a:7-zip:7-zip:22.01\:x:beta:*:en:pro:windows:x64:*`},
		{"cpe:2.3:A:7-ZIP:7Zip:22.01", "cpe:2.3:a:7-zip:7-zip:22.01:*:*:*:*:*:*:*"},
	} {
		got := cpename.Others(c.from)
		if len(got) != 1 || got[0].CPE != c.want {
			t.Errorf("%s under its other name is %+v, want %s", c.from, got, c.want)
		}
	}
}

// Two names joined to a third are not joined to one another, or one shared
// repository would chain unrelated products together.
func TestNamesAreNotJoinedThroughAThird(t *testing.T) {
	// linux:kernel and kernel:linux_kernel each stand beside
	// linux:linux_kernel, on lines of their own.
	got := namesOf("cpe:2.3:o:linux:kernel:6.6:*:*:*:*:*:*:*")
	if !slices.Contains(got, "linux:linux_kernel") {
		t.Fatalf("linux:kernel is found under %v, want linux:linux_kernel among them", got)
	}
	if slices.Contains(got, "kernel:linux_kernel") {
		t.Errorf("linux:kernel is found under kernel:linux_kernel, which only a chain joins")
	}
}

// One project moved between two names with nothing published joining them.
func TestTwoNamesNothingPublishedJoinsStandApart(t *testing.T) {
	const from = "cpe:2.3:a:samba:rsync:3.2.3:*:*:*:*:*:*:*"
	if got := namesOf(from); slices.Contains(got, "rsync:rsync") {
		t.Errorf("%s is found under %v, and nothing published joins it to rsync:rsync", from, got)
	}
}

// The part is all that tells the kernel filed as an application from the one
// filed as an operating system, so the name says it.
func TestANameDifferingInThePartAloneStatesThePart(t *testing.T) {
	got := namesOf("cpe:2.3:a:linux:linux_kernel:6.6:*:*:*:*:*:*:*")
	if !slices.Contains(got, "o:linux:linux_kernel") || slices.Contains(got, "linux:linux_kernel") {
		t.Errorf("the kernel as an application is found under %v, want o:linux:linux_kernel and never its own name", got)
	}
}

// A name reads as a vendor and a product with no escape and no line break, so a
// finding holds a list of them one a line.
func TestEveryNameReadsPlainlyAndIsSpelledAsTheListHoldsIt(t *testing.T) {
	seen := 0
	for _, name := range cpename.Published() {
		seen++
		key, ok := cpename.Key("cpe:2.3:" + name + ":1.0")
		if !ok || key != name {
			t.Errorf("the list holds %q, which a lookup spells %q", name, key)
		}
		others := cpename.Others("cpe:2.3:" + name + ":1.0")
		if len(others) == 0 {
			t.Errorf("%s is in the list and has no other name", name)
		}
		for _, other := range others {
			_, stated, _ := strings.Cut(strings.ToLower(name), ":")
			if other.Name == cpename.Unescaped(stated) {
				t.Errorf("%s is also %q, which reads as its own name", name, other.Name)
			}
			if other.Name == "" || strings.ContainsAny(other.Name, "\n\\") || !strings.Contains(other.Name, ":") {
				t.Errorf("%s is also %q, which does not read as a vendor and a product", name, other.Name)
			}
		}
	}
	if seen < 10_000 {
		t.Fatalf("read %d names, too few to be the list", seen)
	}
}
