// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package spdxlicense

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// Every name read as an identifier is held against the list as published: the
// identifier is there, spelled as the list spells it, and current.
func TestEveryNameIsACurrentIdentifierOfTheList(t *testing.T) {
	current := map[string]bool{}
	for line := range lines(published) {
		if fields := strings.Split(line, "\t"); fields[0] == "license" {
			current[fields[1]] = true
		}
	}
	examined, unsaids := 0, 0
	for line := range lines(written) {
		name, id, _ := strings.Cut(line, "\t")
		read := Read(name)
		if id == withheld {
			if read.Standard != "" {
				t.Errorf("%q is withheld and reads as %s", name, read.Standard)
			}
			continue
		}
		if version, ok := strings.CutPrefix(id, unsaid); ok {
			// Given neither identifier, and found by the version it says.
			named := Named(version)
			if !current[version+only] || !current[version+orLater] || read.Standard != "" ||
				!slices.ContainsFunc(read.Parts, named.Holds) || !strings.Contains(name, strings.TrimSuffix(version[strings.Index(version, "-")+1:], ".0")) {
				t.Errorf("%q is given as a name of %s and reads as %+v", name, version, read)
			}
			unsaids++
			continue
		}
		if !current[id] || read.Standard != id || len(read.Unlisted()) != 0 {
			t.Errorf("%q is given as %s and reads as %+v", name, id, read)
		}
		// A name saying a later version is allowed is read as nothing else,
		// and a name saying nothing of it is given no GNU license.
		later := strings.Contains(strings.ToLower(name), "or later") || strings.Contains(name, "+")
		if later != strings.HasSuffix(id, orLater) {
			t.Errorf("%q is given as %s", name, id)
		}
		if strings.HasSuffix(id, only) && !strings.HasSuffix(strings.ToLower(name), " only") {
			t.Errorf("%q says nothing of later versions and is given as %s", name, id)
		}
		examined++
	}
	if examined == 0 || unsaids == 0 || len(current) == 0 {
		t.Fatalf("%d names and %d without only or or-later were held against %d licenses", examined, unsaids, len(current))
	}
}

// Every identifier and name of the list reads as the list has it.
func TestTheListReadsAsItself(t *testing.T) {
	moved := map[string]string{}
	examined := 0
	for line := range lines(published) {
		fields := strings.Split(line, "\t")
		kind, id, name := fields[0], fields[1], fields[2]
		switch kind {
		case "license":
			for _, stated := range []string{id, strings.ToUpper(id), strings.ToLower(id)} {
				if got := Read(stated); got.Standard != id || len(got.Unlisted()) != 0 {
					t.Errorf("%s reads as %+v", stated, got)
				}
			}
			if got := Read(name).Standard; got != id && !strings.Contains(written, folded(name)+"\t"+withheld) {
				t.Errorf("%q reads as %q, and the list gives it to %s", name, got, id)
			}
		case "deprecated":
			if got := Read(id); got.Standard != id {
				moved[id] = got.Standard
			}
		case "exception":
			want := "GPL-2.0-only WITH " + id
			if got := Read("gpl-2.0-only WITH " + strings.ToLower(id)); got.Standard != want || len(got.Unlisted()) != 0 {
				t.Errorf("%s reads as %+v", want, got)
			}
		}
		examined++
	}
	if examined == 0 {
		t.Fatal("the list is empty, so this checked nothing")
	}
	// The deprecated identifiers that stand for a current one, whole: a list
	// that names another alike adds it here for somebody to read.
	want := map[string]string{"StandardML-NJ": "SMLNJ"}
	for _, version := range []string{"GPL-1.0", "GPL-2.0", "GPL-3.0", "LGPL-2.0", "LGPL-2.1", "LGPL-3.0"} {
		want[version], want[version+"+"] = version+only, version+orLater
	}
	for id, as := range want {
		if moved[id] != as {
			t.Errorf("%s reads as %q, want %s", id, moved[id], as)
		}
		delete(moved, id)
	}
	if len(moved) > 0 {
		t.Errorf("deprecated identifiers read as others: %v", moved)
	}
}

// What names no one license, or no version, is given none, and stays findable
// by its own words.
func TestANameThatSettlesNothingIsLeftAsStated(t *testing.T) {
	for _, stated := range []string{
		"GPL", "GPL v2", "GPLv2", "GPL v3", "GPLv3", "GPL-2", "GPL and additional rights",
		"GNU GPL", "GNU General Public License v2", "GNU General Public License (GPL)",
		"LGPL", "LGPLv2+", "LGPL-2+", "LGPLv3", "GNU Affero General Public License v3.0",
		"Dual BSD/GPL", "Dual MIT/GPL", "Dual MPL/GPL", "Proprietary",
		"BSD", "BSD License", "BSD-like", "BSD with attribution", "BSD3", "BSD-3", "MIT/X11", "MIT-style", "MIT*", "+MIT",
		"Apache", "Apache Software License", "Artistic", "PSF", "Python Software Foundation License",
		"public-domain", "Public Domain", "UNKNOWN", "Dual License", "custom", "EPL", "MPL",
		"LicenseRef-MIT", "LicenseRef-MIT License", "LicenseRef-GPL-2+ with Autoconf exception",
		"DocumentRef-a:LicenseRef-MIT",
		"GPL-2.0-only+", "GPL-2.0-or-later+", "GPL-2.0-only-or-later", "MIT License text", "not MIT",
		"dual license GPLv2+ and Apache v2", "MIT or later", "GPL-2.0-only or something",
		"sha256:4f7cb9db6bf6542f5417e3d674c780d3a5fd12291a54d63054fb576ee0cfae80",
		// Letters that only look like the list's.
		"МІТ", "ＭＩＴ", "M\u200bIT", "\u212aastrup",
	} {
		got := Read(stated)
		if got.Standard != "" || len(got.Parts) != 1 || got.Parts[0] != (Part{License: stated}) || got.Unlisted() != nil {
			t.Errorf("%q reads as %+v", stated, got)
		}
	}
	if got := Read("  "); got.Standard != "" || got.Parts != nil {
		t.Errorf("nothing reads as %+v", got)
	}
}

func TestAnExpressionKeepsItsOperatorsAndNamesWhatItKnows(t *testing.T) {
	for _, c := range []struct {
		stated, want string
		unlisted     []string
	}{
		{"Expat", "MIT", nil},
		{" apache  license,\tversion 2.0 ", "Apache-2.0", nil},
		{"MIT OR GPL-3.0-only", "MIT OR GPL-3.0-only", nil},
		{"(MIT OR Apache-2.0)", "MIT OR Apache-2.0", nil},
		{"mit or apache-2.0", "MIT OR Apache-2.0", nil},
		{"MPL 2.0 or EPL 1.0", "MPL-2.0 OR EPL-1.0", nil},
		{"MIT or (ISC and Zlib)", "MIT OR ISC AND Zlib", nil},
		{"(MIT OR ISC) AND Zlib", "(MIT OR ISC) AND Zlib", nil},
		{"MIT OR (ISC AND Zlib)", "MIT OR ISC AND Zlib", nil},
		{"MIT AND (ISC AND (Zlib AND curl))", "MIT AND ISC AND Zlib AND curl", nil},
		{"(MIT)AND(ISC)", "MIT AND ISC", nil},
		{"MIT AND Expat AND MIT", "MIT", nil},
		{"(MIT OR Expat) AND ISC", "MIT AND ISC", nil},
		// Operators in small letters outside parentheses, where all is listed.
		{"(mit or isc) and zlib", "(MIT OR ISC) AND Zlib", nil},
		// A name in capitals holds an operator's word, and is one name.
		{"GNU GENERAL PUBLIC LICENSE V2.0 OR LATER", "GPL-2.0-or-later", nil},
		// A deprecated identifier the list names as another, and one it does not.
		{"GPL-2.0 OR GPL-2.0+", "GPL-2.0-only OR GPL-2.0-or-later", nil},
		{"AGPL-3.0", "AGPL-3.0", nil},
		{"AGPL-3.0+", "AGPL-3.0+", nil},
		{"Apache-2.0+", "Apache-2.0+", nil},
		{"GFDL-1.3+", "GFDL-1.3+", nil},
		{"(CDDL-1.0 OR GPL-2.0-with-classpath-exception)", "CDDL-1.0 OR GPL-2.0-with-classpath-exception", nil},
		// An exception belongs to its license alone.
		{"MIT AND gpl-3.0-or-later with gcc-exception-3.1", "MIT AND GPL-3.0-or-later WITH GCC-exception-3.1", nil},
		{"(GPL-2.0+ WITH Classpath-exception-2.0) AND MIT", "GPL-2.0-or-later WITH Classpath-exception-2.0 AND MIT", nil},
		{"GPL-2.0-only WITH my exception", "GPL-2.0-only WITH my exception", []string{"GPL-2.0-only WITH my exception"}},
		// Partly on the list: the rest is as it was written.
		{"Expat AND GPL", "MIT AND GPL", []string{"GPL"}},
		{"GNU General Public License v2.0 or later AND LicenseRef-MIT License", "GPL-2.0-or-later AND LicenseRef-MIT License",
			[]string{"LicenseRef-MIT License"}},
		{"(MIT or ISC) AND custom", "(MIT OR ISC) AND custom", []string{"custom"}},
		{"MIT AND Expat (MIT/X11) AND ISC", "MIT AND Expat (MIT/X11) AND ISC", []string{"Expat (MIT/X11)"}},
		{"(MIT AND Broadcom Inc. proprietary (EULA)) OR ISC", "MIT AND Broadcom Inc. proprietary (EULA) OR ISC",
			[]string{"Broadcom Inc. proprietary (EULA)"}},
		{"MIT AND VENDOR LICENSE", "MIT AND VENDOR LICENSE", []string{"VENDOR LICENSE"}},
		{"MIT AND EULA (A OR B)", "MIT AND EULA (A OR B)", []string{"EULA (A OR B)"}},
		{"custom WITH Classpath-exception-2.0 AND MIT", "custom WITH Classpath-exception-2.0 AND MIT",
			[]string{"custom WITH Classpath-exception-2.0"}},
		{"MIT AND (ISC AND MIT)", "MIT AND ISC", nil},
		{"custom AND (MIT OR custom)", "custom AND (MIT OR custom)", []string{"custom"}},
		// A name's own "or" keeps the parentheses that say what it covers, and
		// no parentheses that say nothing.
		{"(Artistic or GPL-1+) AND MIT", "(Artistic or GPL-1+) AND MIT", []string{"Artistic or GPL-1+"}},
		{"MIT AND ((Artistic Or GPL-1+))", "MIT AND (Artistic Or GPL-1+)", []string{"Artistic Or GPL-1+"}},
		{"MIT OR (Artistic or GPL-1+)", "MIT OR Artistic or GPL-1+", []string{"Artistic or GPL-1+"}},
		{"(Artistic) AND MIT", "Artistic AND MIT", []string{"Artistic"}},
		{"(ORACLE Corporation) AND MIT", "ORACLE Corporation AND MIT", []string{"ORACLE Corporation"}},
		{"MIT AND ORACLE AND ANDROID", "MIT AND ORACLE AND ANDROID", []string{"ORACLE", "ANDROID"}},
	} {
		got := Read(c.stated)
		if got.Standard != c.want || !slices.Equal(got.Unlisted(), c.unlisted) {
			t.Errorf("%q reads as %q with %q not on the list, want %q with %q",
				c.stated, got.Standard, got.Unlisted(), c.want, c.unlisted)
		}
		// Read again, it is the same: a screen's value is what a filter takes.
		if again := Read(got.Standard); again.Standard != got.Standard {
			t.Errorf("%q reads as %q when read again", got.Standard, again.Standard)
		}
	}
}

// One that does not pair its parentheses or its operators is no expression,
// and nothing in it is taken for a license.
func TestAnExpressionThatDoesNotPairIsLeftAsStated(t *testing.T) {
	for _, stated := range []string{
		"MIT AND", "AND MIT", "OR", "MIT OR OR ISC", "MIT AND OR ISC", "(MIT", "((MIT) OR ISC", "()", "MIT AND ()",
		"(MIT) ISC", "MIT WITH", "MIT WITH AND ISC", "(MIT OR ISC) WITH GCC-exception-3.1",
		"MIT WITH GCC-exception-3.1 WITH GCC-exception-3.1",
		"MIT) OR ISC", "ISC OR MIT)", "MIT AND foo (bar AND ISC", "foo (bar OR MIT", "MIT WITH foo) AND ISC",
	} {
		if got := Read(stated); got.Standard != "" || len(got.Parts) != 1 || got.Parts[0].License != stated {
			t.Errorf("%q reads as %+v", stated, got)
		}
	}
}

// A license written to be slow or deep to read is read in time that follows
// its length, and one long enough to have been cut is not read: what is left
// of "GPL-2.0-or-later" is "GPL-2.0".
func TestAHostileLicenseIsBounded(t *testing.T) {
	fill := func(lead, with string, n int) string {
		return (lead + strings.Repeat(with, n/len(with)+1))[:n]
	}
	nested := func(n int) string { return strings.Repeat("(", n) + "MIT" + strings.Repeat(")", n) }
	for what, stated := range map[string]string{
		"parentheses opened": fill("", "(", longest), "parentheses closed": fill("MIT", ")", longest),
		"nested": nested(longest/2 - 2), "one name": fill("", "a", longest), "spaces": fill("a", " a", longest),
		"operators": fill("MIT", " AND MIT", longest), "alternatives": fill("(MIT", " OR (a", longest),
		"small operators": fill("a", " or a", longest), "names apart": fill("a", "(b)", longest),
		"plus signs": fill("MIT", "+", longest), "exceptions": fill("MIT", " WITH MIT", longest),
	} {
		at := time.Now()
		for range 20 {
			Read(stated)
		}
		if took := time.Since(at); took > 2*time.Second {
			t.Errorf("%s: read 20 times in %s", what, took)
		}
	}
	if got := Read(nested(deepest)).Standard; got != "MIT" {
		t.Errorf("nested %d deep, MIT reads as %q", deepest, got)
	}
	if got := Read(nested(deepest + 1)).Standard; got != "" {
		t.Errorf("nested %d deep, MIT reads as %q", deepest+1, got)
	}
	for _, c := range []struct {
		at   int
		want bool
	}{{longest, true}, {longest + 1, false}} {
		// Beyond ASCII, so a character is not a byte.
		stated := strings.Repeat("é", c.at-len(" AND GPL-2.0")) + " AND GPL-2.0"
		if got := Read(stated); (got.Standard != "") != c.want {
			t.Errorf("a license of %d characters has a standard name: %t", c.at, got.Standard != "")
		}
	}
}

// A license is found inside an expression by its name, and a GNU version named
// without more is every statement of that version and no other.
func TestALicenseIsFoundInsideAnExpression(t *testing.T) {
	for _, c := range []struct {
		asked      string
		found, not []string
	}{
		{"GPL-3.0", []string{"GPL-3.0-only", "GPL-3.0", "GPL-3.0+", "MIT OR GPL-3.0-only", "Foo AND GPLv3+",
			"GPL-3.0-or-later WITH GCC-exception-3.1", "GPL-3.0-with-GCC-exception",
			"GPLv3", "MIT AND GNU General Public License v3", "GPL-3 WITH foo"},
			[]string{"GPL-2.0-or-later", "LGPL-3.0-only", "AGPL-3.0-only", "GPL", "GPLv2", "LGPLv3", "GPL-3.0-foo"}},
		{"GPLv3", []string{"GPLv3", "GPL v3", "GPL-3.0-only", "GPL-3.0-or-later"}, []string{"GPLv2", "GPL"}},
		// A kernel module's words are not a statement of their version.
		{"GPL-2.0", []string{"GPLv2", "GPL-2.0-only"}, []string{"GPL v2", "GPL", "Dual BSD/GPL", "GPLv3"}},
		{"LGPL-2.0", []string{"LGPL-2.0-only"}, []string{"LGPLv2", "LGPL-2", "LGPL-2.1-only"}},
		{"GFDL-1.3", []string{"GFDL-1.3-only", "GFDL-1.3-no-invariants-or-later", "GFDL-1.3-invariants-only"},
			[]string{"GFDL-1.2-only", "GFDL-1.2-invariants-only"}},
		{"GPL-2.0 WITH Classpath-exception-2.0", []string{"GPL-2.0 WITH Classpath-exception-2.0",
			"GPL-2.0-or-later WITH Classpath-exception-2.0", "MIT OR GPL-2.0+ WITH classpath-exception-2.0", "GPLv2 WITH Classpath-exception-2.0"},
			[]string{"GPL-2.0-only", "GPL-2.0-or-later WITH GCC-exception-2.0", "GPL-3.0-only WITH Classpath-exception-2.0"}},
		{"GPL-2.0-only WITH Classpath-exception-2.0", []string{"GPL-2.0 WITH Classpath-exception-2.0"},
			[]string{"GPL-2.0-or-later WITH Classpath-exception-2.0"}},
		{" ", nil, []string{"MIT", "custom"}},
		{"gpl-3.0-only", []string{"GPL-3.0", "MIT OR GPL-3.0-only"}, []string{"GPL-3.0-or-later", "GPL-3.0-with-GCC-exception"}},
		{"GPL-3.0+", []string{"GPL-3.0-or-later"}, []string{"GPL-3.0-only"}},
		{"AGPL-3.0", []string{"AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0+"}, []string{"AGPL-1.0"}},
		{"Expat", []string{"MIT", "The MIT License AND ISC"}, []string{"MIT-0", "MIT/X11", "LicenseRef-MIT"}},
		{"Apache 2.0", []string{"Apache-2.0", "Apache-2.0+", "Apache-2.0 WITH LLVM-exception"}, []string{"Apache-1.1", "Apache"}},
		{"Apache-2.0 WITH LLVM-exception", []string{"MIT AND apache-2.0 WITH llvm-exception"}, []string{"Apache-2.0"}},
		{"gpl", []string{"GPL", "MIT AND GPL"}, []string{"GPL v2", "GPL-2.0-only", "LGPL"}},
		{"GPL v2", []string{"GPL v2"}, []string{"GPL-2.0-only", "GPL"}},
		{"MIT OR ISC", nil, []string{"MIT", "ISC", "MIT OR ISC"}},
	} {
		naming := Named(c.asked)
		for _, stated := range c.found {
			if !slices.ContainsFunc(Read(stated).Parts, naming.Holds) {
				t.Errorf("%s is not found in %q", c.asked, stated)
			}
		}
		for _, stated := range c.not {
			if slices.ContainsFunc(Read(stated).Parts, naming.Holds) {
				t.Errorf("%s is found in %q", c.asked, stated)
			}
		}
	}
}

// A file that names no license of the list, or names one twice, is refused
// rather than read around.
func TestAFileThatCannotBeReadIsRefused(t *testing.T) {
	const good = "license\tMIT\tMIT License\ndeprecated\tOld\tOld License\nexception\tX\tX exception\n"
	const gnu = good + "license\tG-1.0-only\tG 1 only\nlicense\tG-1.0-or-later\tG 1 or later\nlicense\tL-1.0-only\tL 1 only\n"
	for list, names := range map[string]string{good: "# said\nExpat\tMIT\n", gnu: "GPLv1\t?G-1.0\n"} {
		if _, err := parse(list, names); err != nil {
			t.Fatalf("a good pair is refused: %v", err)
		}
	}
	for what, c := range map[string][2]string{
		"a line of the list without a name":    {good + "license\tISC\n", ""},
		"a kind there is not":                  {good + "text\tISC\tISC License\n", ""},
		"two licenses of one name":             {good + "license\tISC\tMIT License\n", ""},
		"no exception":                         {"license\tMIT\tMIT License\n", ""},
		"a name without an identifier":         {good, "Expat\n"},
		"an identifier there is not":           {good, "Expat\tMTI\n"},
		"an identifier misspelled":             {good, "Expat\tmit\n"},
		"a deprecated identifier":              {good, "Older\tOld\n"},
		"a name read already":                  {good, "mit license\tMIT\n"},
		"a name given twice":                   {good, "Expat\tMIT\nexpat\tMIT\n"},
		"a withheld name there is not":         {good, "Expat\t-\n"},
		"a version there is not":               {gnu, "GPLv9\t?G-9.0\n"},
		"a version with no later one":          {gnu, "LGPLv1\t?L-1.0\n"},
		"a version's name that is a license's": {gnu, "mit license\t?G-1.0\n"},
		"a version's name given twice":         {gnu, "GPLv1\t?G-1.0\ngplv1\t?G-1.0\n"},
		"a version's name given a license":     {gnu, "GPLv1\t?G-1.0\nGPLv1\tMIT\n"},
	} {
		if _, err := parse(c[0], c[1]); err == nil {
			t.Errorf("%s is read", what)
		}
	}
}
