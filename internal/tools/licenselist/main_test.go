// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"strings"
	"testing"
)

// documents is the two documents, with so many licenses and exceptions.
func documents(at string, licenses, exceptions int) (string, string) {
	var listed, excepted []string
	for i := range licenses {
		listed = append(listed, fmt.Sprintf(`{"licenseId":"L-%d","name":"License  %d","isDeprecatedLicenseId":%t}`, i, i, i == 1))
	}
	for i := range exceptions {
		excepted = append(excepted, fmt.Sprintf(`{"licenseExceptionId":"E-%d","name":"Exception %d"}`, i, i))
	}
	return `{"licenseListVersion":"` + at + `","licenses":[` + strings.Join(listed, ",") + `]}`,
		`{"licenseListVersion":"` + at + `","exceptions":[` + strings.Join(excepted, ",") + `]}`
}

func TestTheListIsWrittenWithEachIdentifiersKind(t *testing.T) {
	licenses, exceptions := documents(version, fewestLicenses, fewestExceptions)
	got, err := render([]byte(licenses), []byte(exceptions))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\nlicense\tL-0\tLicense 0\n", "\ndeprecated\tL-1\tLicense 1\n", "\nexception\tE-0\tException 0\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("the list does not hold %q", want)
		}
	}
}

func TestADocumentThatIsNotTheListIsRefused(t *testing.T) {
	for what, c := range map[string]struct {
		at                   string
		licenses, exceptions int
	}{
		"another version":    {"3.0.0", fewestLicenses, fewestExceptions},
		"too few licenses":   {version, fewestLicenses - 1, fewestExceptions},
		"too few exceptions": {version, fewestLicenses, fewestExceptions - 1},
	} {
		licenses, exceptions := documents(c.at, c.licenses, c.exceptions)
		if _, err := render([]byte(licenses), []byte(exceptions)); err == nil {
			t.Errorf("%s was written", what)
		}
	}
	licenses, exceptions := documents(version, fewestLicenses, fewestExceptions)
	if _, err := render([]byte(strings.Replace(licenses, `"L-0"`, `"L 0"`, 1)), []byte(exceptions)); err == nil {
		t.Error("an identifier with a space in it was written")
	}
}
