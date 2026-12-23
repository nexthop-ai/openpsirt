// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// Command licenselist writes the identifiers and names of the SPDX License
// List, which the license an inventory states is read against.
//
// One release is read, at the commit named here, so a run writes what the
// last one wrote until somebody moves it. The program itself never asks: the
// list is compiled in.
//
//	make license-list
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	// version and commit are the release read. Move both together.
	version = "3.29.0"
	commit  = "31ba1a50e5397e00a304dbadc76531740e89ee48"

	source  = "https://raw.githubusercontent.com/spdx/license-list-data/" + commit + "/json/"
	written = "internal/spdxlicense/list.txt"
	// longest bounds each document. The licenses are a third of a megabyte.
	longest = 16 << 20
	// fewestLicenses and fewestExceptions are fewer than any release since
	// 2020 lists. Fewer is a document that is not the list.
	fewestLicenses, fewestExceptions = 400, 40
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "licenselist:", err)
		os.Exit(1)
	}
}

func run() error {
	client := &http.Client{Timeout: time.Minute}
	licenses, err := fetched(client, source+"licenses.json")
	if err != nil {
		return err
	}
	exceptions, err := fetched(client, source+"exceptions.json")
	if err != nil {
		return err
	}
	list, err := render(licenses, exceptions)
	if err != nil {
		return err
	}
	if err := os.WriteFile(written, []byte(list), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", written, err)
	}
	fmt.Printf("the SPDX License List %s written to %s\n", version, written)
	return nil
}

func fetched(client *http.Client, address string) ([]byte, error) {
	resp, err := client.Get(address)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", address, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", address, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, longest+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", address, err)
	}
	if len(body) > longest {
		return nil, fmt.Errorf("%s is longer than %d bytes", address, longest)
	}
	return body, nil
}

const head = `# Written by internal/tools/licenselist; make license-list rewrites it.
#
# The identifiers and names of the SPDX License List, version %s, taken from
# https://github.com/spdx/license-list-data at commit
# %s. Its texts are not here.
#
# Each line is a kind, an identifier and the name the list gives it, a tab
# between them. A deprecated identifier is one the list keeps and no longer
# recommends.
#
# The list is the SPDX Workgroup's, under Community-Spec-1.0 and, for older
# portions, CC-BY-3.0; NOTICE records it.
`

// render is the file for the two documents the list is published as.
func render(licenses, exceptions []byte) (string, error) {
	var listed struct {
		Version  string `json:"licenseListVersion"`
		Licenses []struct {
			ID         string `json:"licenseId"`
			Name       string `json:"name"`
			Deprecated bool   `json:"isDeprecatedLicenseId"`
		} `json:"licenses"`
	}
	if err := json.Unmarshal(licenses, &listed); err != nil {
		return "", fmt.Errorf("the licenses do not parse: %w", err)
	}
	var excepted struct {
		Version    string `json:"licenseListVersion"`
		Exceptions []struct {
			ID   string `json:"licenseExceptionId"`
			Name string `json:"name"`
		} `json:"exceptions"`
	}
	if err := json.Unmarshal(exceptions, &excepted); err != nil {
		return "", fmt.Errorf("the exceptions do not parse: %w", err)
	}
	if listed.Version != version || excepted.Version != version {
		return "", fmt.Errorf("the licenses are version %q and the exceptions %q, and %s was asked for",
			listed.Version, excepted.Version, version)
	}
	if len(listed.Licenses) < fewestLicenses || len(excepted.Exceptions) < fewestExceptions {
		return "", fmt.Errorf("read %d licenses and %d exceptions, too few to be the list",
			len(listed.Licenses), len(excepted.Exceptions))
	}
	var lines []string
	add := func(kind, id, name string) error {
		name = strings.Join(strings.Fields(name), " ")
		if id == "" || name == "" || strings.ContainsAny(id, " \t\r\n()") {
			return errors.New("an identifier or a name cannot be read: " + id + ": " + name)
		}
		lines = append(lines, kind+"\t"+id+"\t"+name)
		return nil
	}
	for _, one := range listed.Licenses {
		kind := "license"
		if one.Deprecated {
			kind = "deprecated"
		}
		if err := add(kind, one.ID, one.Name); err != nil {
			return "", err
		}
	}
	for _, one := range excepted.Exceptions {
		if err := add("exception", one.ID, one.Name); err != nil {
			return "", err
		}
	}
	slices.Sort(lines)
	return fmt.Sprintf(head, version, commit) + strings.Join(lines, "\n") + "\n", nil
}
