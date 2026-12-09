// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// Command scannerschema reports a scanner whose database is of a schema the
// distribution records are not read from.
//
// It reads what `grype version -o json` prints on standard input. A scanner
// moved to another schema keeps its database in another directory, and every
// scan asking a distribution's record then fails; read from the image the
// packaging check builds, the pull request moving the scanner is the one that
// fails.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/nexthop-ai/openpsirt/internal/distrorecord"
)

func main() {
	if err := check(os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// check reports a version statement naming no schema, or one other than the
// schema read.
func check(r io.Reader) error {
	var version struct {
		Version           string `json:"version"`
		SupportedDBSchema *int   `json:"supportedDbSchema"`
	}
	if err := json.NewDecoder(r).Decode(&version); err != nil {
		return fmt.Errorf("the scanner's version statement could not be read: %w", err)
	}
	switch {
	case version.SupportedDBSchema == nil:
		return fmt.Errorf("the scanner's version statement names no database schema")
	case *version.SupportedDBSchema != distrorecord.Schema:
		return fmt.Errorf("grype %s keeps a database of schema %d, and distribution records are read from schema %d",
			version.Version, *version.SupportedDBSchema, distrorecord.Schema)
	}
	return nil
}
