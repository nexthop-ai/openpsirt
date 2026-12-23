// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// Package spdxlicense reads the license an inventory states against the SPDX
// License List: which of the licenses it names are on the list, and by which
// identifier.
//
// A name is read as an identifier only where the list itself, or a name
// somebody publishes for that one license and version, says so. Nothing is
// worked out from what a name resembles.
package spdxlicense

import (
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"sync"
)

var (
	//go:embed list.txt
	published string
	//go:embed names.txt
	written string
)

// known is the list and the names, each looked up as folded leaves it.
type known struct {
	// licenses and exceptions are the identifiers as the list spells them. A
	// deprecated one is here as itself.
	licenses, exceptions map[string]string
	// names is an identifier for each name that is one, a deprecated
	// identifier the list gives another's name among them.
	names map[string]string
	// either is the version, as GPL-3.0, for each name that says one and
	// neither "only" nor "or later". Such a name is no identifier, and is found
	// by its version.
	either map[string]string
}

var list = sync.OnceValue(func() *known {
	read, err := parse(published, written)
	if err != nil {
		// Both files are compiled in and read whole by this package's tests.
		panic(err)
	}
	return read
})

// withheld marks a name the list gives that is used for other licenses.
const withheld = "-"

// unsaid stands before the version a name says without "only" or "or later".
const unsaid = "?"

// parse reads the two files.
//
// A deprecated identifier stands for a current one only where the list gives
// both one name, as GPL-2.0 and GPL-2.0-only are both "GNU General Public
// License v2.0 only". Any other is left as it is: AGPL-3.0 is named "v3.0",
// and which of -only and -or-later was meant is not said.
func parse(published, written string) (*known, error) {
	k := &known{licenses: map[string]string{}, exceptions: map[string]string{}, names: map[string]string{},
		either: map[string]string{}}
	deprecated := map[string]string{}
	for line := range lines(published) {
		kind, rest, _ := strings.Cut(line, "\t")
		id, name, ok := strings.Cut(rest, "\t")
		if !ok || id == "" || name == "" {
			return nil, fmt.Errorf("a line of the list cannot be read: %q", line)
		}
		switch kind {
		case "license":
			if _, twice := k.names[folded(name)]; twice {
				return nil, fmt.Errorf("two licenses are named %q", name)
			}
			k.licenses[folded(id)], k.names[folded(name)] = id, id
		case "deprecated":
			k.licenses[folded(id)] = id
			deprecated[folded(id)] = folded(name)
		case "exception":
			k.exceptions[folded(id)] = id
		default:
			return nil, fmt.Errorf("a line of the list is of no known kind: %q", line)
		}
	}
	if len(k.licenses) == 0 || len(k.exceptions) == 0 {
		return nil, errors.New("the list holds no license or no exception")
	}
	for id, name := range deprecated {
		if current, ok := k.names[name]; ok {
			k.names[id] = current
		}
	}
	for line := range lines(written) {
		name, id, ok := strings.Cut(line, "\t")
		name = folded(name)
		if !ok || name == "" {
			return nil, fmt.Errorf("a line of the names cannot be read: %q", line)
		}
		if id == withheld {
			if _, ok := k.names[name]; !ok {
				return nil, fmt.Errorf("%q is withheld and the list does not give it", name)
			}
			delete(k.names, name)
			continue
		}
		if version, ok := strings.CutPrefix(id, unsaid); ok {
			_, named := k.identified(name)
			if _, twice := k.either[name]; named || twice || !k.gnu(folded(version)) {
				return nil, fmt.Errorf("%q cannot be a name of %q, said without only or or-later", name, version)
			}
			k.either[name] = folded(version)
			continue
		}
		if _, old := deprecated[folded(id)]; old || k.licenses[folded(id)] != id {
			return nil, fmt.Errorf("%q is read as %q, which is no current license of the list", name, id)
		}
		_, either := k.either[name]
		if as, ok := k.identified(name); ok || either {
			return nil, fmt.Errorf("%q is read as %s already", name, as)
		}
		k.names[name] = id
	}
	return k, nil
}

// lines is each line of a file that says something.
func lines(file string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for line := range strings.Lines(file) {
			line = strings.TrimRight(line, "\r\n")
			if line != "" && !strings.HasPrefix(line, "#") && !yield(line) {
				return
			}
		}
	}
}

// folded is a name as it is looked up: ASCII capitals lowered, and one space
// where any stand. SPDX matches an identifier without regard to capitals. A
// letter outside ASCII is itself, so one that only looks like another's is
// not taken for it.
func folded(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, strings.Join(strings.Fields(name), " "))
}

// identified is the identifier a folded name is, where it is one.
func (k *known) identified(name string) (string, bool) {
	if id, ok := k.names[name]; ok {
		return id, true
	}
	id, ok := k.licenses[name]
	return id, ok
}

// identify is the identifier one license is stated by, where it is on the
// list. An identifier with a plus sign is that version or any later one, which
// says nothing of an identifier that already says which.
func (k *known) identify(name string) (string, bool) {
	name = folded(name)
	if id, ok := k.identified(name); ok {
		return id, true
	}
	base, plus := strings.CutSuffix(name, "+")
	if id, ok := k.licenses[base]; ok && plus && !versioned(base) {
		return id + "+", true
	}
	return "", false
}

const (
	only    = "-only"
	orLater = "-or-later"
)

// gnu is whether a folded name is a version the list has as -only and as
// -or-later.
func (k *known) gnu(name string) bool {
	_, exact := k.licenses[name+only]
	_, later := k.licenses[name+orLater]
	return exact && later
}

func versioned(id string) bool {
	return strings.HasSuffix(id, only) || strings.HasSuffix(id, orLater)
}
