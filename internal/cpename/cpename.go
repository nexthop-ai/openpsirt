// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// Package cpename holds the names the National Vulnerability Database files
// one product under, and answers a component's CPE with the CPEs of its other
// names (REQ-93).
//
// The names are read from what is published and compiled in, so matching under
// them needs no request and no setting. names.txt is written by
// internal/tools/cpenames.
package cpename

import (
	_ "embed"
	"net/url"
	"slices"
	"strings"
	"sync"
)

//go:embed names.txt
var published string

// Other is one other name of a product: the name as a finding states it, a
// vendor and a product, and the component's CPE under it.
//
// Part is the CPE's part. Two others may differ in it alone, and one may differ
// from the component's own CPE in it alone: a matcher reads the part, so an
// application is not matched by what is filed under the operating system of the
// same name. That last one states its part in front of the name, as
// `o:linux:linux_kernel`, or it would read as the component's own.
type Other struct {
	Part string
	Name string
	CPE  string
}

// joined is every name's other names, by name, read from the published list
// the first time one is asked for.
var joined = sync.OnceValue(func() map[string][]string { return read(published) })

// read joins every two names one line holds. A name on several lines is
// joined to the names of each, and those are not joined to one another: a
// chain through a third name says nothing about the two at its ends.
func read(list string) map[string][]string {
	out := map[string][]string{}
	for line := range strings.Lines(list) {
		if strings.HasPrefix(line, "#") {
			continue
		}
		together := strings.Fields(line)
		for _, one := range together {
			for _, other := range together {
				if one != other && !slices.Contains(out[one], other) {
					out[one] = append(out[one], other)
				}
			}
		}
	}
	for _, others := range out {
		slices.Sort(others)
	}
	return out
}

// Count is how many other names Others gives a CPE, without writing them.
func Count(cpe string) int {
	fields, ok := fieldsOf(cpe)
	if !ok {
		return 0
	}
	return len(othersOf(fields))
}

// Others is the CPE under each other name of the product it names, keeping the
// version and everything after it. Empty where the CPE cannot be read, names
// any vendor or product, or has no other name.
func Others(cpe string) []Other {
	fields, ok := fieldsOf(cpe)
	if !ok {
		return nil
	}
	others := othersOf(fields)
	out := make([]Other, 0, len(others))
	for _, name := range others {
		renamed := slices.Clone(fields)
		copy(renamed, split(name))
		stated := nameOf(renamed)
		if stated == nameOf(fields) {
			stated = renamed[0] + ":" + stated
		}
		out = append(out, Other{Part: renamed[0], Name: stated, CPE: "cpe:2.3:" + strings.Join(renamed, ":")})
	}
	return out
}

// anyPart is the part of a CPE that names none, which is how OpenEmbedded
// writes every one of its own. The scanner matches it under each part.
const anyPart = "*"

// othersOf is the other names of the product a CPE's fields name, as the list
// spells them, in order. A CPE naming no part has the names of its product
// under each, and its own vendor and product under a part is none of them: it
// is matched there already.
func othersOf(fields []string) []string {
	if fields[0] != anyPart {
		return joined()[key(fields)]
	}
	_, own, _ := strings.Cut(key(fields), ":")
	var out []string
	for _, part := range []string{"a", "h", "o"} {
		for _, other := range joined()[part+":"+own] {
			if _, name, _ := strings.Cut(other, ":"); name != own {
				out = append(out, other)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// nameOf is the vendor and product a CPE's fields name, as a person reads it.
func nameOf(fields []string) string {
	return strings.ToLower(Unescaped(fields[1]) + ":" + Unescaped(fields[2]))
}

// width is how many fields a formatted CPE has after its prefix.
const width = 11

// fieldsOf is a CPE's fields in the formatted form, whichever form it is
// written in, or false where it names no one vendor and product. Its part may
// be any.
func fieldsOf(cpe string) ([]string, bool) {
	cpe = strings.TrimSpace(cpe)
	var fields []string
	switch {
	case strings.HasPrefix(cpe, "cpe:2.3:"):
		fields = split(strings.TrimPrefix(cpe, "cpe:2.3:"))
	case strings.HasPrefix(cpe, "cpe:/"):
		fields = fromURI(strings.TrimPrefix(cpe, "cpe:/"))
	default:
		return nil, false
	}
	if len(fields) < 4 || len(fields) > width {
		return nil, false
	}
	for len(fields) < width {
		fields = append(fields, "*")
	}
	if fields[0] == "" || fields[0] == "-" {
		return nil, false
	}
	for _, named := range fields[1:3] {
		if named == "" || named == "*" || named == "-" {
			return nil, false
		}
	}
	return fields, true
}

// fromURI is the fields of a CPE in the older form. Its edition may pack the
// four fields the formatted form added, separated by tildes.
func fromURI(cpe string) []string {
	var fields []string
	for i, field := range strings.Split(cpe, ":") {
		if i == 5 && strings.HasPrefix(field, "~") {
			packed := strings.Split(strings.TrimPrefix(field, "~"), "~")
			for len(packed) < 5 {
				packed = append(packed, "")
			}
			fields = append(fields, formatted(packed[0]))
			for _, one := range packed[1:5] {
				fields = append(fields, formatted(one))
			}
			continue
		}
		if i == 6 && len(fields) == 10 {
			// The language sits between the edition and what it packed.
			fields = slices.Insert(fields, 6, formatted(field))
			continue
		}
		fields = append(fields, formatted(field))
	}
	if len(fields) == 10 {
		fields = slices.Insert(fields, 6, "*")
	}
	return fields
}

// formatted is one field of the older form as the formatted form writes it.
func formatted(field string) string {
	if decoded, err := url.PathUnescape(field); err == nil {
		field = decoded
	}
	switch field {
	case "":
		return "*"
	case "-":
		return "-"
	}
	return Escaped(field)
}

// key is the part, vendor and product of a CPE in the one spelling the list
// is written in.
func key(fields []string) string {
	return strings.ToLower(fields[0] + ":" + Escaped(Unescaped(fields[1])) + ":" + Escaped(Unescaped(fields[2])))
}

// Key is the name a formatted CPE states, as the list spells it, or false
// where it names no one product.
func Key(cpe string) (string, bool) {
	fields, ok := fieldsOf(cpe)
	if !ok || fields[0] == anyPart {
		return "", false
	}
	return key(fields), true
}

// split splits a formatted CPE on the colons no backslash escapes, keeping the
// escapes.
func split(cpe string) []string {
	var fields []string
	start := 0
	for i := 0; i < len(cpe); i++ {
		switch cpe[i] {
		case '\\':
			i++
		case ':':
			fields = append(fields, cpe[start:i])
			start = i + 1
		}
	}
	return append(fields, cpe[start:])
}

// Unescaped is a field with its escapes dropped.
func Unescaped(field string) string {
	var out strings.Builder
	for i := 0; i < len(field); i++ {
		if field[i] == '\\' && i+1 < len(field) {
			i++
		}
		out.WriteByte(field[i])
	}
	return out.String()
}

// Escaped is a field with everything but letters, digits, underscores,
// hyphens, periods and bytes past ASCII escaped, as the database writes one.
func Escaped(field string) string {
	var out strings.Builder
	for i := 0; i < len(field); i++ {
		c := field[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '_', c == '-', c == '.', c >= 0x80:
		default:
			out.WriteByte('\\')
		}
		out.WriteByte(c)
	}
	return out.String()
}
