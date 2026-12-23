// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package spdxlicense

import (
	"iter"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// longest is the most characters read. A longer statement is one that may
	// have been cut, and a cut one can end in the middle of a name.
	longest = 4095
	// deepest is how far parentheses are followed. No license nests as far.
	deepest = 64
)

// Part is one license a statement names.
type Part struct {
	// License is its identifier on the list, or its name as it was stated.
	License string
	// Exception is what a WITH adds to it, the same way. Empty without one.
	Exception string
	// Listed is whether both are on the list.
	Listed bool
}

// Name is the license with its exception.
func (p Part) Name() string {
	if p.Exception == "" {
		return p.License
	}
	return p.License + " WITH " + p.Exception
}

// Keys is what the license is found by, each with the name it stands for: its
// own, and its own with the exception where it has one.
func (p Part) Keys() iter.Seq2[string, string] {
	return func(yield func(key, name string) bool) {
		if yield(folded(p.License), p.License) && p.Exception != "" {
			yield(folded(p.Name()), p.Name())
		}
	}
}

// Reading is a stated license read against the list.
type Reading struct {
	// Standard is the statement with each license the list knows named by its
	// identifier and any other as it was stated. Empty where the list knows
	// none of them.
	Standard string
	// Parts is the licenses named, each once, in the order stated. One that
	// is no expression is a single part, as it was stated.
	Parts []Part
}

// Unlisted is the parts of a standard name the list does not know, as stated.
// Without a standard name there is nothing for them to be parts of.
func (r Reading) Unlisted() []string {
	if r.Standard == "" {
		return nil
	}
	var out []string
	for _, part := range r.Parts {
		if !part.Listed {
			out = append(out, part.Name())
		}
	}
	return out
}

// Read reads a stated license.
//
// A statement naming one license whole is that license, whatever words are in
// it. Any other is read as an SPDX expression. Its operators are the capital
// ones, because "or" in small letters stands in many a name: "GNU General
// Public License v2.0 or later". SPDX allows them small, so they are read
// that way where every license between them is then on the list.
func Read(stated string) Reading {
	k := list()
	stated = strings.TrimSpace(stated)
	if stated == "" {
		return Reading{}
	}
	asStated := Reading{Parts: []Part{{License: stated}}}
	if utf8.RuneCountInString(stated) > longest {
		return asStated
	}
	if id, ok := k.identify(stated); ok {
		return Reading{Standard: id, Parts: []Part{{License: id, Listed: true}}}
	}
	if tree, ok := k.parse(stated, true); ok && tree.whole() {
		return tree.reading()
	}
	tree, ok := k.parse(stated, false)
	if !ok {
		return asStated
	}
	return tree.reading()
}

// tree is an expression: one license, or several joined by one operator.
type tree struct {
	part  Part
	known bool // the license of part is on the list, whatever its exception
	// grouped is whether the license stood in parentheses and holds an "or" of
	// its producer's, which reads as an operator without them.
	grouped bool
	joined  string
	under   []*tree
}

// each is every license of the expression, in the order stated.
func (t *tree) each(visit func(*tree)) {
	if t.joined == "" {
		visit(t)
	}
	for _, one := range t.under {
		one.each(visit)
	}
}

// whole is whether every license is on the list.
func (t *tree) whole() bool {
	all := true
	t.each(func(one *tree) { all = all && one.part.Listed })
	return all
}

func (t *tree) reading() Reading {
	var out Reading
	seen, known := map[Part]bool{}, false
	t.each(func(one *tree) {
		known = known || one.known
		if !seen[one.part] {
			seen[one.part] = true
			out.Parts = append(out.Parts, one.part)
		}
	})
	if known {
		var b strings.Builder
		t.write(&b, "")
		out.Standard = b.String()
	}
	return out
}

// write writes the expression under an operator, in the parentheses it needs
// there and no others.
func (t *tree) write(b *strings.Builder, above string) {
	if t.joined == "" {
		if t.grouped && above == "AND" {
			b.WriteString("(" + t.part.Name() + ")")
			return
		}
		b.WriteString(t.part.Name())
		return
	}
	apart := above == "AND" && t.joined == "OR"
	if apart {
		b.WriteByte('(')
	}
	for i, one := range t.under {
		if i > 0 {
			b.WriteString(" " + t.joined + " ")
		}
		one.write(b, t.joined)
	}
	if apart {
		b.WriteByte(')')
	}
}

// join is several expressions under one operator. One already joined by it is
// opened out, and a license named again is dropped: neither changes what an
// AND or an OR says, and a producer listing "Expat" beside "MIT" names one
// license.
func join(operator string, under []*tree) *tree {
	var out []*tree
	seen := map[Part]bool{}
	add := func(one *tree) {
		if one.joined == "" {
			if seen[one.part] {
				return
			}
			seen[one.part] = true
		}
		out = append(out, one)
	}
	for _, one := range under {
		if one.joined == operator {
			for _, inner := range one.under {
				add(inner)
			}
			continue
		}
		add(one)
	}
	if len(out) == 1 {
		return out[0]
	}
	return &tree{joined: operator, under: out}
}

// parse reads an expression, and fails on one whose parentheses or operators
// do not pair:
//
//	or   = and { "OR" and }
//	and  = one { "AND" one }
//	one  = "(" or ")" | name [ "WITH" name ]
func (k *known) parse(stated string, small bool) (*tree, bool) {
	p := &parser{known: k, text: stated, small: small}
	read, ok := p.either(0)
	p.space()
	return read, ok && p.at == len(p.text)
}

type parser struct {
	known *known
	text  string
	at    int
	// small is whether an operator is one in small letters as well.
	small bool
}

func (p *parser) space() {
	for p.at < len(p.text) {
		r, size := utf8.DecodeRuneInString(p.text[p.at:])
		if !unicode.IsSpace(r) {
			return
		}
		p.at += size
	}
}

// operator is the operator standing here, or nothing. It is a word of its own,
// ending at a space or a parenthesis.
func (p *parser) operator() string {
	for _, one := range []string{"AND", "OR", "WITH"} {
		rest, ok := strings.CutPrefix(p.text[p.at:], one)
		if !ok && p.small {
			rest, ok = strings.CutPrefix(p.text[p.at:], strings.ToLower(one))
		}
		if !ok {
			continue
		}
		if next, _ := utf8.DecodeRuneInString(rest); rest == "" || next == '(' || next == ')' || unicode.IsSpace(next) {
			return one
		}
	}
	return ""
}

// took passes over an operator where it stands here.
func (p *parser) took(operator string) bool {
	p.space()
	if p.operator() != operator {
		return false
	}
	p.at += len(operator)
	return true
}

func (p *parser) either(depth int) (*tree, bool) { return p.joining("OR", p.all, depth) }
func (p *parser) all(depth int) (*tree, bool)    { return p.joining("AND", p.one, depth) }

func (p *parser) joining(operator string, next func(int) (*tree, bool), depth int) (*tree, bool) {
	var under []*tree
	for {
		one, ok := next(depth)
		if !ok {
			return nil, false
		}
		under = append(under, one)
		if !p.took(operator) {
			return join(operator, under), true
		}
	}
}

func (p *parser) one(depth int) (*tree, bool) {
	p.space()
	if strings.HasPrefix(p.text[p.at:], "(") {
		if depth == deepest {
			return nil, false
		}
		p.at++
		read, ok := p.either(depth + 1)
		if p.space(); !ok || !strings.HasPrefix(p.text[p.at:], ")") {
			return nil, false
		}
		p.at++
		read.grouped = read.joined == "" && !read.part.Listed &&
			slices.Contains(strings.Fields(folded(read.part.Name())), "or")
		return read, true
	}
	name := p.name(depth)
	if name == "" {
		return nil, false
	}
	id, known := p.known.identify(name)
	if !known {
		id = name
		if !p.small {
			// A producer's own expression among others keeps its small
			// operators, and is read as it would be alone.
			if inner, ok := p.known.parse(name, true); ok && inner.whole() {
				return inner, true
			}
		}
	}
	read := &tree{part: Part{License: id, Listed: known}, known: known}
	if !p.took("WITH") {
		return read, true
	}
	p.space()
	exception := p.name(depth)
	if exception == "" {
		return nil, false
	}
	listed, ok := p.known.exceptions[folded(exception)]
	if ok {
		exception = listed
	}
	read.part.Exception, read.part.Listed = exception, known && ok
	return read, true
}

// name is the words up to the next operator, or to the parenthesis closing a
// group. A parenthesis opened inside a name closes inside it: "Expat
// (MIT/X11)" is one name. One that does not pair leaves no name.
func (p *parser) name(depth int) string {
	from, inside := p.at, 0
	word := true // a word begins here
	for p.at < len(p.text) {
		if word && inside == 0 && p.operator() != "" {
			break
		}
		r, size := utf8.DecodeRuneInString(p.text[p.at:])
		switch {
		case r == '(':
			inside++
		case r == ')' && inside > 0:
			inside--
		case r == ')' && depth > 0:
			return strings.TrimSpace(p.text[from:p.at])
		case r == ')':
			return ""
		}
		word = unicode.IsSpace(r) || r == ')'
		p.at += size
	}
	if inside > 0 {
		return ""
	}
	return strings.TrimSpace(p.text[from:p.at])
}

// Naming is the licenses somebody asks for, found inside what an inventory
// states: each name they go by, as Keys gives it.
type Naming map[string]bool

// Named reads the names somebody asks for.
//
// A version named without saying "only" or "or later" is every statement of
// that version: GPL-3.0 is GPL-3.0-only, GPL-3.0-or-later, GPL-3.0+, the
// identifiers that say more of it, such as an exception, and the names that
// say neither, such as GPLv3. With an exception beside it, it is each of those
// with that exception. One named with either is itself. Any other name is the
// license the list says it is, and a name the list does not know is that name
// as somebody stated it.
func Named(asked ...string) Naming {
	k := list()
	names := Naming{}
	for _, one := range asked {
		name := folded(one)
		if name == "" {
			continue
		}
		bare, exception, excepted := strings.Cut(name, " with ")
		if version := k.version(bare); version != nil {
			for _, each := range version {
				if excepted {
					each += " with " + exception
				}
				names[each] = true
			}
			continue
		}
		if read := Read(one); len(read.Parts) == 1 {
			name = folded(read.Parts[0].Name())
		}
		names[name] = true
		if _, listed := k.licenses[name]; listed && !versioned(name) {
			names[name+"+"] = true
		}
	}
	return names
}

// version is every name of the version of a GNU license that a name says
// without "only" or "or later", or nothing where it says no such version.
func (k *known) version(name string) []string {
	if as, ok := k.either[name]; ok {
		name = as
	}
	if !k.gnu(name) {
		return nil
	}
	out := []string{name, name + "+"}
	for id := range k.licenses {
		if strings.HasPrefix(id, name+"-") {
			out = append(out, id)
		}
	}
	for stated, as := range k.either {
		if as == name {
			out = append(out, stated)
		}
	}
	return out
}

// Holds is whether a license stated is one of those asked for, whatever
// exception it is stated with.
func (n Naming) Holds(part Part) bool {
	for key := range part.Keys() {
		if n[key] {
			return true
		}
	}
	return false
}
