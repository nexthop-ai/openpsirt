// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// Package graph stores the dependency graph a scan describes, and the
// components in it.
//
// The graph is held as nodes and edges with validity intervals, not as one set
// of rows per scan. A nightly rebuild changes very little, so recording only
// what changed keeps stored volume tracking change rather than tracking scans
// — which is the difference between a table that grows with real events and
// one that grows with the calendar.
package graph

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/bound"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
	"github.com/nexthop-ai/openpsirt/internal/sourcelink"
)

// Component is a package at a version, shared across every product that ships
// it.
type Component struct {
	bun.BaseModel `bun:"table:component,alias:c"`

	ID int64 `bun:"id,pk,autoincrement"`
	// Identity is derived from the component's own content, never from an
	// identifier the scan file supplied. Nothing guarantees those are stable
	// between builds or consistent between producers, and an identity that
	// moves would reset every triage decision attached to it.
	Identity string `bun:"identity,notnull"`
	Purl     string `bun:"purl"`
	// CPE is the other identifier scheme in circulation. It is not part of
	// identity — that is derived from the package identifier where there is
	// one, and a second basis would move the identity of everything carrying
	// both — but it is what the national vulnerability database keys on, so a
	// scanner given it matches things a package identifier alone misses.
	CPE     string `bun:"cpe"`
	Name    string `bun:"name,notnull"`
	Version string `bun:"version,notnull"`
	// NameFolded and UpstreamFolded are the two names lowered once, on the
	// way in, so that matching one is an equality test rather than
	// something an engine is asked to fold. The four do not fold alike
	// outside ASCII, so asking them to made whether an assignment rule swept a
	// component — or a VEX statement reached it — depend on which engine
	// was running. It also leaves the comparison able to use an index,
	// which wrapping the column in a function did not.
	NameFolded     string `bun:"name_folded"`
	UpstreamFolded string `bun:"upstream_folded"`
	// IdentifyingFolded is the identifying name folded, where the name holds
	// the component's own version, and empty where it holds none, which reads
	// as NameFolded. Stored so a count across versions folds in a statement:
	// worked out per row, the release chart read 1.3 s where it had read
	// 0.33 s (design-docs/analytics-measurements.md § Counts by identifying name).
	IdentifyingFolded string `bun:"identifying_folded,nullzero"`
	// FoldKey groups the binary packages one source package was built at one
	// version into the thing a person acts on. It groups; it does not
	// identify — Identity above is what a finding, a decision and a node hang
	// off, and none of them moves when this does.
	FoldKey string `bun:"fold_key,notnull"`
	// UpstreamName and UpstreamVersion carry what a patched fork was forked
	// from. A shipped build often carries a version string of its own, and the
	// vulnerability identity lives on the upstream one — so dropping this
	// makes findings unexplainable, and it is what expiry compares.
	UpstreamName    string    `bun:"upstream_name"`
	UpstreamVersion string    `bun:"upstream_version"`
	FirstSeenAt     time.Time `bun:"first_seen_at,notnull"`
	// LatestVersion is what the ecosystem's own index says is newest, and
	// when it shipped . Null where nothing has asked, where asking is
	// turned off, and where the index has never heard of the component — a
	// private module and a vendored fork both look like that, and none of
	// the three is a fault.
	//
	// LatestCheckedAt is when we last asked, whatever came back, so that
	// "we asked and there is nothing" is distinguishable from "we have not
	// asked".
	//
	// Null for ever on a component of an ecosystem there is no index for,
	// which is the second of those and is true: those are not selected to be
	// asked about at all.
	LatestVersion    *string    `bun:"latest_version"`
	LatestReleasedAt *time.Time `bun:"latest_released_at"`
	LatestCheckedAt  *time.Time `bun:"latest_checked_at"`
	// Summary is one line saying what the package is, for somebody reading a
	// dependency of a dependency they have never heard of. ProjectURL is where
	// the index says it is developed, which is better than an address worked
	// out from the name because the publisher stated it.
	//
	// Both are absent for plenty of components and that is not a fault: one
	// index serves no summary at all, and no index is asked about a
	// distribution package. A screen shows what there is.
	Summary    string `bun:"summary"`
	ProjectURL string `bun:"project_url"`
	// Supplier is who the scan said supplied it. From the inventory rather
	// than from an index, and often absent: a producer states it for some of
	// what it describes and not the rest.
	Supplier string `bun:"supplier"`
	// License is the license the inventory declares for it, as the producer
	// wrote it. From the inventory, filled in the way Supplier is, and absent
	// wherever a producer states none.
	License string `bun:"license"`
	// Description is what the inventory says the component is, as one line
	// cut to bound.MostLine characters. From the inventory, filled in the way
	// Supplier is. A screen shows it where no index gave a Summary, which is
	// every package an index is not asked about.
	Description string `bun:"description"`
}

// Described is a component as a scan describes it, before it has been matched
// to a row.
type Described struct {
	Purl            string
	CPE             string
	Name            string
	Version         string
	UpstreamName    string
	UpstreamVersion string
	// Supplier is who a producer says supplied the component — a
	// distribution, a vendor, a project. Not part of identity: two producers
	// describing one component name it differently or not at all, and an
	// identity that moved with it would reset every decision attached.
	Supplier string
	// License is the license a producer declares for the component: an SPDX
	// expression where the format carries one, and the names a producer
	// listed, joined as a conjunction, where it lists several. Not part of
	// identity, for the reason Supplier is not.
	License string
	// Description is what a producer says the component is, in its own
	// words: one line, cut to bound.MostLine characters. Not part of
	// identity, for the reason Supplier is not.
	Description string
	// Container is whether the format describes the component as a container
	// image: a CycloneDX component of type container, or an SPDX package
	// whose primary purpose is a container. Read only where the component
	// carries no package identifier, because an identifier says what a
	// package is (IsImage).
	Container bool
	// Repository is the version-control address the producer states the
	// component is built from. Not part of identity, and held on the build's
	// node rather than the shared row: one build's statement of where its
	// copy came from is not another's.
	Repository string
	// AptRepository and AptSuite are the apt repository the producer states a
	// Debian package was installed from: its base address, and the suite and
	// component as `suite/component`, with the architecture after a space
	// where it was stated. Read only on a `deb` package. Not part
	// of identity, and held on the build's node for the reason Repository is:
	// they are data about where one build's copy came from.
	AptRepository string
	AptSuite      string
}

// Identity returns the content-derived key for a described component.
//
// The package identifier is used when there is one, because it already
// encodes ecosystem, name and version unambiguously. Where a producer emits
// none — and some do not — name and version stand in. Hashing keeps the key a
// fixed width whatever the identifier's length, which some engines need for an
// index and all of them benefit from.
//
// The identifier is reduced to the parts that say what a package *is* before
// it is hashed. A real inventory spells one package several ways, and taking
// the identifier verbatim makes each spelling a component of its own.
//
// The two bases are hashed apart, each marked with which it is, and a name is
// prefixed with its length. A producer's JSON can spell any byte, a null
// included, so no separator is one a name never holds. Hashed alike, a
// component named "pkg:npm/lodash" at "4.17.22" with no identifier is the same
// component as the real one, and whichever arrives first decides for every
// product whether it carries an identifier a scanner can match; and "a@b" at
// "c" is "a" at "b@c".
func (d Described) Identity() string {
	basis := canonicalPurl(d.Purl)
	if basis == "" {
		name := strings.TrimSpace(d.Name)
		basis = "name\x00" + strconv.Itoa(len(name)) + "\x00" + name + strings.TrimSpace(d.Version)
	} else {
		basis = "purl\x00" + basis
		// An identifier stating no version names the package and not one
		// version of it, so the version stated beside it is kept, or every
		// version of the package is one component.
		if _, stated := PackageOf(d.Purl); stated == "" {
			if version := strings.TrimSpace(d.Version); version != "" {
				basis += "\x00version\x00" + strconv.Itoa(len(version)) + "\x00" + version
			}
		}
	}
	sum := sha256.Sum256([]byte(basis))
	return hex.EncodeToString(sum[:])
}

// canonicalPurl reduces a package identifier to what identifies the package.
//
// Three reductions, each for something a real inventory does.
//
// Qualifiers are dropped. They qualify rather than identify — an
// architecture, a distribution, the source package a binary came from — and a
// build that merges two sources emits one package with them and the same
// package without. Measured on a public switch operating-system image: 8,373
// identifiers spelling 7,857 packages, and every one of the 516 collisions was
// the same name at the same version. None merged a different package.
//
// Architecture is the one that looks like it belongs and does not. What a
// product is built as is already a dimension of the model — a variant — so
// putting it in a component's identity states it twice, and the same package
// then reads as two in a report that has already separated them by variant. In
// this image the two spellings even disagree about it: one source called a
// package "all" and the other "amd64".
//
// Escapes are decoded. The same version arrives as `2.3.2-2%2Bb1` and
// `2.3.2-2+b1` from the two sources, which byte comparison calls two packages.
// Each segment is decoded on its own, and a slash or percent sign it decodes
// to is escaped again, so `pkg:npm/a%2Fb`, one package named "a/b", stays
// apart from `pkg:npm/a/b`, the package "b" in the namespace "a".
//
// The type is lowercased, which the specification requires and which
// nothing else here relies on. Slashes after the scheme are dropped, as the
// specification has a parser do: `pkg://deb/debian/curl` is
// `pkg:deb/debian/curl`.
func canonicalPurl(purl string) string {
	purl = strings.TrimSpace(purl)
	if purl == "" {
		return ""
	}

	// Cut before decoding. A name or version may legitimately contain an
	// escaped separator, and decoding first would turn it into one.
	if i := strings.IndexAny(purl, "?#"); i >= 0 {
		purl = purl[:i]
	}

	scheme, rest, found := strings.Cut(purl, ":")
	if !found {
		return decodedPath(purl)
	}
	if strings.EqualFold(scheme, "pkg") {
		rest = strings.TrimLeft(rest, "/")
	}
	// The type is the first segment after the scheme, not the scheme itself,
	// and it is the part the specification calls case-insensitive.
	kind, path, split := strings.Cut(rest, "/")
	if !split {
		return strings.ToLower(scheme) + ":" + decodedPath(rest)
	}
	return strings.ToLower(scheme) + ":" + strings.ToLower(kind) + "/" + decodedPath(path)
}

// decodedPath is a path of segments, each decoded, with a separator or escape
// character a segment decodes to escaped again.
func decodedPath(path string) string {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		segment = strings.ReplaceAll(decoded(segment), "%", "%25")
		segments[i] = strings.ReplaceAll(segment, "/", "%2F")
	}
	return strings.Join(segments, "/")
}

// StoredPurl is a package identifier as a row holds it: trimmed, with the
// slashes after the scheme dropped, and with any credential, query and
// fragment taken out of a qualifier's address. A qualifier such as `vcs_url` or
// `download_url` names an address, a build pipeline can write it with a token
// in its user, its query or its fragment, and the identifier reaches every reader of the
// component.
func StoredPurl(purl string) string {
	purl = strings.TrimSpace(purl)
	if scheme, rest, found := strings.Cut(purl, ":"); found && strings.EqualFold(scheme, "pkg") {
		purl = scheme + ":" + strings.TrimLeft(rest, "/")
	}
	body, qualifiers, found := strings.Cut(purl, "?")
	if !found {
		return purl
	}
	qualifiers, subpath, hasSubpath := strings.Cut(qualifiers, "#")
	if hasSubpath && strings.Contains(subpath, "@") {
		// A subpath holding an "@" is the rest of an address whose password
		// holds a fragment mark, so it is read as part of that address.
		qualifiers, subpath, hasSubpath = qualifiers+"#"+subpath, "", false
	}
	pairs := strings.Split(qualifiers, "&")
	kept := make([]string, 0, len(pairs))
	// How many pairs the walk read through, so that a walk stopping early,
	// after which the subpath may be the rest of an address it did not keep,
	// is told apart.
	walked := 0
	for _, pair := range pairs {
		key, value, found := strings.Cut(pair, "=")
		if !found || !qualifierKey(key) {
			// No qualifier the specification allows: the rest of a value
			// holding a raw "&", such as a password or a path, so that value
			// and every pair after it go.
			if len(kept) > 0 {
				kept = kept[:len(kept)-1]
			}
			break
		}
		decoded, err := url.PathUnescape(value)
		if err != nil {
			// An escape that does not decode hides where an address and its
			// credential end. Neither the pair nor any after it is kept: a
			// credential holding a raw "&" goes on into the pairs after it.
			break
		}
		// An address escaped twice is read as it would be decoded again, or
		// a reader decoding it once more finds the credential.
		if again, err := url.PathUnescape(decoded); err == nil {
			decoded = again
		}
		if !sourcelink.Schemed(decoded) {
			// An address written without a scheme loses a password before
			// its host and anything from its query on.
			bare, readable := sourcelink.WithoutPassword(decoded)
			if !readable {
				// Where its credential ends cannot be told; it and the pairs
				// after it, which may hold the rest, are not kept.
				break
			}
			if at := strings.IndexAny(bare, "?#"); at >= 0 {
				bare = bare[:at]
			}
			if bare != decoded {
				pair = key + "=" + qualifierEscaped(bare)
			}
			kept = append(kept, pair)
			if queryUnescaped(value) {
				break
			}
			walked++
			continue
		}
		parsed, err := url.Parse(decoded)
		if err != nil {
			// Where its credential ends cannot be told; it and the pairs
			// after it, which may hold the rest, are not kept.
			break
		}
		// A user with no password on an ssh address names the account the
		// host serves, such as git; any other user may be a token.
		_, password := parsed.User.Password()
		user := parsed.User != nil && (password || !strings.Contains(strings.ToLower(parsed.Scheme), "ssh"))
		queried := parsed.RawQuery != "" || parsed.ForceQuery
		if !user && !queried && parsed.Fragment == "" {
			kept = append(kept, pair)
		} else {
			if user {
				parsed.User = nil
			}
			parsed.RawQuery, parsed.ForceQuery = "", false
			parsed.Fragment, parsed.RawFragment = "", ""
			kept = append(kept, key+"="+qualifierEscaped(parsed.String()))
		}
		if queryUnescaped(value) {
			// An address whose query is written in part unescaped carries
			// the pairs after it as that query, so they are not kept.
			break
		}
		walked++
	}
	purl = body
	if len(kept) > 0 {
		purl += "?" + strings.Join(kept, "&")
	}
	// A subpath after a walk that stopped may be the rest of an address it
	// dropped, and one holding a value or a user, escaped or not, is the
	// fragment of an address written unescaped. Neither is kept.
	if hasSubpath && walked == len(pairs) && plainSubpath(subpath) {
		purl += "#" + subpath
	}
	return purl
}

// plainSubpath is whether a subpath decodes, and holds no equals sign, "@"
// or question mark once decoded: a path within the package and nothing of an
// address.
func plainSubpath(subpath string) bool {
	decoded, err := url.PathUnescape(subpath)
	return err == nil && !strings.ContainsAny(decoded, "=@?")
}

// qualifierKey is whether a qualifier's key is one the purl specification
// allows: ASCII letters, digits, ".", "-" and "_", not starting with a digit.
func qualifierKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', c == '.', c == '-', c == '_':
		case '0' <= c && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// queryUnescaped says whether a qualifier's value holds an address whose query
// is written in part unescaped: a question mark written as it is, or an
// escaped one followed by an equals sign written as it is. An equals sign in
// the address's path is no query.
func queryUnescaped(value string) bool {
	if strings.Contains(value, "?") {
		return true
	}
	at := strings.Index(strings.ToLower(value), "%3f")
	return at >= 0 && strings.Contains(value[at:], "=")
}

// qualifierEscaped percent-encodes a qualifier's value, leaving the
// characters an address is read by.
func qualifierEscaped(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9',
			strings.IndexByte("-._~:/@", c) >= 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// PackageOf splits a package identifier into the package it names and the
// version it names, each reduced the way identity reduces them: qualifiers and
// subpath dropped, escapes decoded, the scheme and type lowercased.
//
// A claim and an inventory spell one package differently — `2.3.2-2+b1`
// against `2.3.2-2%2Bb1`, `@babel` against `%40babel` — and a comparison of
// what each wrote says two packages where identity says one.
//
// The version follows the last "@" that has something before it other than a
// slash. A scoped name in some ecosystems begins with one
// ("pkg:npm/@babel/core"), and splitting there names a version of
// "babel/core".
func PackageOf(purl string) (base, version string) {
	base = strings.TrimSpace(purl)
	if cut := strings.IndexAny(base, "?#"); cut >= 0 {
		base = base[:cut]
	}
	if at := strings.LastIndex(base, "@"); at > 0 && base[at-1] != '/' {
		base, version = base[:at], decoded(base[at+1:])
	}
	return canonicalPurl(base), version
}

// UpstreamFromPurl reads what a package identifier says it was built from.
//
// Producers state this two ways and mean the same thing. The format has a
// place for it — a pedigree naming what a component descends from — and
// several producers instead hang it off the identifier as a qualifier, which
// is where a distribution's source package ends up. Measured on a public
// switch operating-system image: 30 components state it the first way and 537
// the second, 16 of them both, out of 551 that say anything. Reading only the
// first captures a twentieth of it.
//
// It matters more than its size suggests. A shipped package usually carries a
// version of its own while the vulnerability lives on what it was built from ,
// so this is what a finding is explained by and what expiry compares. It is
// also the name a build's own suppressions use, because a patch is written
// against a source tree rather than against the binaries cut from it.
//
// The qualifier comes as a bare name or as name and version, and both occur —
// 459 and 76 in that image. A bare name is not a lesser answer: for a binary
// cut from a differently named source package it is the whole of what is
// knowable, and it is the half that matching a claim needs.
func UpstreamFromPurl(purl string) (name, version string) {
	_, qs, found := strings.Cut(strings.TrimSpace(purl), "?")
	if !found || qs == "" {
		return "", ""
	}
	// The subpath, if any, follows the qualifiers and is not one of them.
	qs, _, _ = strings.Cut(qs, "#")

	for _, pair := range strings.Split(qs, "&") {
		key, value, found := strings.Cut(pair, "=")
		if !found || !strings.EqualFold(key, "upstream") {
			continue
		}
		stated := decoded(value)
		// A version, where one is stated. Cut from the right: a name may
		// contain no "@", but a version can, and the separator is the last.
		if at := strings.LastIndex(stated, "@"); at > 0 {
			return stated[:at], stated[at+1:]
		}
		return stated, ""
	}
	return "", ""
}

// decoded resolves percent-escapes, leaving the text alone where they are
// malformed — a producer's identifier is not ours to reject over spelling.
//
// A control character an escape decodes to is dropped, as it is from every
// name and version a scan file states.
func decoded(s string) string {
	unescaped, err := url.PathUnescape(s)
	if err != nil {
		return s
	}
	return Printable(unescaped)
}

// Printable drops the control characters from s and keeps everything else
// byte for byte, a malformed sequence included.
//
// A name or a version is joined with others wherever it is part of a key, and
// a control character inside it can stand in for the separator: two different
// pairs then join to one key. No real name or version carries one.
func Printable(s string) string {
	at := strings.IndexFunc(s, unicode.IsControl)
	if at < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	b.WriteString(s[:at])
	for rest := s[at:]; rest != ""; {
		r, size := utf8.DecodeRuneInString(rest)
		if (r == utf8.RuneError && size == 1) || !unicode.IsControl(r) {
			b.WriteString(rest[:size])
		}
		rest = rest[size:]
	}
	return b.String()
}

// AsRoot returns how the product itself is stored: its name, and nothing that
// moves.
//
// The version is dropped deliberately. It changes on every build, and identity
// is derived from what a component is — so keeping it would give the product a
// new identity every night, close the node standing for it, and close and
// reopen every edge hanging off it. A build in which nothing changed would
// write thousands of rows, which is the one thing the interval shape exists to
// prevent.
//
// The build this belongs to is not lost by dropping it. That is what the scan
// record holds: when it was built, what it hashed to, and who sent it.
func (d Described) AsRoot() Described { return Described{Name: d.Name} }

// Valid reports whether a described component can be stored.
//
// A name is the whole requirement. A version is not: the format only requires
// a type and a name, so a component without one is ordinary output rather than
// a broken file, and refusing it would throw away every other component in the
// document alongside it.
//
// A component with no version costs matching — nothing can say whether
// a vulnerability applies to a version nobody stated. It still ships, so it is
// better held and visible than dropped.
func (d Described) Valid() error {
	if strings.TrimSpace(d.Name) == "" {
		return refusal.Errorf("component has no name")
	}
	return nil
}

// Components reads and writes the shared component catalog.
type Components struct {
	db  bun.IDB
	now func() time.Time
}

// NewComponents returns a catalog over db.
func NewComponents(db bun.IDB) *Components {
	return &Components{db: db, now: func() time.Time { return time.Now().UTC() }}
}

// trimmed is the description with surrounding space taken off every text a
// row stores, as identity already reads the name and version.
//
// Stored with it, a version compares differently by engine: MySQL and MariaDB
// ignore trailing spaces in an equality, PostgreSQL and SQLite do not, and the
// application compares bytes. A decision is keyed on the trimmed version, and
// untrimmed, a component stated at "1.0 " matches it on two engines of four.
func (d Described) trimmed() Described {
	for _, field := range []*string{&d.CPE, &d.Name, &d.Version, &d.UpstreamName,
		&d.UpstreamVersion, &d.Supplier, &d.License} {
		*field = strings.TrimSpace(*field)
	}
	d.Purl = StoredPurl(d.Purl)
	return d
}

// Intern returns the identifiers for these components, inserting any that are
// new.
//
// Deduplication is the point. The same library at the same version is one row
// however many products ship it; without that, a component shared across a
// portfolio is stored once per variant per scan and the table grows with the
// catalog rather than with reality.
func (c *Components) Intern(ctx context.Context, described []Described) (map[string]int64, error) {
	byIdentity := make(map[string]Described, len(described))
	for _, d := range described {
		if err := d.Valid(); err != nil {
			return nil, err
		}
		d = d.trimmed()
		d.Supplier = bound.HeadRunes(d.Supplier, statedWidth)
		d.License = bound.HeadRunes(d.License, statedWidth)
		d.Description = bound.Line(d.Description)
		byIdentity[d.Identity()] = d
	}
	if len(byIdentity) == 0 {
		return map[string]int64{}, nil
	}

	identities := make([]string, 0, len(byIdentity))
	for identity := range byIdentity {
		identities = append(identities, identity)
	}

	known, err := c.byIdentities(ctx, identities)
	if err != nil {
		return nil, err
	}

	var missing []Component
	now := c.now().Truncate(time.Microsecond)
	for identity, d := range byIdentity {
		if _, have := known[identity]; have {
			continue
		}
		missing = append(missing, Component{
			Identity: identity, Purl: d.Purl, CPE: d.CPE, Name: d.Name, Version: d.Version,
			NameFolded:        Folded(d.Name),
			IdentifyingFolded: StoredIdentifying(d.Name, d.Version, d.Purl),
			UpstreamName:      d.UpstreamName, UpstreamVersion: d.UpstreamVersion,
			UpstreamFolded: Folded(d.UpstreamName),
			FoldKey:        d.FoldKey(),
			Supplier:       d.Supplier,
			License:        d.License,
			Description:    d.Description,
			FirstSeenAt:    now,
		})
	}
	// Anything a later report knows and an earlier one did not. A component
	// row is content-addressed and not edited, but a column nobody has filled
	// in is not an edit: a producer stating a supplier where the producer that
	// wrote the row stated none is the merge rule every other field here
	// follows, and filling it in overwrites nothing.
	if err := c.fillBlank(ctx, "supplier", "who supplied", byIdentity, known,
		func(d Described) string { return d.Supplier }); err != nil {
		return nil, err
	}
	if err := c.fillBlank(ctx, "license", "the license of", byIdentity, known,
		func(d Described) string { return d.License }); err != nil {
		return nil, err
	}
	if err := c.fillBlank(ctx, "description", "what the inventory says of", byIdentity, known,
		func(d Described) string { return d.Description }); err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		// Two writers describing the same component are agreeing. The
		// read above is inside the caller's transaction, which satisfies the
		// rule about reading outside one — but it says nothing about another
		// transaction, against another build, finding the same component
		// absent at the same moment. A unique violation is not a retryable
		// failure, so a loser failing on it fails the whole scan apply, for a
		// component that is present. Two replicas reading two scans at once is
		// the shipped arrangement, and a portfolio first meeting a shared
		// dependency is when it happens, so the insert keeps what is there.
		//
		// A component row is content-addressed, so leaving somebody else's
		// alone loses nothing its identity depends on. What this description
		// states about matching it is held on the build's node.
		if err := database.InBatchesKeeping(ctx, c.db, missing); err != nil {
			return nil, fmt.Errorf("record %d new components: %w", len(missing), err)
		}
		// Read back rather than taken from the rows. A row another writer
		// wrote carries their identifier, and a row this statement skipped
		// carries none at all.
		written := make([]string, 0, len(missing))
		for _, added := range missing {
			written = append(written, added.Identity)
		}
		found, err := c.byIdentities(ctx, written)
		if err != nil {
			return nil, err
		}
		for identity, id := range found {
			known[identity] = id
		}
		if len(found) != len(written) {
			return nil, fmt.Errorf("recorded %d new components and %d came back",
				len(written), len(found))
		}
		// Every name each goes by. A component another writer recorded has
		// its names recorded by that writer as well, and keeping theirs loses
		// nothing: the names are the row's.
		var names []ComponentName
		for _, added := range missing {
			for _, name := range namesOf(added) {
				names = append(names, ComponentName{ComponentID: found[added.Identity], NameFolded: name})
			}
		}
		if err := database.InBatchesKeeping(ctx, c.db, names); err != nil {
			return nil, fmt.Errorf("record the names %d new components go by: %w", len(missing), err)
		}
	}
	return known, nil
}

// byIdentities looks up components in batches.
//
// Batched because a scan can describe tens of thousands of components, and one
// query with that many bound parameters exceeds what some engines accept.
func (c *Components) byIdentities(ctx context.Context, identities []string) (map[string]int64, error) {
	const batch = database.BatchSize
	found := make(map[string]int64, len(identities))

	for start := 0; start < len(identities); start += batch {
		end := min(start+batch, len(identities))

		var rows []Component
		err := c.db.NewSelect().Model(&rows).
			Column("id", "identity").
			Where(`"identity" IN (?)`, bun.List(identities[start:end])).
			Scan(ctx)
		if err != nil {
			return nil, fmt.Errorf("look up components: %w", err)
		}
		for _, row := range rows {
			found[row.Identity] = row.ID
		}
	}
	return found, nil
}

// FillFrom takes into a description anything it does not state and another
// description of the same component does.
//
// Nothing already stated is overwritten. Two producers describing one package
// differently is not something this can adjudicate, and the first answer is
// the one everything downstream has already been given — so the later one
// fills gaps and nothing else.
func (d *Described) FillFrom(other Described) {
	d.Purl = withQualifiersFrom(d.Purl, other.Purl)
	if d.CPE == "" {
		d.CPE = other.CPE
	}
	if d.Version == "" {
		d.Version = other.Version
	}
	if d.License == "" {
		d.License = other.License
	}
	if d.Description == "" {
		d.Description = other.Description
	}
	if d.Repository == "" {
		d.Repository = other.Repository
	}
	if d.AptRepository == "" {
		d.AptRepository, d.AptSuite = other.AptRepository, other.AptSuite
	}
	d.Container = d.Container || other.Container
	if d.UpstreamName == "" {
		d.UpstreamName, d.UpstreamVersion = other.UpstreamName, other.UpstreamVersion
	} else if d.UpstreamVersion == "" && d.UpstreamName == other.UpstreamName {
		d.UpstreamVersion = other.UpstreamVersion
	}
}

// withQualifiersFrom returns purl carrying every qualifier other states and
// purl does not.
//
// Identity drops qualifiers, so two descriptions of one component can differ in
// them, and they are what a scanner selects advisories with: a distribution's
// package matches that distribution's advisories only through `distro`, and a
// binary matches its source package's only through `upstream`. A qualifier purl
// already states is kept as written, whatever other says about it. The added
// ones follow the existing ones in the order other wrote them, and a subpath
// stays last.
func withQualifiersFrom(purl, other string) string {
	if strings.TrimSpace(purl) == "" {
		return purl
	}
	offered, _, _ := strings.Cut(other, "#")
	_, offered, found := strings.Cut(offered, "?")
	if !found || offered == "" {
		return purl
	}

	body, subpath, hasSubpath := strings.Cut(purl, "#")
	head, stated, _ := strings.Cut(body, "?")
	have := map[string]bool{}
	var pairs []string
	for _, pair := range strings.Split(stated, "&") {
		if pair == "" {
			continue
		}
		key, _, _ := strings.Cut(pair, "=")
		have[strings.ToLower(key)] = true
		pairs = append(pairs, pair)
	}
	added := false
	for _, pair := range strings.Split(offered, "&") {
		key, value, found := strings.Cut(pair, "=")
		if !found || key == "" || value == "" || have[strings.ToLower(key)] {
			continue
		}
		have[strings.ToLower(key)] = true
		pairs = append(pairs, pair)
		added = true
	}
	if !added {
		return purl
	}
	filled := head + "?" + strings.Join(pairs, "&")
	if hasSubpath {
		filled += "#" + subpath
	}
	return filled
}

// Parts is what a package identifier says about a package, split into the
// pieces a reader needs to find it again: which kind of package it is, who
// publishes it, what it is called, at which version, and — for a distribution
// package — which release of that distribution it was built for.
//
// Separate from the identity reductions above, which exist to make one package
// compare equal to itself. This keeps what those deliberately throw away: a
// distribution qualifier says nothing about what a package *is*, and is
// exactly what somebody needs to look the package up.
type Parts struct {
	Type      string
	Namespace string
	Name      string
	Version   string
	// Distro is the distribution release the package was built for, as the
	// identifier spells it — "alpine-3.24.1", "debian-12". Absent for
	// everything that is not a distribution's package, and absent from plenty
	// that is: it is a qualifier, and a producer need not state it.
	//
	// Where the identifier states the distribution as a name and a version
	// instead — `os_name=debian&os_version=13`, which is how Docker Scout and
	// BuildKit write it — the two are joined into the same spelling.
	Distro string
	// DistroStated is whether the identifier carries the `distro` qualifier
	// itself, rather than a distribution put together from the other two.
	DistroStated bool
}

// PartsOfPurl splits a package identifier into what it says.
//
// Everything is returned decoded and the type lowercased, which is what the
// specification says the type is. A malformed identifier yields whatever could
// be read rather than an error: this feeds somewhere to look a package up, and
// half an answer there costs a reader nothing.
func PartsOfPurl(purl string) Parts {
	purl = strings.TrimSpace(purl)
	if purl == "" {
		return Parts{}
	}
	// The subpath follows the qualifiers and is neither.
	purl, _, _ = strings.Cut(purl, "#")
	body, qualifiers, _ := strings.Cut(purl, "?")

	var parts Parts
	var osName, osVersion string
	for _, pair := range strings.Split(qualifiers, "&") {
		key, value, found := strings.Cut(pair, "=")
		switch {
		case !found:
		case strings.EqualFold(key, "distro"):
			parts.Distro, parts.DistroStated = decoded(value), true
		case strings.EqualFold(key, "os_name"):
			osName = decoded(value)
		case strings.EqualFold(key, "os_version"):
			osVersion = decoded(value)
		}
	}
	if !parts.DistroStated && osName != "" && osVersion != "" {
		parts.Distro = strings.ToLower(osName) + "-" + osVersion
	}

	// The scheme is fixed by the specification and is compared without regard
	// to capitals, which is what the specification says of it — and what the
	// canonical form beside this does. Matched against two spellings, `Pkg:`
	// takes a real identity from one and an empty fold basis from the other,
	// and the same component is two things depending on which asked.
	scheme, rest, found := strings.Cut(body, ":")
	if !found || !strings.EqualFold(scheme, "pkg") {
		return Parts{}
	}
	// Cut the version from the right: a name contains no "@" and a version
	// can. An "@" straight after a slash begins a scoped name
	// ("pkg:npm/@babel/core") and is not a version.
	path := rest
	if at := strings.LastIndex(rest, "@"); at > 0 && rest[at-1] != '/' {
		path, parts.Version = rest[:at], decoded(rest[at+1:])
	}

	segments := strings.Split(strings.Trim(path, "/"), "/")
	if len(segments) < 2 {
		return Parts{}
	}
	parts.Type = strings.ToLower(decoded(segments[0]))
	parts.Name = decoded(segments[len(segments)-1])
	if len(segments) > 2 {
		namespace := make([]string, 0, len(segments)-2)
		for _, segment := range segments[1 : len(segments)-1] {
			namespace = append(namespace, decoded(segment))
		}
		parts.Namespace = strings.Join(namespace, "/")
	}
	return parts
}

// FoldKey is the key the binary packages of one source package share.
//
// The grouping it makes. A distribution cuts many binary packages from one
// source package and they move together: curl, libcurl4t64 and libcurl3t64 are
// one bump, and treating them as three is three acts that can disagree with
// each other. The key is what makes them one row, one decision and one
// upgrade.
//
// Four parts, because the source package name alone is not enough. Measured
// on a public switch operating-system image: keyed on the name alone, 47 groups
// fold and six of them hold binaries that disagree about which issues they
// carry and which version fixes them. Keyed on all four, 41 groups fold and
// every one has an identical issue set and an identical fix version.
//
// The six the name alone got wrong are all collisions it cannot see:
//
//   - linux — an image at source version 6.12.41-1 with 5,088 issues beside
//     the perf and header packages at 6.12.107-1 with 607 and none. One source,
//     two versions in one build, one of them already carrying the fix.
//   - protobuf — four Debian binaries at 3.21.12-11 and three PyPI packages of
//     the same name at 4.21.12, 5.29.6 and 7.35.1.
//   - busybox — Debian's at 1:1.37.0-6+b8 and Alpine's three at 1.37.0-r31.
//   - setuptools, lxml, requests — the Debian python3- package and the PyPI
//     package of the same name, at different versions.
//
// So the key carries the package type, the distribution release, the source
// package and the version it was built at. The type separates two ecosystems
// that use one word; the distribution separates two distributions that do; the
// version separates one source shipped twice.
//
// It groups, and it does not identify. A component's identity stays derived
// from its own content, a finding stays keyed on its occurrence, and a decision
// stays keyed on that occurrence and expires on its own version — so when a producer
// starts stating a source package for something it did not, the grouping moves
// and no record does. That is the whole reason this can be recomputed and
// folding at ingest cannot.
//
// Hashed rather than spelled out. A readable composite would have to be
// bounded to carry an index, and two keys agreeing to that bound would merge
// two source packages into one row — which under one decision for the whole
// fold writes occurrences across both. A name is not a candidate either: the
// protobuf and busybox rows above are two packages with one name.
func (d Described) FoldKey() string {
	parts := PartsOfPurl(d.Purl)
	name, version := d.Source()
	basis := strings.Join([]string{
		Folded(parts.Type),
		Folded(parts.Distro),
		Folded(name),
		Folded(version),
	}, "\x00")
	sum := sha256.Sum256([]byte(basis))
	return hex.EncodeToString(sum[:])
}

// Source is the package a component was built from, and the version it was
// built at: what the producer stated, or the component's own where it stated
// nothing.
//
// The fallback is not a guess. A component that names no source package is its
// own source as far as anything here can tell, and the alternative — leaving it
// out of every grouping — hides the majority: coverage is producer-supplied and
// thin, at 564 of 786 Debian packages, 10 of 18 Alpine, 2 of 188 PyPI and none
// at all of 1,684 Go modules and 3,880 generic components.
func (d Described) Source() (name, version string) {
	// The two fall back independently, which is the rule the version a
	// decision expires on already applies: one fold and one expiry
	// disagreeing about which version a component is at is the shape worth
	// not having.
	name, version = d.UpstreamName, d.UpstreamVersion
	if strings.TrimSpace(name) == "" {
		name = d.Name
	}
	if strings.TrimSpace(version) == "" {
		version = d.Version
	}
	return name, version
}

// PackageFolded is the name a package identifier gives its package, folded,
// and empty where the identifier is not a package identifier.
func PackageFolded(purl string) string {
	return Folded(PartsOfPurl(purl).Name)
}

// ComponentName is one name a component goes by, folded: its own, and the
// name its package identifier gives where that differs. A component keeps
// the name its first inventory gave it, and a statement is stored under the
// name its identifier gives, so a statement reaches a component through these
// rows by one indexed equality whichever name it used.
type ComponentName struct {
	bun.BaseModel `bun:"table:component_name,alias:cn"`

	ID          int64  `bun:"id,pk,autoincrement"`
	ComponentID int64  `bun:"component_id,notnull"`
	NameFolded  string `bun:"name_folded,notnull"`
}

// namesOf is every name a component goes by, folded, once each.
func namesOf(c Component) []string {
	var names []string
	if c.NameFolded != "" {
		names = append(names, c.NameFolded)
	}
	if apart := PackageFolded(c.Purl); apart != "" && apart != c.NameFolded {
		names = append(names, apart)
	}
	return names
}

// Folded is how a name is stored so that every engine compares it alike.
//
// Done here rather than by the engine because the four do not agree: SQLite's
// LOWER folds ASCII and nothing else, while the three servers fold the whole
// character set. A component named with any letter outside ASCII therefore
// matched an assignment rule, a search, or a published VEX statement on three
// engines and not on the fourth — and which one a deployment ran decided the
// answer, with nothing reporting the difference, because both look correct.
//
// The same answer matching a typed name without capitals gives for every other
// name people type, and the same one the VEX statement already uses on its
// side of the comparison.
func Folded(name string) string {
	folded := strings.ToLower(strings.TrimSpace(name))
	// Truncated to the width of the column that holds it, which is bounded
	// because it carries an index. The name itself is stored unbounded, so
	// nothing is lost — this is the lookup key, and two names agreeing for a
	// hundred and ninety-one characters are the same name by any reading.
	//
	// Characters rather than bytes, which is how the column is declared. Cut
	// at the same number of bytes, a name written in a script taking three
	// bytes a character kept a third of them — and this feeds the fold key's
	// hash, so two components differing only past that third folded together.
	return bound.HeadRunes(folded, foldedWidth)
}

// FoldedStart is a name somebody typed as it is compared with stored folds,
// and whether it ends in `*`, which makes it the start every name it chooses
// begins with. The `*` is cut before folding, and space before it is kept,
// since `linux *` chooses names starting with "linux ".
func FoldedStart(typed string) (string, bool) {
	before, start := strings.CutSuffix(strings.TrimSpace(typed), "*")
	if !start {
		return Folded(before), false
	}
	return bound.HeadRunes(strings.ToLower(strings.TrimLeftFunc(before, unicode.IsSpace)), foldedWidth), true
}

// statedWidth bounds what a producer states about a component in words: who
// supplied it and what it is licensed under. The columns hold text of any
// length, and a document is bounded only in bytes, so without it one
// component listing every license in a large archive fails the whole scan
// apply on an engine whose text column is smaller than the document (REQ-69).
// Cut on a character, never inside one.
const statedWidth = 4096

// foldedWidth is the column's width, which is what every indexed name column
// in this schema is bounded to: the widest a unique index stays inside on
// every engine.
const foldedWidth = database.NameWidth

// fillBlank writes one producer-supplied column onto rows that have none.
//
// Only where a report states a value and the stored row does not, so a later
// report fills in what an earlier one did not know and overwrites nothing — the
// rule `design-docs/findings-issues.md` § Report merging states for every other field two reports can
// disagree about. Without it a component first interned through a producer
// that states no supplier or license never gets one, however many later scans
// say what it is.
//
// The column is one of the names Intern passes, never anything a caller
// supplies. The rows still blank are read first, so a nightly scan of a build
// whose rows are all filled writes nothing; a description differs on nearly
// every component, so grouping by value alone would be one statement per
// component on every scan. What is left is grouped by value, so the number of
// statements is the number of distinct values being filled: a real image names
// a few dozen suppliers and a few hundred licenses across thousands of rows.
func (c *Components) fillBlank(ctx context.Context, column, what string,
	described map[string]Described, known map[string]int64,
	said func(Described) string) error {

	stated := map[int64]string{}
	ids := make([]int64, 0, len(described))
	for identity, d := range described {
		value := strings.TrimSpace(said(d))
		if value == "" {
			continue
		}
		// Only rows that already exist: one being written this moment carries
		// its value on the insert.
		id, have := known[identity]
		if !have {
			continue
		}
		stated[id] = value
		ids = append(ids, id)
	}
	byValue := map[string][]int64{}
	err := database.IDsInBatches(ctx, ids, func(ctx context.Context, batch []int64) error {
		var blank []int64
		if err := c.db.NewSelect().Model((*Component)(nil)).
			Column("id").
			Where(`"id" IN (?)`, bun.List(batch)).
			Where("? IS NULL OR ? = ?", bun.Ident(column), bun.Ident(column), "").
			Scan(ctx, &blank); err != nil {
			return err
		}
		for _, id := range blank {
			byValue[stated[id]] = append(byValue[stated[id]], id)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("read which components have no record of %s them: %w", what, err)
	}
	// Batched, and on identifiers rather than on identity strings. A Debian
	// inventory names one supplier for nearly every component, so a group here
	// is the whole inventory — measured at 8,373 — and one statement binding
	// that many parameters is refused by two of the four engines, inside the
	// transaction the scan applies in. The blank test stays on the write,
	// because another transaction may have filled a row since it was read.
	for value, ids := range byValue {
		err := database.IDsInBatches(ctx, ids, func(ctx context.Context, batch []int64) error {
			_, err := c.db.NewUpdate().Model((*Component)(nil)).
				Set("? = ?", bun.Ident(column), value).
				Where(`"id" IN (?)`, bun.List(batch)).
				Where("? IS NULL OR ? = ?", bun.Ident(column), bun.Ident(column), "").
				Exec(ctx)
			return err
		})
		if err != nil {
			return fmt.Errorf("record %s %d components: %w", what, len(ids), err)
		}
	}
	return nil
}
