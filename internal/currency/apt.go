// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package currency

import (
	"bufio"
	"compress/flate"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/outward"
	"github.com/nexthop-ai/openpsirt/internal/vercmp"
)

// AptIndex is one index of a third-party apt repository: the packages one
// suite's component publishes for one architecture. A pass reads each at most
// once, however many of its packages it asks about. An empty Arch is a package
// stating no architecture, asked about in every index its suite lists.
type AptIndex struct {
	// Repository is the base address, without a trailing slash.
	Repository string
	Suite      string
	Component  string
	Arch       string
}

// String is the index's address without its file, for a log line.
func (a AptIndex) String() string {
	return a.Repository + "/dists/" + a.Suite + "/" + a.Component + "/binary-" + a.Arch
}

// address is the index file at one of its names.
func (a AptIndex) address(file string) string {
	segments := []string{"dists", a.Suite}
	segments = append(segments, strings.Split(a.Component, "/")...)
	segments = append(segments, "binary-"+a.Arch, file)
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	return a.Repository + "/" + strings.Join(segments, "/")
}

// aptWord is a suite, a component segment or an architecture as an index's
// path may hold one. Anything else names another place on the host, or no
// place at all.
var aptWord = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]*$`)

// debianName is a binary package name as Debian policy spells one.
var debianName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)

// AptSourceOf is the index a Debian package is asked about in, and the name it
// is listed under, from what a build stated for it: its package identifier,
// and the apt repository and `suite/component` it was installed from. The
// architecture is the identifier's `arch` qualifier, else a second word of the
// suite, `suite/component arch`, else none.
//
// Refused, never guessed: an address that is not absolute https with a host,
// or that carries a user, a query or a fragment; a suite or component segment
// outside the characters apt writes, or `.` or `..`; a flat repository, which
// has no component; an identifier of another type, an architecture outside
// those characters, or
// a name Debian would not give a package.
func AptSourceOf(purl, repository, suite string) (AptIndex, string, error) {
	rest, found := strings.CutPrefix(strings.TrimSpace(purl), "pkg:")
	if !found {
		return AptIndex{}, "", fmt.Errorf("%w: %q is not a package identifier", ErrUnaskable, purl)
	}
	rest, _, _ = strings.Cut(rest, "#")
	body, qualifiers, _ := strings.Cut(rest, "?")
	var arch string
	for _, pair := range strings.Split(qualifiers, "&") {
		if key, value, ok := strings.Cut(pair, "="); ok && strings.EqualFold(key, "arch") {
			arch, _ = url.QueryUnescape(value)
		}
	}
	// The comment is the suite and component, then the architecture after a
	// space, where the producer states one. The package identifier's
	// qualifier is read first; a comment of any other shape states no
	// architecture.
	fields := strings.Fields(suite)
	if len(fields) > 0 {
		suite = fields[0]
	}
	if arch == "" && len(fields) == 2 && aptWord.MatchString(fields[1]) {
		arch = fields[1]
	}
	ecosystem, name, ok := Asked("pkg:" + body)
	if !ok || ecosystem != "deb" {
		return AptIndex{}, "", fmt.Errorf("%w: %q is not a Debian package", ErrUnaskable, purl)
	}
	if at := strings.LastIndex(name, "/"); at >= 0 {
		name = name[at+1:]
	}
	switch {
	case !debianName.MatchString(name):
		return AptIndex{}, "", fmt.Errorf("%w: %q is not a Debian package name", ErrUnaskable, name)
	case arch != "" && !aptWord.MatchString(arch):
		return AptIndex{}, "", fmt.Errorf("%w: %q is not an architecture", ErrUnaskable, arch)
	}

	base, err := url.Parse(strings.TrimSpace(repository))
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil ||
		base.RawQuery != "" || base.ForceQuery || base.Fragment != "" || base.Opaque != "" {
		return AptIndex{}, "", fmt.Errorf("%w: %q is not an https repository address", ErrUnaskable, repository)
	}
	for _, segment := range strings.Split(strings.Trim(base.Path, "/"), "/") {
		if segment == "." || segment == ".." {
			return AptIndex{}, "", fmt.Errorf("%w: %q names another place", ErrUnaskable, repository)
		}
	}

	segments := strings.Split(strings.TrimSpace(suite), "/")
	if len(segments) < 2 {
		return AptIndex{}, "", fmt.Errorf("%w: %q names no component", ErrUnaskable, suite)
	}
	for _, segment := range segments {
		if !aptWord.MatchString(segment) || segment == "." || segment == ".." {
			return AptIndex{}, "", fmt.Errorf("%w: %q is not a suite and component", ErrUnaskable, suite)
		}
	}
	return AptIndex{
		Repository: strings.TrimRight(base.String(), "/"),
		Suite:      segments[0], Component: strings.Join(segments[1:], "/"), Arch: arch,
	}, name, nil
}

// Bounds on an index, which is a third party's document (REQ-66, REQ-69).
//
// Above every index a third-party repository publishes: Debian's own main
// component for amd64 is about 65,000 packages in some 60 MB.
const (
	// mostIndexLine is the longest line read.
	mostIndexLine = 64 << 10
	// aptTimeout bounds one index fetch, end to end.
	aptTimeout = 2 * time.Minute
)

// Bounds on a suite's Release file, also a third party's document. Debian's
// own is about 200 KB, almost all of it checksums, and lists nine
// architectures.
const mostArchitectures = 16

// mostReleaseBytes is how much of a Release file is read. A variable only so
// that a test can lower it.
var mostReleaseBytes int64 = 4 << 20

// mostIndexBytes is how much of an index is read, compressed and again
// decompressed, and mostIndexPackages how many distinct packages it may list.
// Variables only so that a test can lower them: reaching either honestly is a
// document of a hundred megabytes.
var (
	mostIndexBytes    int64 = 128 << 20
	mostIndexPackages       = 200_000
)

// AptIndexes reads third-party apt repository indexes.
type AptIndexes struct {
	// Client is what every index is fetched through. A field so a test can
	// answer from a local server.
	Client *http.Client
}

// NewAptIndexes returns a reader reaching any host an inventory names outside
// this network and outside what an administrator excluded (REQ-69).
func NewAptIndexes(excluded outward.Excluded) *AptIndexes {
	return &AptIndexes{Client: outward.Open(aptTimeout, excluded)}
}

// indexFiles are the names an index is fetched under, in the order asked: the
// compressed one first, since it is a tenth of the size.
var indexFiles = []string{"Packages.gz", "Packages"}

// Newest reads one index and answers the newest version of each package it
// lists, by the Debian ordering.
//
// Classified as the other indexes are: ErrUnknown where the repository serves
// no index under any name, ErrNotAnswering for a bad day, ErrUnaskable for a
// refusal the repository will repeat, and anything else for a failure to
// reach it.
func (a *AptIndexes) Newest(ctx context.Context, index AptIndex) (map[string]string, error) {
	for _, file := range indexFiles {
		newest, err := a.read(ctx, index.address(file), strings.HasSuffix(file, ".gz"))
		if errors.Is(err, ErrUnknown) {
			continue
		}
		return newest, err
	}
	return nil, ErrUnknown
}

// releaseFiles are the names a suite's Release file is fetched under. Its
// signature is not checked, so the unsigned one is asked first.
var releaseFiles = []string{"Release", "InRelease"}

// Architectures reads a suite's Release file and answers the architectures it
// lists, other than `all`, which every suite may serve.
//
// Classified as Newest is: ErrUnknown where the repository serves no Release
// file, or one listing no architecture, and ErrUnaskable for one past its
// bounds or listing a word outside what an index's path may hold.
func (a *AptIndexes) Architectures(ctx context.Context, index AptIndex) ([]string, error) {
	for _, file := range releaseFiles {
		at := index.Repository + "/dists/" + url.PathEscape(index.Suite) + "/" + file
		body, err := a.open(ctx, at)
		if absent(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		arches, err := ParseRelease(&bounded{r: body, left: mostReleaseBytes})
		_ = body.Close()
		switch {
		case errors.Is(err, errTooLarge), errors.Is(err, errUnreadable):
			return nil, fmt.Errorf("%w: %s: %w", ErrUnaskable, at, err)
		case err != nil:
			return nil, fmt.Errorf("%w: %s: %w", ErrNotAnswering, at, err)
		case len(arches) == 0:
			return nil, ErrUnknown
		}
		return arches, nil
	}
	return nil, ErrUnknown
}

// ParseRelease reads a suite's Release file and answers its `Architectures`
// field, less `all`. Every other field is passed over. More architectures than
// the bound, or a word outside what an index's path may hold, refuses the
// file.
func ParseRelease(r io.Reader) ([]string, error) {
	reader := bufio.NewScanner(r)
	reader.Buffer(make([]byte, 0, 4096), mostIndexLine)
	var arches []string
	for reader.Scan() {
		listed, found := strings.CutPrefix(reader.Text(), "Architectures:")
		if !found {
			continue
		}
		arches = arches[:0]
		for _, arch := range strings.Fields(listed) {
			switch {
			case !aptWord.MatchString(arch):
				return nil, errUnreadable
			case arch == "all" || slices.Contains(arches, arch):
			case len(arches) >= mostArchitectures:
				return nil, errTooLarge
			default:
				arches = append(arches, arch)
			}
		}
	}
	if err := reader.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) || errors.Is(err, errTooLarge) {
			return nil, errTooLarge
		}
		return nil, err
	}
	return arches, nil
}

// read fetches and parses one index file.
func (a *AptIndexes) read(ctx context.Context, at string, compressed bool) (map[string]string, error) {
	body, err := a.open(ctx, at)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	reader := io.Reader(&bounded{r: body, left: mostIndexBytes})
	if compressed {
		unpacked, err := gzip.NewReader(reader)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrUnaskable, at, err)
		}
		defer func() { _ = unpacked.Close() }()
		reader = &bounded{r: unpacked, left: mostIndexBytes}
	}
	newest, err := ParsePackages(reader)
	switch {
	case errors.Is(err, errTooLarge), errors.Is(err, errUnreadable):
		return nil, fmt.Errorf("%w: %s: %w", ErrUnaskable, at, err)
	case err != nil:
		// Cut off part way: the repository stopped answering.
		return nil, fmt.Errorf("%w: %s: %w", ErrNotAnswering, at, err)
	}
	return newest, nil
}

// errForbidden marks a 403, which a host serving files from an object store
// answers for one it does not hold.
var errForbidden = errors.New("forbidden")

// absent is whether a file asked for on the chance it exists is not there:
// not found, or forbidden as an object store answers for a missing file.
func absent(err error) bool {
	return errors.Is(err, ErrUnknown) || errors.Is(err, errForbidden)
}

// open fetches one file of a repository and answers its body, classifying a
// refusal as Newest does.
func (a *AptIndexes) open(ctx context.Context, at string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, at, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrUnaskable, at, err)
	}
	resp, err := a.Client.Do(req)
	if err != nil {
		// Turned away by the client itself: a redirect, an address inside
		// this network or one an administrator excluded. It does so every
		// time, so it is recorded.
		if errors.Is(err, outward.ErrRefused) {
			return nil, fmt.Errorf("%w: %s: %w", ErrUnaskable, at, err)
		}
		return nil, err
	}
	var refused error
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		refused = ErrUnknown
	case resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode >= 500:
		refused = fmt.Errorf("%w: %s answered %s", ErrNotAnswering, at, resp.Status)
	case resp.StatusCode == http.StatusForbidden:
		refused = fmt.Errorf("%w: %w: %s answered %s", ErrUnaskable, errForbidden, at, resp.Status)
	case resp.StatusCode != http.StatusOK:
		refused = fmt.Errorf("%w: %s answered %s", ErrUnaskable, at, resp.Status)
	}
	if refused != nil {
		_ = resp.Body.Close()
		return nil, refused
	}
	return resp.Body, nil
}

// errTooLarge says an index passed one of its bounds.
var errTooLarge = errors.New("the index is larger than what is read")

// errUnreadable says an index is not one: a gzip stream that does not
// decompress.
var errUnreadable = errors.New("the index cannot be read")

// bounded reads at most left bytes, and fails past them rather than ending,
// so an index over the bound is refused rather than read as cut short.
type bounded struct {
	r    io.Reader
	left int64
}

func (b *bounded) Read(p []byte) (int, error) {
	if b.left <= 0 {
		var one [1]byte
		if n, _ := b.r.Read(one[:]); n > 0 {
			return 0, errTooLarge
		}
		return 0, io.EOF
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	return n, err
}

// ParsePackages reads an apt index and answers the newest version of each
// package it lists, by the Debian ordering.
//
// Only a stanza's Package and Version fields are read, each at the start of
// its own line; every other field and every continuation line is passed over.
// A stanza naming a package Debian would not, or a version the ordering
// refuses, is passed over too. A line past the line bound, or more distinct
// packages than the package bound, refuses the whole index.
func ParsePackages(r io.Reader) (map[string]string, error) {
	newest := map[string]string{}
	reader := bufio.NewScanner(r)
	reader.Buffer(make([]byte, 0, 4096), mostIndexLine)
	var name, version string
	settle := func() error {
		defer func() { name, version = "", "" }()
		if !debianName.MatchString(name) {
			return nil
		}
		if _, ok := vercmp.Order(vercmp.Debian, version, version); !ok {
			return nil
		}
		held, seen := newest[name]
		if !seen && len(newest) >= mostIndexPackages {
			return errTooLarge
		}
		if n, ok := vercmp.Order(vercmp.Debian, version, held); !seen || (ok && n > 0) {
			newest[name] = version
		}
		return nil
	}
	for reader.Scan() {
		line := strings.TrimRight(reader.Text(), "\r")
		switch {
		case strings.TrimSpace(line) == "":
			if err := settle(); err != nil {
				return nil, err
			}
		case strings.HasPrefix(line, "Package:"):
			name = strings.TrimSpace(strings.TrimPrefix(line, "Package:"))
		case strings.HasPrefix(line, "Version:"):
			version = strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
		}
	}
	if err := reader.Err(); err != nil {
		var corrupt flate.CorruptInputError
		switch {
		case errors.Is(err, bufio.ErrTooLong), errors.Is(err, errTooLarge):
			return nil, errTooLarge
		case errors.Is(err, gzip.ErrChecksum), errors.Is(err, gzip.ErrHeader), errors.As(err, &corrupt):
			return nil, errUnreadable
		}
		return nil, err
	}
	if err := settle(); err != nil {
		return nil, err
	}
	return newest, nil
}
