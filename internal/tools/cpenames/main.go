// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// Command cpenames writes the names the National Vulnerability Database files
// one product under.
//
// Two published sources say two names are one product. purl2cpe records the
// package identifiers behind each name, a source repository among them, and
// two names of one repository are joined. The database's own CPE dictionary
// records which entry replaced which, and a name mostly replaced is joined to
// each name that replaced it. Neither alone finds what the other does: the dictionary joins
// 7-zip:7zip to 7-zip:7-zip, and purl2cpe haxx:libcurl to haxx:curl.
//
// What was read is recorded in the generated file. It is not gated against
// what is published today, because neither source is pinned: regenerate it
// deliberately and commit what it writes.
//
//	make cpe-names
package main

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/cpename"
)

const (
	mappingURL    = "https://codeload.github.com/scanoss/purl2cpe/tar.gz/refs/heads/main"
	dictionaryURL = "https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz"
	written       = "internal/cpename/names.txt"
	mostHops      = 5
	// mostArchive and mostRead bound one source as it arrives and as it
	// inflates. The dictionary is 86 MB compressed and near 2 GB of JSON.
	mostArchive = 1 << 30
	mostRead    = 16 << 30
	// fewest is the fewest groups either source is taken to have answered
	// with. Fewer is a fetch that went wrong.
	fewest = 1000
)

// repositories is the package identifier types that name a source repository.
var repositories = map[string]bool{
	"github": true, "gitlab": true, "bitbucket": true, "gitee": true, "sourceforge": true,
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	client := &http.Client{Timeout: 10 * time.Minute, CheckRedirect: redirect}
	var commit string
	shared := map[string][]string{}
	err := fetched(client, mappingURL, func(r *tar.Reader) error {
		var err error
		commit, shared, err = mapping(r)
		return err
	})
	if err != nil {
		return err
	}
	replaced := map[[2]string]bool{}
	var newest time.Time
	err = fetched(client, dictionaryURL, func(r *tar.Reader) error {
		var err error
		newest, replaced, err = dictionary(r)
		return err
	})
	if err != nil {
		return err
	}
	if err := enough(shared, replaced); err != nil {
		return err
	}
	groups := grouped(shared, replaced)
	if err := os.WriteFile(written, []byte(render(commit, newest, groups)), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", written, err)
	}
	fmt.Printf("%d groups of names written to %s\n", len(groups), written)
	return nil
}

// enough refuses an answer in which either source alone joins too few names.
func enough(shared map[string][]string, replaced map[[2]string]bool) error {
	repositories, replacements := len(grouped(shared, nil)), len(grouped(nil, replaced))
	if repositories < fewest || replacements < fewest {
		return fmt.Errorf("read %d groups of names sharing a repository and %d replacements, too few to be either source",
			repositories, replacements)
	}
	return nil
}

// redirect follows a redirect only to https, and only a few hops: what is read
// decides which vulnerabilities a component is matched against.
func redirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refused a redirect to %s, which is not https", req.URL)
	}
	if len(via) >= mostHops {
		return fmt.Errorf("refused a redirect to %s after %d hops", req.URL, len(via))
	}
	return nil
}

// fetched hands an archive to read as it arrives.
func fetched(client *http.Client, address string, read func(*tar.Reader) error) error {
	resp, err := client.Get(address)
	if err != nil {
		return fmt.Errorf("fetch %s: %w", address, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", address, resp.Status)
	}
	inflated, err := gzip.NewReader(&bounded{r: resp.Body, left: mostArchive})
	if err != nil {
		return fmt.Errorf("open %s: %w", address, err)
	}
	if err := read(tar.NewReader(&bounded{r: inflated, left: mostRead})); err != nil {
		return fmt.Errorf("read %s: %w", address, err)
	}
	return nil
}

// bounded fails a read past its bound, so a source cut short is never read as
// the whole of it.
type bounded struct {
	r    io.Reader
	left int64
}

func (b *bounded) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if b.left -= int64(n); b.left < 0 {
		return 0, errors.New("longer than its bound")
	}
	return n, err
}

var (
	statedPurl = regexp.MustCompile(`(?m)^\s*-\s+["']?(pkg:[^\s"']+)`)
	statedCPE  = regexp.MustCompile(`(?m)^\s*-\s+["']?(cpe:2\.3:[^\s"']+)`)
)

// mapping reads which names each source repository has, and the commit read.
func mapping(r *tar.Reader) (commit string, shared map[string][]string, err error) {
	names, purls := map[string][]string{}, map[string][]string{}
	for {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", nil, err
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			commit = h.PAXRecords["comment"]
			continue
		}
		base := path.Base(h.Name)
		if h.Typeflag != tar.TypeReg || (base != "cpes.yml" && base != "purls.yml") {
			continue
		}
		body, err := io.ReadAll(r)
		if err != nil {
			return "", nil, err
		}
		dir := path.Dir(h.Name)
		if base == "purls.yml" {
			for _, m := range statedPurl.FindAllSubmatch(body, -1) {
				if repository, ok := repositoryOf(string(m[1])); ok {
					purls[dir] = append(purls[dir], repository)
				}
			}
			continue
		}
		for _, m := range statedCPE.FindAllSubmatch(body, -1) {
			if name, ok := cpename.Key(string(m[1])); ok && !slices.Contains(names[dir], name) {
				names[dir] = append(names[dir], name)
			}
		}
	}
	shared = map[string][]string{}
	for dir, repositories := range purls {
		for _, repository := range repositories {
			shared[repository] = append(shared[repository], names[dir]...)
		}
	}
	return commit, shared, nil
}

// repositoryOf is the source repository a package identifier names, without
// its version, qualifiers and capitals.
func repositoryOf(purl string) (string, bool) {
	purl, _, _ = strings.Cut(purl, "#")
	purl, _, _ = strings.Cut(purl, "?")
	purl, _, _ = strings.Cut(purl, "@")
	purl = strings.ToLower(strings.TrimSuffix(purl, "/"))
	kind, _, ok := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/")
	return purl, ok && repositories[kind]
}

// standing is how many entries a name has in the dictionary, and how many of
// them are deprecated.
type standing struct{ entries, deprecated int }

// replacedMostly is whether a name was replaced, and not a few entries of it.
// The dictionary replaces entry by entry, so an entry filed under the wrong
// name is corrected the way a renamed product is: 11 of pcre:pcre's 91 entries
// were replaced by pcre:pcre2, another product, where 414 of mysql:mysql's 415
// are deprecated and oracle:mysql is its new name. Asking for every entry
// would lose that one.
func (s standing) replacedMostly() bool { return 2*s.deprecated >= s.entries }

// dictionary reads which name replaced which, and when the newest file it
// holds was written.
func dictionary(r *tar.Reader) (newest time.Time, replaced map[[2]string]bool, err error) {
	names := map[string]standing{}
	replacing := map[[2]string]bool{}
	for {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			replaced = map[[2]string]bool{}
			for pair := range replacing {
				if names[pair[0]].replacedMostly() {
					slices.Sort(pair[:])
					replaced[pair] = true
				}
			}
			return newest, replaced, nil
		}
		if err != nil {
			return newest, nil, err
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, ".json") {
			continue
		}
		var chunk struct {
			Products []struct {
				CPE struct {
					Name         string `json:"cpeName"`
					Deprecated   bool   `json:"deprecated"`
					DeprecatedBy []struct {
						Name string `json:"cpeName"`
					} `json:"deprecatedBy"`
				} `json:"cpe"`
			} `json:"products"`
		}
		if err := json.NewDecoder(r).Decode(&chunk); err != nil {
			return newest, nil, fmt.Errorf("%s: %w", h.Name, err)
		}
		if h.ModTime.After(newest) {
			newest = h.ModTime
		}
		for _, p := range chunk.Products {
			old, ok := cpename.Key(p.CPE.Name)
			if !ok {
				continue
			}
			held := names[old]
			held.entries++
			if p.CPE.Deprecated {
				held.deprecated++
			}
			names[old] = held
			for _, by := range p.CPE.DeprecatedBy {
				if name, ok := cpename.Key(by.Name); ok && name != old {
					replacing[[2]string{old, name}] = true
				}
			}
		}
	}
}

// grouped is every set of names either source joins, each once, in order.
func grouped(shared map[string][]string, replaced map[[2]string]bool) []string {
	seen := map[string]bool{}
	add := func(names []string) {
		names = slices.Clone(names)
		slices.Sort(names)
		if names = slices.Compact(names); len(names) > 1 {
			seen[strings.Join(names, " ")] = true
		}
	}
	for _, names := range shared {
		add(names)
	}
	for pair := range replaced {
		add(pair[:])
	}
	out := make([]string, 0, len(seen))
	for group := range seen {
		out = append(out, group)
	}
	slices.Sort(out)
	return out
}

// render writes the list, headed by what it was read from and the notices its
// sources ask for.
func render(commit string, newest time.Time, groups []string) string {
	var out strings.Builder
	fmt.Fprintf(&out, `# Written by internal/tools/cpenames; make cpe-names rewrites it.
#
# Each line is names of one product in the National Vulnerability Database:
# those one source repository has in https://github.com/scanoss/purl2cpe, or one
# with half its entries or more deprecated in the database's CPE dictionary and
# one that replaced an entry of it. Each name is a part, a vendor and a product
# as a formatted CPE writes them.
#
# purl2cpe commit: %s
# CPE dictionary:  %s
#
# purl2cpe is SCANOSS's, under the MIT License; NOTICE holds its copyright and
# terms. This product uses data from the NVD API but is not endorsed or
# certified by the NVD.
`, commit, newest.UTC().Format(time.DateOnly))
	for _, group := range groups {
		out.WriteString(group + "\n")
	}
	return out.String()
}
