// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// archived is a tar of the files given, read back.
func archived(t *testing.T, at time.Time, files map[string]string) *tar.Reader {
	t.Helper()
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	if err := w.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header",
		PAXRecords: map[string]string{"comment": "0123abc"}}); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Size: int64(len(body)),
			Mode: 0o600, ModTime: at}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return tar.NewReader(&out)
}

func TestNamesOfOneRepositoryAreReadTogether(t *testing.T) {
	commit, shared, err := mapping(archived(t, time.Now(), map[string]string{
		"p/data/haxx/curl/cpes.yml":     "cpes:\n  - cpe:2.3:a:haxx:curl:7.1:*:*:*:*:*:*:*\n  - cpe:2.3:a:haxx:curl:7.2:*:*:*:*:*:*:*\n",
		"p/data/haxx/curl/purls.yml":    "purls:\n  - pkg:github/curl/curl\n  - pkg:deb/debian/curl\n",
		"p/data/haxx/libcurl/cpes.yml":  "cpes:\n  - 'cpe:2.3:a:haxx:libcurl:7.1:*:*:*:*:*:*:*'\n",
		"p/data/haxx/libcurl/purls.yml": "purls:\n  - pkg:github/Curl/cURL@7.1?x=y#z\n",
		"p/data/deb/only/cpes.yml":      "cpes:\n  - cpe:2.3:a:deb:only:7.1:*:*:*:*:*:*:*\n",
		"p/data/deb/only/purls.yml":     "purls:\n  - pkg:deb/debian/curl\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if commit != "0123abc" {
		t.Errorf("the commit reads as %q", commit)
	}
	// A distribution's package names no repository, so it joins nothing.
	if got := grouped(shared, nil); !slices.Equal(got, []string{"a:haxx:curl a:haxx:libcurl"}) {
		t.Errorf("joined as %v", got)
	}
}

func TestAReplacedNameIsJoinedToWhatReplacedIt(t *testing.T) {
	at := time.Date(2026, 12, 22, 1, 0, 0, 0, time.UTC)
	newest, replaced, err := dictionary(archived(t, at, map[string]string{
		"d/one.json": `{"products": [
			{"cpe": {"cpeName": "cpe:2.3:a:7-zip:7zip:1.0:*:*:*:*:*:*:*", "deprecated": true,
				"deprecatedBy": [{"cpeName": "cpe:2.3:a:7-zip:7-zip:1.0:*:*:*:*:*:*:*"}]}},
			{"cpe": {"cpeName": "cpe:2.3:a:same:name:1:*:*:*:*:*:*:*", "deprecated": true,
				"deprecatedBy": [{"cpeName": "cpe:2.3:a:same:name:1.0:*:*:*:*:*:*:*"}]}}]}`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !newest.Equal(at) {
		t.Errorf("the dictionary is dated %v, want %v", newest, at)
	}
	if got := grouped(nil, replaced); !slices.Equal(got, []string{"a:7-zip:7-zip a:7-zip:7zip"}) {
		t.Errorf("joined as %v", got)
	}
}

// Half of old:name is deprecated, in a file apart from the rest of it, and one
// entry of three of pcre:pcre.
func TestANameAFewEntriesWereMovedFromIsNotReplaced(t *testing.T) {
	_, replaced, err := dictionary(archived(t, time.Now(), map[string]string{
		"d/one.json": `{"products": [
			{"cpe": {"cpeName": "cpe:2.3:a:pcre:pcre:10.0:*:*:*:*:*:*:*", "deprecated": true,
				"deprecatedBy": [{"cpeName": "cpe:2.3:a:pcre:pcre2:10.0:*:*:*:*:*:*:*"}]}},
			{"cpe": {"cpeName": "cpe:2.3:a:pcre:pcre:8.44:*:*:*:*:*:*:*"}},
			{"cpe": {"cpeName": "cpe:2.3:a:old:name:1.0:*:*:*:*:*:*:*", "deprecated": true,
				"deprecatedBy": [{"cpeName": "cpe:2.3:a:new:name:1.0:*:*:*:*:*:*:*"}]}}]}`,
		"d/two.json": `{"products": [
			{"cpe": {"cpeName": "cpe:2.3:a:pcre:pcre:8.45:*:*:*:*:*:*:*"}},
			{"cpe": {"cpeName": "cpe:2.3:a:old:name:2.0:*:*:*:*:*:*:*"}}]}`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got := grouped(nil, replaced); !slices.Equal(got, []string{"a:new:name a:old:name"}) {
		t.Errorf("joined as %v, want the name half replaced alone", got)
	}
}

// A repository read with no name behind it joins nothing, so counting
// repositories would pass a source whose names were never read.
func TestASourceJoiningTooFewNamesIsRefused(t *testing.T) {
	shared, replaced := map[string][]string{}, map[[2]string]bool{}
	for i := range fewest {
		n := strconv.Itoa(i)
		shared[n] = []string{"a:x:" + n, "a:y:" + n}
		replaced[[2]string{"a:x:" + n, "a:z:" + n}] = true
	}
	if err := enough(shared, replaced); err != nil {
		t.Errorf("enough names were refused: %v", err)
	}
	unread := map[string][]string{}
	for repository := range shared {
		unread[repository] = nil
	}
	if enough(unread, replaced) == nil {
		t.Error("repositories with no names behind them were taken as a source")
	}
	if enough(shared, nil) == nil {
		t.Error("a dictionary replacing nothing was taken as a source")
	}
}

func TestAnUnreadableDictionaryIsAnError(t *testing.T) {
	if _, _, err := dictionary(archived(t, time.Now(), map[string]string{"d/one.json": "{"})); err == nil {
		t.Error("a dictionary cut short read as one")
	}
}

func TestTheListIsTheSameWhateverOrderItWasReadIn(t *testing.T) {
	a := grouped(map[string][]string{"r": {"b", "a", "b"}, "s": {"a", "b"}, "one": {"c"}}, map[[2]string]bool{{"a", "b"}: true})
	if !slices.Equal(a, []string{"a b"}) {
		t.Errorf("grouped as %v, want one line", a)
	}
	got := render("0123abc", time.Unix(0, 0), a)
	if !strings.HasSuffix(got, "\n# certified by the NVD.\na b\n") || !strings.Contains(got, "commit: 0123abc\n") ||
		!strings.Contains(got, "1970-01-01\n") {
		t.Errorf("written as %s", got)
	}
}

func TestASourcePastItsBoundIsAnError(t *testing.T) {
	if _, err := io.ReadAll(&bounded{r: strings.NewReader("12345"), left: 4}); err == nil {
		t.Error("a source past its bound was read as the whole of it")
	}
	if got, err := io.ReadAll(&bounded{r: strings.NewReader("1234"), left: 4}); err != nil || len(got) != 4 {
		t.Errorf("a source at its bound read %d bytes, %v", len(got), err)
	}
}

func TestARefusalIsNotReadAsASource(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	if err := fetched(server.Client(), server.URL, func(*tar.Reader) error { return nil }); err == nil {
		t.Error("a 404 was read as an archive")
	}
}

func TestARedirectStaysOnHTTPSForAFewHops(t *testing.T) {
	to := func(address string) *http.Request {
		return httptest.NewRequest(http.MethodGet, address, nil)
	}
	if err := redirect(to("http://example.com/"), nil); err == nil {
		t.Error("a redirect to plain http was followed")
	}
	if err := redirect(to("https://example.com/"), make([]*http.Request, mostHops)); err == nil {
		t.Error("a redirect past the bound was followed")
	}
	if err := redirect(to("https://example.com/"), nil); err != nil {
		t.Errorf("a redirect to https was refused: %v", err)
	}
}
