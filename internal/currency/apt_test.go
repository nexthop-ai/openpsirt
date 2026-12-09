// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package currency_test

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/currency"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	"github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/outward"
	"github.com/nexthop-ai/openpsirt/internal/outward/outwardtest"
	"github.com/nexthop-ai/openpsirt/internal/setting"
)

func TestAnAptIndexAnswersTheNewestVersionOfEachPackage(t *testing.T) {
	newest, err := currency.ParsePackages(strings.NewReader("Package: containerd.io\r\n" +
		"Version: 1.7.27-1\r\n\r\n" +
		"Package: containerd.io\nVersion: 1.7.28-1\nDescription: a runtime\n" +
		" Package: not-a-field\n Version: 9.9.9\n\n" +
		"Package: containerd.io\nVersion: 1.7.3-1\n\n" +
		"Package: docker-ce\nVersion: 5:28.0.1-1~debian.12~bookworm\n\n" +
		"Package: Not_A_Name\nVersion: 1.0\n\n" +
		"Package: unversioned\nVersion: unfixed\n\n" +
		"Package: last\nVersion: 2.0-1"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"containerd.io": "1.7.28-1",
		"docker-ce":     "5:28.0.1-1~debian.12~bookworm",
		"last":          "2.0-1",
	}
	if len(newest) != len(want) {
		t.Errorf("the index answers %v, want %v", newest, want)
	}
	for name, version := range want {
		if newest[name] != version {
			t.Errorf("%s is %q, want %q", name, newest[name], version)
		}
	}
}

func TestAnAptIndexPastItsBoundsIsRefused(t *testing.T) {
	long := "Package: a\nDescription: " + strings.Repeat("x", currency.MostIndexLine) + "\n"
	if _, err := currency.ParsePackages(strings.NewReader(long)); err == nil {
		t.Error("a line past the line bound was read")
	}
	currency.IndexBounds(t, 1<<20, 2)
	many := "Package: aa\nVersion: 1\n\nPackage: bb\nVersion: 1\n\nPackage: cc\nVersion: 1\n"
	if _, err := currency.ParsePackages(strings.NewReader(many)); err == nil {
		t.Error("an index listing more packages than the bound was read")
	}
	if _, err := currency.ParsePackages(strings.NewReader("Package: aa\nVersion: 1\n\nPackage: aa\nVersion: 2\n\nPackage: bb\nVersion: 1\n")); err != nil {
		t.Errorf("one package listed twice counts twice against the bound: %v", err)
	}
}

func TestWhereADebianPackageIsAskedAboutIsReadFromWhatItsBuildStated(t *testing.T) {
	index, name, err := currency.AptSourceOf("pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64",
		"https://download.docker.com/linux/debian/", "bookworm/stable")
	if err != nil {
		t.Fatal(err)
	}
	if name != "containerd.io" || index != (currency.AptIndex{
		Repository: "https://download.docker.com/linux/debian", Suite: "bookworm",
		Component: "stable", Arch: "amd64",
	}) {
		t.Errorf("read %q in %+v", name, index)
	}
	for _, refused := range []struct{ why, purl, repository, suite string }{
		{"another type", "pkg:rpm/docker/containerd.io@1.7.27-1?arch=x86_64", "https://download.docker.com/linux/debian", "bookworm/stable"},
		{"plain http", "pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64", "http://download.docker.com/linux/debian", "bookworm/stable"},
		{"a user", "pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64", "https://me:secret@download.docker.com/linux/debian", "bookworm/stable"},
		{"a query", "pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64", "https://download.docker.com/linux/debian?x=1", "bookworm/stable"},
		{"a dot segment", "pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64", "https://download.docker.com/linux/../debian", "bookworm/stable"},
		{"a flat repository", "pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64", "https://download.docker.com/linux/debian", "./"},
		{"no component", "pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64", "https://download.docker.com/linux/debian", "bookworm"},
		{"a suite climbing out", "pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64", "https://download.docker.com/linux/debian", "../stable"},
		{"an architecture with a slash", "pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64%2F..", "https://download.docker.com/linux/debian", "bookworm/stable"},
	} {
		if _, _, err := currency.AptSourceOf(refused.purl, refused.repository, refused.suite); !errors.Is(err, currency.ErrUnaskable) {
			t.Errorf("%s: read as askable (%v)", refused.why, err)
		}
	}
}

// The architecture is the package identifier's qualifier, else a second word
// of the comment, as an apt source line states it. A comment of any other
// shape states none, and is never refused for it.
func TestADebianPackagesArchitectureIsItsQualifierElseItsSuitesSecondWord(t *testing.T) {
	const (
		bare    = "pkg:deb/docker/containerd.io@1.7.27-1"
		stating = bare + "?arch=amd64"
	)
	for _, c := range []struct {
		why, purl, suite, arch string
	}{
		{"the qualifier alone", stating, "trixie/stable", "amd64"},
		{"the comment alone", bare, "trixie/stable amd64", "amd64"},
		{"the comment's all", bare, "trixie/stable all", "all"},
		{"the qualifier before the comment", stating, "trixie/stable arm64", "amd64"},
		{"the qualifier beside a comment of three words", stating, "trixie/stable amd64 extra", "amd64"},
	} {
		index, _, err := currency.AptSourceOf(c.purl, docker, c.suite)
		if err != nil {
			t.Errorf("%s: %v", c.why, err)
			continue
		}
		if index.Arch != c.arch || index.Suite != "trixie" || index.Component != "stable" {
			t.Errorf("%s: read %+v, want %s", c.why, index, c.arch)
		}
	}
	for _, c := range []struct{ why, suite string }{
		{"neither", "trixie/stable"},
		{"a comment of three words", "trixie/stable amd64 extra"},
		{"an architecture outside apt's characters", "trixie/stable amd64/.."},
	} {
		index, _, err := currency.AptSourceOf(bare, docker, c.suite)
		if err != nil || index.Arch != "" || index.Suite != "trixie" || index.Component != "stable" {
			t.Errorf("%s: read %+v (%v), want trixie/stable stating no architecture", c.why, index, err)
		}
	}
}

// The repository an inventory names is reached through the client for hosts
// a document chooses: never inside this network, never on an excluded host,
// never through a redirect (REQ-69).
func TestAnAptIndexIsReachedOnlyOutsideThisNetworkAndNeverThroughARedirect(t *testing.T) {
	at := func(repository string) currency.AptIndex {
		return currency.AptIndex{Repository: repository, Suite: "bookworm", Component: "stable", Arch: "amd64"}
	}
	excluded, err := outward.ParseExcluded("mirror.example.com")
	if err != nil {
		t.Fatal(err)
	}
	guarded := currency.NewAptIndexes(excluded)
	for _, inside := range []string{"https://localhost", "https://10.0.0.1", "https://[::1]"} {
		_, err := guarded.Newest(t.Context(), at(inside))
		if !errors.Is(err, outward.ErrInside) || !errors.Is(err, currency.ErrUnaskable) {
			t.Errorf("%s was not refused as inside this network: %v", inside, err)
		}
	}
	if _, err := guarded.Newest(t.Context(), at("https://apt.mirror.example.com")); !errors.Is(err, outward.ErrRefused) {
		t.Errorf("a host an administrator excluded was not refused: %v", err)
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example/Packages", http.StatusFound)
	}))
	defer server.Close()
	redirected := currency.NewAptIndexes(outward.Excluded{})
	redirected.Client.Transport = outwardtest.Hosted(server.Listener.Addr().String(), server.Client().Transport)
	if _, err := redirected.Newest(t.Context(), at("https://apt.example")); !errors.Is(err, outward.ErrRefused) ||
		!errors.Is(err, currency.ErrUnaskable) {
		t.Errorf("a redirect was not refused: %v", err)
	}
}

func TestAnAptIndexIsReadCompressedOrNotAndWithinItsBound(t *testing.T) {
	index := "Package: containerd.io\nVersion: 1.7.28-1\n"
	var packed bytes.Buffer
	zipped := gzip.NewWriter(&packed)
	_, _ = zipped.Write([]byte(index + strings.Repeat("\n", 4<<10)))
	_ = zipped.Close()
	serve := map[string][]byte{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := serve[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	defer server.Close()
	indexes := currency.NewAptIndexes(outward.Excluded{})
	indexes.Client.Transport = outwardtest.Hosted(server.Listener.Addr().String(), server.Client().Transport)
	at := currency.AptIndex{Repository: "https://apt.example/debian", Suite: "bookworm", Component: "stable", Arch: "amd64"}
	const dir = "/debian/dists/bookworm/stable/binary-amd64/"

	serve[dir+"Packages"] = []byte(index)
	if got, err := indexes.Newest(t.Context(), at); err != nil || got["containerd.io"] != "1.7.28-1" {
		t.Errorf("the uncompressed index answers %v, %v", got, err)
	}
	serve[dir+"Packages.gz"] = packed.Bytes()
	if got, err := indexes.Newest(t.Context(), at); err != nil || got["containerd.io"] != "1.7.28-1" {
		t.Errorf("the compressed index answers %v, %v", got, err)
	}

	// Small compressed, large once decompressed, and refused either way.
	currency.IndexBounds(t, 1<<10, 10)
	if _, err := indexes.Newest(t.Context(), at); !errors.Is(err, currency.ErrUnaskable) {
		t.Errorf("an index decompressing past the bound was read: %v", err)
	}
	delete(serve, dir+"Packages.gz")
	serve[dir+"Packages"] = []byte(index + strings.Repeat("\n", 2<<10))
	if _, err := indexes.Newest(t.Context(), at); !errors.Is(err, currency.ErrUnaskable) {
		t.Errorf("an index past the bound was read: %v", err)
	}
	serve[dir+"Packages"] = []byte("not gzip")
	serve[dir+"Packages.gz"] = []byte("not gzip")
	if _, err := indexes.Newest(t.Context(), at); !errors.Is(err, currency.ErrUnaskable) {
		t.Errorf("a compressed index that does not decompress was read: %v", err)
	}
	delete(serve, dir+"Packages")
	delete(serve, dir+"Packages.gz")
	if _, err := indexes.Newest(t.Context(), at); !errors.Is(err, currency.ErrUnknown) {
		t.Errorf("a repository serving no index answers %v, want it unknown", err)
	}
}

// apt is a repository the pass reads: what it serves at each path, and every
// path asked for.
type apt struct {
	mu     sync.Mutex
	serve  map[string]string
	status int
	// failing is a path every request under which is answered 503.
	failing string
	// answering is a status a path is answered with.
	answering map[string]int
	asked     []string
}

func (a *apt) handler(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked = append(a.asked, r.URL.Path)
	if a.status != 0 {
		w.WriteHeader(a.status)
		return
	}
	if status, ok := a.answering[r.URL.Path]; ok {
		w.WriteHeader(status)
		return
	}
	if a.failing != "" && strings.HasPrefix(r.URL.Path, a.failing) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body, ok := a.serve[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = io.WriteString(w, body)
}

// deb is a Debian package a build carries and where it says it came from.
type deb struct {
	purl, repository, suite string
}

// seedDebs puts Debian packages in a build, each with what its node states,
// and returns a refresher reading apt indexes from the server.
func seedDebs(t *testing.T, db *database.DB, server *httptest.Server,
	debs []deb) (*currency.Refresher, *fixture.World) {
	t.Helper()
	ctx := t.Context()
	w := fixture.New(t, db)
	build := w.Build.ID
	scan := &ingest.Scan{
		BuildID: build, ContentHash: fmt.Sprintf("debs-%d", time.Now().UnixNano()),
		BuiltAt: time.Now().UTC(), ReceivedAt: time.Now().UTC(),
		ParserVersion: "test", Status: ingest.Accepted,
	}
	if _, err := db.DB.NewInsert().Model(scan).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	for i, each := range debs {
		body, _, _ := strings.Cut(each.purl, "?")
		row := &graph.Component{Identity: "identity-" + body, Purl: body, Name: "deb", Version: "1.0",
			FirstSeenAt: time.Now().UTC()}
		if _, err := db.DB.NewInsert().Model(row).Exec(ctx); err != nil {
			t.Fatalf("seed deb %d: %v", i, err)
		}
		node := &graph.Node{BuildID: build, ComponentID: row.ID, OpenedScanID: scan.ID, Purl: each.purl,
			AptRepository: each.repository, AptSuite: each.suite}
		if _, err := db.DB.NewInsert().Model(node).Exec(ctx); err != nil {
			t.Fatalf("carry deb %d: %v", i, err)
		}
	}
	if _, _, err := setting.NewStore(db.DB).Change(ctx, setting.UpstreamCurrency, setting.On); err != nil {
		t.Fatal(err)
	}
	r := currency.NewRefresher(db.DB, slog.New(slog.NewTextHandler(io.Discard, nil)), "the-only-replica",
		currency.Ours{}, outward.Excluded{})
	r.Pause = 0
	r.Index = func(string) currency.Asker { return nil }
	r.Apt.Client.Transport = outwardtest.Hosted(server.Listener.Addr().String(), server.Client().Transport)
	return r, w
}

const docker = "https://download.docker.com/linux/debian"

func TestAPackageFromAThirdPartyAptRepositoryIsAskedAboutInItsIndexOnceAPass(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		repo := &apt{serve: map[string]string{
			"/linux/debian/dists/bookworm/stable/binary-amd64/Packages": "Package: containerd.io\nVersion: 1.7.28-1\n\n" +
				"Package: docker-ce\nVersion: 5:28.0.1-1~debian.12~bookworm\n",
		}}
		server := httptest.NewTLSServer(http.HandlerFunc(repo.handler))
		defer server.Close()
		r, _ := seedDebs(t, db, server, []deb{
			{"pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64", docker, "bookworm/stable"},
			{"pkg:deb/docker/docker-ce@5:28.0.0-1?arch=amd64", docker, "bookworm/stable"},
			{"pkg:deb/docker/docker-buildx-plugin@0.20.0-1?arch=amd64", docker, "bookworm/stable"},
			// Debian's own package states no repository and is not asked
			// about.
			{"pkg:deb/debian/openssl@3.5.6-1?arch=amd64", "", ""},
		})
		if _, err := r.Once(t.Context()); err != nil {
			t.Fatal(err)
		}
		// The compressed index first, then the plain one, for each index
		// read: the architecture's, and `binary-all` for the package the
		// architecture's does not list.
		if want := []string{
			"/linux/debian/dists/bookworm/stable/binary-amd64/Packages.gz",
			"/linux/debian/dists/bookworm/stable/binary-amd64/Packages",
			"/linux/debian/dists/bookworm/stable/binary-all/Packages.gz",
			"/linux/debian/dists/bookworm/stable/binary-all/Packages",
		}; !slices.Equal(repo.asked, want) {
			t.Errorf("the repository was asked for %v, want each index once", repo.asked)
		}
		got := read(t, db)
		for purl, want := range map[string]string{
			"pkg:deb/docker/containerd.io@1.7.27-1": "1.7.28-1",
			"pkg:deb/docker/docker-ce@5:28.0.0-1":   "5:28.0.1-1~debian.12~bookworm",
		} {
			if row := got[purl]; row.Version == nil || *row.Version != want || row.Released != nil {
				t.Errorf("%s holds %v released %v, want %s with no date", purl, row.Version, row.Released, want)
			}
		}
		if row := got["pkg:deb/docker/docker-buildx-plugin@0.20.0-1"]; row.Checked == nil || row.Version != nil {
			t.Errorf("a package its index does not list holds %v checked %v, want asked with no version",
				row.Version, row.Checked)
		}
		if row := got["pkg:deb/debian/openssl@3.5.6-1"]; row.Checked != nil {
			t.Error("Debian's own package was asked about")
		}
	})
}

func TestARepositoryHavingABadDayLeavesItsPackagesDue(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		repo := &apt{status: http.StatusServiceUnavailable}
		server := httptest.NewTLSServer(http.HandlerFunc(repo.handler))
		defer server.Close()
		r, _ := seedDebs(t, db, server, []deb{
			{"pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64", docker, "bookworm/stable"},
			{"pkg:deb/docker/docker-ce@5:28.0.0-1?arch=amd64", docker, "bookworm/stable"},
		})
		if _, err := r.Once(t.Context()); err != nil {
			t.Fatal(err)
		}
		for purl, row := range read(t, db) {
			if row.Checked != nil {
				t.Errorf("%s was recorded as asked although its repository did not answer", purl)
			}
		}
		if len(repo.asked) != 1 {
			t.Errorf("a repository not answering was asked %v, want once a pass", repo.asked)
		}
	})
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Every repository is its own host, so one having a bad day leaves the others
// asked, on every pass it goes on failing.
func TestARepositoryHavingABadDayLeavesTheOthersAsked(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		ctx := t.Context()
		repo := &apt{failing: "/debian/", serve: map[string]string{
			"/linux/debian/dists/bookworm/stable/binary-amd64/Packages": "Package: containerd.io\nVersion: 1.7.28-1\n",
		}}
		server := httptest.NewTLSServer(http.HandlerFunc(repo.handler))
		defer server.Close()
		const dead = "https://apt.dead.example/debian"
		r, _ := seedDebs(t, db, server, []deb{
			{"pkg:deb/dead/one@1.0-1?arch=amd64", dead, "bookworm/main"},
			{"pkg:deb/dead/two@1.0-1?arch=amd64", dead, "bookworm/main"},
			{"pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64", docker, "bookworm/stable"},
		})
		// Docker's package was asked about before, so it sorts after the
		// two never asked about: behind the failing repository's.
		if _, err := db.DB.NewUpdate().TableExpr(`"component"`).
			Set(`"latest_version" = ?`, "1.7.27-1").
			Set(`"latest_checked_at" = ?`, time.Now().Add(-30*24*time.Hour).UTC()).
			Where(`"purl" = ?`, "pkg:deb/docker/containerd.io@1.7.27-1").Exec(ctx); err != nil {
			t.Fatal(err)
		}
		for pass := 1; pass <= 3; pass++ {
			if _, err := r.Once(ctx); err != nil {
				t.Fatal(err)
			}
			got := read(t, db)
			if row := got["pkg:deb/docker/containerd.io@1.7.27-1"]; row.Version == nil || *row.Version != "1.7.28-1" {
				t.Errorf("after pass %d Docker's package holds %s, want what its own repository lists", pass,
					cmp.Or(deref(row.Version), "nothing"))
			}
			for _, purl := range []string{"pkg:deb/dead/one@1.0-1", "pkg:deb/dead/two@1.0-1"} {
				if got[purl].Checked != nil {
					t.Errorf("after pass %d %s was recorded as asked although its repository did not answer", pass, purl)
				}
			}
			repo.mu.Lock()
			failed := 0
			for _, path := range repo.asked {
				if strings.HasPrefix(path, "/debian/") {
					failed++
				}
			}
			repo.mu.Unlock()
			if failed != pass {
				t.Errorf("after pass %d the failing repository was asked %d times, want once a pass", pass, failed)
			}
		}
	})
}

func TestADebianPackageNothingCanAskAboutIsReportedUnreadable(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		server := httptest.NewTLSServer(http.HandlerFunc((&apt{}).handler))
		defer server.Close()
		r, w := seedDebs(t, db, server, []deb{
			{"pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64%2F..", docker, "bookworm/stable"},
			{"pkg:deb/docker/docker-ce@5:28.0.0-1?arch=amd64", docker, "bookworm/stable"},
			// No architecture stated anywhere, and no Release file to list
			// the suite's.
			{"pkg:deb/docker/docker-compose-plugin@2.30.0-1", docker, "bookworm/stable"},
		})
		if _, err := r.Once(t.Context()); err != nil {
			t.Fatal(err)
		}
		rows, _, _, err := currency.Unanswerable(t.Context(), db.DB, everything(t, w), currency.Ours{}, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		why := map[string]currency.Why{}
		for _, row := range rows {
			why[row.Purl] = row.Why
		}
		if why["pkg:deb/docker/containerd.io@1.7.27-1"] != currency.WhyUnreadable {
			t.Errorf("a package stating an architecture outside apt's characters is reported %q, want unreadable",
				why["pkg:deb/docker/containerd.io@1.7.27-1"])
		}
		if why["pkg:deb/docker/docker-compose-plugin@2.30.0-1"] != currency.WhyUnknown {
			t.Errorf("a package stating no architecture in a suite listing none is reported %q, want unknown",
				why["pkg:deb/docker/docker-compose-plugin@2.30.0-1"])
		}
		if why["pkg:deb/docker/docker-ce@5:28.0.0-1"] != currency.WhyUnknown {
			t.Errorf("a package its repository serves no index for is reported %q, want unknown", why["pkg:deb/docker/docker-ce@5:28.0.0-1"])
		}
	})
}

// release is a suite's Release file listing the architectures given.
func release(arches string) string {
	return "Origin: Docker\nSuite: bookworm\nArchitectures: " + arches + "\nComponents: stable\n" +
		"SHA256:\n 0123 456 stable/binary-amd64/Packages\n"
}

// A package stating no architecture is read from every architecture its
// suite's Release file lists and from `binary-all`, and takes the lowest of
// their newest versions, which every architecture has or has passed. A suite
// with no Release file asks about it in no index.
func TestAPackageStatingNoArchitectureTakesTheLowestNewestOfItsSuitesArchitectures(t *testing.T) {
	const dists = "/linux/debian/dists/bookworm/"
	for _, c := range []struct {
		why   string
		serve map[string]string
		want  string
	}{
		{"agreeing architectures", map[string]string{
			dists + "Release":                      release("amd64 arm64"),
			dists + "stable/binary-amd64/Packages": "Package: containerd.io\nVersion: 1.7.28-1\n",
			dists + "stable/binary-arm64/Packages": "Package: containerd.io\nVersion: 1.7.28-1\n",
		}, "1.7.28-1"},
		{"architectures released apart", map[string]string{
			dists + "Release":                      release("amd64 arm64 all"),
			dists + "stable/binary-amd64/Packages": "Package: containerd.io\nVersion: 1.7.29-1\n",
			dists + "stable/binary-arm64/Packages": "Package: containerd.io\nVersion: 1.7.28-1\n",
		}, "1.7.28-1"},
		{"an architecture not listing it", map[string]string{
			dists + "Release":                      release("amd64 arm64"),
			dists + "stable/binary-amd64/Packages": "Package: containerd.io\nVersion: 1.7.29-1\n",
			dists + "stable/binary-arm64/Packages": "Package: runc\nVersion: 1.2.0-1\n",
		}, "1.7.29-1"},
		{"only in binary-all", map[string]string{
			dists + "InRelease":                    release("amd64"),
			dists + "stable/binary-amd64/Packages": "Package: runc\nVersion: 1.2.0-1\n",
			dists + "stable/binary-all/Packages":   "Package: containerd.io\nVersion: 1.7.28-1\n",
		}, "1.7.28-1"},
		{"no Release file", map[string]string{
			dists + "stable/binary-amd64/Packages": "Package: containerd.io\nVersion: 1.7.28-1\n",
		}, ""},
	} {
		t.Run(c.why, func(t *testing.T) {
			dbtest.Each(t, func(t *testing.T, db *database.DB) {
				repo := &apt{serve: c.serve}
				server := httptest.NewTLSServer(http.HandlerFunc(repo.handler))
				defer server.Close()
				r, _ := seedDebs(t, db, server, []deb{
					{"pkg:deb/docker/containerd.io@1.7.27-1", docker, "bookworm/stable"},
				})
				if _, err := r.Once(t.Context()); err != nil {
					t.Fatal(err)
				}
				row := read(t, db)["pkg:deb/docker/containerd.io@1.7.27-1"]
				got := "none"
				if row.Version != nil {
					got = *row.Version
				}
				switch {
				case row.Checked == nil:
					t.Error("the package was left unasked")
				case c.want == "" && row.Version != nil:
					t.Errorf("recorded %s, want no version", got)
				case c.want != "" && (row.Version == nil || *row.Version != c.want):
					t.Errorf("recorded %s, want %s", got, c.want)
				}
				if c.want == "" {
					for _, path := range repo.asked {
						if strings.Contains(path, "/binary-") {
							t.Errorf("an index was read with no architecture listed: %s", path)
						}
					}
				}
			})
		})
	}
}

// A package stating its architecture is read from that architecture's index,
// else from `binary-all`, never from another architecture's.
func TestAPackageStatingItsArchitectureIsReadFromItsIndexElseBinaryAll(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		const dists = "/linux/debian/dists/bookworm/"
		repo := &apt{serve: map[string]string{
			dists + "Release":                      release("amd64 arm64"),
			dists + "stable/binary-amd64/Packages": "Package: runc\nVersion: 1.2.0-1\n",
			dists + "stable/binary-arm64/Packages": "Package: containerd.io\nVersion: 1.7.29-1\n\n" +
				"Package: docker-ce\nVersion: 5:28.0.2-1\n",
			dists + "stable/binary-all/Packages": "Package: containerd.io\nVersion: 1.7.28-1\n\n" +
				"Package: docker-ce\nVersion: 5:28.0.1-1\n",
		}}
		server := httptest.NewTLSServer(http.HandlerFunc(repo.handler))
		defer server.Close()
		r, _ := seedDebs(t, db, server, []deb{
			{"pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64", docker, "bookworm/stable"},
			// Listed by its own architecture and by binary-all: its own
			// architecture's version stands.
			{"pkg:deb/docker/docker-ce@5:28.0.0-1?arch=arm64", docker, "bookworm/stable"},
		})
		if _, err := r.Once(t.Context()); err != nil {
			t.Fatal(err)
		}
		got := read(t, db)
		if row := got["pkg:deb/docker/containerd.io@1.7.27-1"]; row.Version == nil || *row.Version != "1.7.28-1" {
			t.Errorf("recorded %v, want binary-all's 1.7.28-1", row.Version)
		}
		if row := got["pkg:deb/docker/docker-ce@5:28.0.0-1"]; row.Version == nil || *row.Version != "5:28.0.2-1" {
			t.Errorf("recorded %v, want binary-arm64's 5:28.0.2-1", row.Version)
		}
		for _, path := range repo.asked {
			if strings.HasSuffix(path, "Release") {
				t.Errorf("read %s for packages stating their architecture", path)
			}
		}
	})
}

// A package of architecture `all` is read from `binary-all` and from each
// architecture its suite lists, since a repository may list it only there.
func TestAPackageOfArchitectureAllIsReadWhereverItsRepositoryListsIt(t *testing.T) {
	const dists = "/linux/debian/dists/bookworm/"
	for why, serve := range map[string]map[string]string{
		"under each architecture": {
			dists + "Release":                      release("amd64 arm64"),
			dists + "stable/binary-amd64/Packages": "Package: docker-ce-rootless-extras\nVersion: 5:28.0.1-1\n",
			dists + "stable/binary-arm64/Packages": "Package: docker-ce-rootless-extras\nVersion: 5:28.0.1-1\n",
		},
		"in binary-all with no Release file": {
			dists + "stable/binary-all/Packages": "Package: docker-ce-rootless-extras\nVersion: 5:28.0.1-1\n",
		},
	} {
		t.Run(why, func(t *testing.T) {
			dbtest.Each(t, func(t *testing.T, db *database.DB) {
				server := httptest.NewTLSServer(http.HandlerFunc((&apt{serve: serve}).handler))
				defer server.Close()
				r, _ := seedDebs(t, db, server, []deb{
					{"pkg:deb/docker/docker-ce-rootless-extras@5:28.0.0-1?arch=all", docker, "bookworm/stable"},
				})
				if _, err := r.Once(t.Context()); err != nil {
					t.Fatal(err)
				}
				if row := read(t, db)["pkg:deb/docker/docker-ce-rootless-extras@5:28.0.0-1"]; row.Version == nil ||
					*row.Version != "5:28.0.1-1" {
					t.Errorf("recorded %v, want 5:28.0.1-1", row.Version)
				}
			})
		})
	}
}

// A Release file is a third party's document: the architectures it lists are
// bounded in number and in the characters an index's path may hold.
func TestASuitesArchitecturesAreBoundedAndReadFromItsReleaseFile(t *testing.T) {
	arches, err := currency.ParseRelease(strings.NewReader(release("amd64 all arm64 amd64")))
	if err != nil || !slices.Equal(arches, []string{"amd64", "arm64"}) {
		t.Errorf("read %v (%v), want amd64 and arm64", arches, err)
	}
	var many []string
	for i := range 17 {
		many = append(many, fmt.Sprintf("arch%d", i))
	}
	for why, listed := range map[string]string{
		"more architectures than the bound": strings.Join(many, " "),
		"a word naming another place":       "amd64 ../x",
	} {
		if _, err := currency.ParseRelease(strings.NewReader(release(listed))); err == nil {
			t.Errorf("%s: read", why)
		}
	}
}

// A suite's Release file is read once a pass, however many of its packages
// state no architecture.
func TestASuitesReleaseFileIsReadOnceAPass(t *testing.T) {
	dbtest.Each(t, func(t *testing.T, db *database.DB) {
		const dists = "/linux/debian/dists/bookworm/"
		repo := &apt{serve: map[string]string{
			dists + "Release": release("amd64"),
			dists + "stable/binary-amd64/Packages": "Package: containerd.io\nVersion: 1.7.28-1\n\n" +
				"Package: docker-ce\nVersion: 5:28.0.1-1\n",
		}}
		server := httptest.NewTLSServer(http.HandlerFunc(repo.handler))
		defer server.Close()
		r, _ := seedDebs(t, db, server, []deb{
			{"pkg:deb/docker/containerd.io@1.7.27-1", docker, "bookworm/stable"},
			{"pkg:deb/docker/docker-ce@5:28.0.0-1", docker, "bookworm/stable"},
		})
		if _, err := r.Once(t.Context()); err != nil {
			t.Fatal(err)
		}
		got := read(t, db)
		for purl, want := range map[string]string{
			"pkg:deb/docker/containerd.io@1.7.27-1": "1.7.28-1",
			"pkg:deb/docker/docker-ce@5:28.0.0-1":   "5:28.0.1-1",
		} {
			if row := got[purl]; row.Version == nil || *row.Version != want {
				t.Errorf("%s recorded %v, want %s", purl, row.Version, want)
			}
		}
		if n := slices.Index(repo.asked, dists+"Release"); n < 0 ||
			slices.Index(repo.asked[n+1:], dists+"Release") >= 0 {
			t.Errorf("the repository was asked for %v, want its Release file once", repo.asked)
		}
	})
}

// A file asked for on the chance it exists, answered 403 as an object store
// answers for a missing one, is absent: `binary-all` leaves what the
// architectures answered standing, and `Release` gives way to `InRelease`.
func TestAForbiddenSpeculativeFileIsAbsent(t *testing.T) {
	const dists = "/linux/debian/dists/bookworm/"
	for why, repo := range map[string]*apt{
		"binary-all forbidden": {
			serve: map[string]string{
				dists + "Release":                      release("amd64"),
				dists + "stable/binary-amd64/Packages": "Package: containerd.io\nVersion: 1.7.28-1\n",
			},
			answering: map[string]int{
				dists + "stable/binary-all/Packages.gz": http.StatusForbidden,
				dists + "stable/binary-all/Packages":    http.StatusForbidden,
			},
		},
		"Release forbidden": {
			serve: map[string]string{
				dists + "InRelease":                    release("amd64"),
				dists + "stable/binary-amd64/Packages": "Package: containerd.io\nVersion: 1.7.28-1\n",
			},
			answering: map[string]int{dists + "Release": http.StatusForbidden},
		},
	} {
		t.Run(why, func(t *testing.T) {
			dbtest.Each(t, func(t *testing.T, db *database.DB) {
				server := httptest.NewTLSServer(http.HandlerFunc(repo.handler))
				defer server.Close()
				r, _ := seedDebs(t, db, server, []deb{
					{"pkg:deb/docker/containerd.io@1.7.27-1", docker, "bookworm/stable"},
				})
				if _, err := r.Once(t.Context()); err != nil {
					t.Fatal(err)
				}
				if row := read(t, db)["pkg:deb/docker/containerd.io@1.7.27-1"]; row.Version == nil ||
					*row.Version != "1.7.28-1" {
					t.Errorf("recorded %v, want 1.7.28-1", row.Version)
				}
			})
		})
	}
}

// A Release file past its bound is refused, never read to the end.
func TestAReleaseFilePastItsBoundIsRefused(t *testing.T) {
	currency.ReleaseBound(t, 1<<10)
	body := release("amd64") + strings.Repeat(" 0123 456 stable/binary-amd64/Packages\n", 1<<10/32+1)
	server := httptest.NewTLSServer(http.HandlerFunc((&apt{serve: map[string]string{
		"/linux/debian/dists/bookworm/Release": body,
	}}).handler))
	defer server.Close()
	indexes := currency.NewAptIndexes(outward.Excluded{})
	indexes.Client.Transport = outwardtest.Hosted(server.Listener.Addr().String(), server.Client().Transport)
	index := currency.AptIndex{Repository: docker, Suite: "bookworm"}
	if _, err := indexes.Architectures(t.Context(), index); !errors.Is(err, currency.ErrUnaskable) {
		t.Errorf("a Release file past its bound answered %v, want it refused", err)
	}
	currency.ReleaseBound(t, int64(len(body)))
	if arches, err := indexes.Architectures(t.Context(), index); err != nil || !slices.Equal(arches, []string{"amd64"}) {
		t.Errorf("a Release file at its bound read %v (%v), want amd64", arches, err)
	}
}
