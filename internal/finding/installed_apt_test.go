// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/currency"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/outward"
	"github.com/nexthop-ai/openpsirt/internal/outward/outwardtest"
	"github.com/nexthop-ai/openpsirt/internal/sbom"
	"github.com/nexthop-ai/openpsirt/internal/setting"
)

// aptImage is an image whose inventory states where a package from a
// third-party apt repository came from: a distribution reference naming the
// repository, its suite and component in the comment. Debian's own
// package states no repository. Both packages carry the architecture the apt
// index is read for.
const aptImage = `{"bomFormat":"CycloneDX","specVersion":"1.6",
"metadata":{"component":{"type":"operating-system","name":"image","version":"1.0","bom-ref":"root"}},
"components":[
 {"type":"library","name":"containerd.io","version":"1.7.27-1","bom-ref":"d-containerd",
  "purl":"pkg:deb/docker/containerd.io@1.7.27-1?arch=amd64","supplier":{"name":"Docker"},
  "externalReferences":[{"type":"distribution","url":"https://download.docker.com/linux/debian","comment":"bookworm/stable"}]},
 {"type":"application","name":"runc","version":"1.2.5","bom-ref":"runc"},
 {"type":"library","name":"golang.org/x/net","version":"v0.20.0","purl":"pkg:golang/golang.org/x/net@v0.20.0","bom-ref":"g-net"},
 {"type":"library","name":"python3-urllib3","version":"2.3.0-3","bom-ref":"d-urllib3",
  "purl":"pkg:deb/debian/python3-urllib3@2.3.0-3?arch=all&distro=debian-13","supplier":{"name":"Debian"}},
 {"type":"library","name":"urllib3","version":"2.3.0","purl":"pkg:pypi/urllib3@2.3.0","bom-ref":"p-urllib3"}
],
"dependencies":[
 {"ref":"root","dependsOn":["d-containerd","d-urllib3"]},
 {"ref":"d-containerd","dependsOn":["runc"]},
 {"ref":"runc","dependsOn":["g-net"]},
 {"ref":"d-urllib3","dependsOn":["p-urllib3"]}
]}`

// dockerIndex is Docker's index for bookworm's stable component on amd64,
// listing a newer containerd.io than the image installed.
const dockerIndex = `Package: containerd.io
Version: 1.7.27-1
Architecture: amd64

Package: containerd.io
Version: 1.7.28-1
Architecture: amd64
Description: An open and reliable container runtime
 continued on a line of its own

Package: docker-ce
Version: 5:28.0.1-1~debian.12~bookworm
Architecture: amd64
`

// aptRepository serves an index at the path Docker's repository holds it,
// compressed, and counts every request.
type aptRepository struct {
	server *httptest.Server
	mu     sync.Mutex
	paths  []string
	index  string
}

func newAptRepository(t *testing.T, index string) *aptRepository {
	t.Helper()
	repo := &aptRepository{index: index}
	repo.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		repo.mu.Lock()
		repo.paths = append(repo.paths, r.URL.Path)
		index := repo.index
		repo.mu.Unlock()
		if r.URL.Path != "/linux/debian/dists/bookworm/stable/binary-amd64/Packages.gz" {
			http.NotFound(w, r)
			return
		}
		var packed bytes.Buffer
		zipped := gzip.NewWriter(&packed)
		_, _ = zipped.Write([]byte(index))
		_ = zipped.Close()
		_, _ = w.Write(packed.Bytes())
	}))
	t.Cleanup(repo.server.Close)
	return repo
}

// serving replaces the index the repository serves.
func (r *aptRepository) serving(index string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.index = index
}

func (r *aptRepository) requested() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.paths...)
}

// asking is the upstream-currency pass, turned on, reading apt indexes from
// the repository and asking no other index.
func (f *fixture) asking(t *testing.T, repo *aptRepository) *currency.Refresher {
	t.Helper()
	if _, _, err := setting.NewStore(f.db.DB).Change(t.Context(), setting.UpstreamCurrency, setting.On); err != nil {
		t.Fatal(err)
	}
	r := currency.NewRefresher(f.db.DB, slog.New(slog.NewTextHandler(io.Discard, nil)),
		"the-only-replica", currency.Ours{}, outward.Excluded{})
	r.Pause = 0
	r.Index = func(string) currency.Asker { return nil }
	// The guarded client, with its connections sent to the local server.
	r.Apt.Client = outward.Open(time.Minute, outward.Excluded{})
	r.Apt.Client.Transport = outwardtest.Hosted(repo.server.Listener.Addr().String(),
		repo.server.Client().Transport)
	return r
}

// aptScan is what a scan of the image reports: an issue in the Go module
// inside the program Docker's package installed, and one in urllib3 beneath
// Debian's package, neither of which the package carries.
func aptScan() []finding.Reported {
	net := found(inProgram, graph.Described{Purl: "pkg:golang/golang.org/x/net@v0.20.0",
		Name: "golang.org/x/net", Version: "v0.20.0"})
	net.FixedIn = "0.23.0"
	py := found(onChildOnly, urllib3)
	py.FixedIn = "2.6.0"
	return []finding.Reported{net, py}
}

// fixedAt is each open finding's date a fix became available and deadline,
// by issue.
func (f *fixture) fixedAt(t *testing.T) map[string][2]*time.Time {
	t.Helper()
	var rows []struct {
		Issue   string     `bun:"issue"`
		FixedAt *time.Time `bun:"fixed_at"`
		DueAt   *time.Time `bun:"due_at"`
	}
	if err := f.db.DB.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`).
		ColumnExpr(`"v"."identifier" AS "issue", "f"."fixed_at", "f"."due_at"`).
		Where(`"f"."build_id" = ?`, f.build).
		Where(`"f"."closed_at" IS NULL`).
		Scan(t.Context(), &rows); err != nil {
		t.Fatal(err)
	}
	out := map[string][2]*time.Time{}
	for _, row := range rows {
		out[row.Issue] = [2]*time.Time{row.FixedAt, row.DueAt}
	}
	return out
}

func TestAFindingWaitingOnItsPackageTakesTheNewerVersionItsAptRepositoryLists(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		doc, err := sbom.Read(strings.NewReader(aptImage), sbom.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		f.shipped(t, doc.Snapshot(graph.Described{Name: "image", Version: "1.0"}))
		f.namingNone(t)

		repo := newAptRepository(t, dockerIndex)
		if _, err := f.asking(t, repo).Once(ctx); err != nil {
			t.Fatal(err)
		}
		// One index read for Docker's package, and nothing asked for
		// Debian's, which names no repository.
		if got := repo.requested(); len(got) != 1 {
			t.Errorf("the repository was asked for %v, want its one index", got)
		}

		f.applied(t, aptScan()...)
		got := f.judgedRows(t)
		if row := got[[3]string{inProgram, "golang.org/x/net", "runc"}]; row.state != finding.FixedUpstream ||
			row.fixed != "containerd.io 1.7.28-1" || !row.dueSet {
			t.Errorf("the module inside Docker's package is %s, fixed in %q, deadline %v; "+
				"want fixed in containerd.io 1.7.28-1 with a deadline", row.state, row.fixed, row.dueSet)
		}
		if row := got[[3]string{onChildOnly, "urllib3", "python3-urllib3"}]; row.state != finding.FixAwaitingPackage ||
			row.fixed != "" || row.dueSet {
			t.Errorf("urllib3 beneath Debian's package is %s, fixed in %q, deadline %v; "+
				"want it waiting on its package with no deadline", row.state, row.fixed, row.dueSet)
		}

		// Fixable: the package's version is a version to take.
		listed, _, err := f.store.Groups(ctx, f.holding(t, access.PublicRead), f.scope, 50, 0,
			finding.Filter{HasFix: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(listed) != 1 || listed[0].Vulnerability != inProgram {
			t.Errorf("the fixable list holds %+v, want the module inside Docker's package alone", listed)
		}

		// The upgrade to take is the package's, at its version, and the
		// component's own candidates name it.
		upgrades, _, err := f.store.PlannedUpgrades(ctx, f.holding(t, access.PublicRead), f.scope, 50, 0, finding.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(upgrades) != 1 || upgrades[0].To != "1.7.28-1" || upgrades[0].Package != "containerd.io" {
			t.Errorf("the planned upgrades are %+v, want one to containerd.io 1.7.28-1", upgrades)
		}
		components, _, err := f.store.ComponentGroups(ctx, f.holding(t, access.PublicRead), f.scope, 50, 0, finding.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		var candidates []finding.Candidate
		for _, group := range components {
			if group.Component == "golang.org/x/net" {
				candidates = group.Upgrades
			}
		}
		if len(candidates) != 1 || candidates[0].To != "1.7.28-1" || candidates[0].Package != "containerd.io" ||
			!candidates[0].Ordered {
			t.Errorf("the module's candidates are %+v, want containerd.io 1.7.28-1, ordered", candidates)
		}

		// The component's screen lists the component's own versions alone:
		// a newer version of its installing package is no version of it.
		builds, err := f.store.AcrossBuilds(ctx, f.holding(t, access.PublicRead), f.wholeProduct(), "golang.org/x/net")
		if err != nil {
			t.Fatal(err)
		}
		if len(builds) == 0 {
			t.Fatal("no build holds the module")
		}
		for _, build := range builds {
			if build.Issues == 0 {
				t.Errorf("the module's build counts no issue open, want the one under runc")
			}
			for _, candidate := range build.Upgrades {
				if candidate.To == "1.7.28-1" {
					t.Errorf("the module's builds offer containerd.io's 1.7.28-1 as a version of the module")
				}
			}
		}

		// A later run dates the fix from the first run that saw a newer
		// package, so the deadline stays where it was, the newest version
		// having moved on meanwhile or not.
		first := f.fixedAt(t)[inProgram]
		f.applied(t, aptScan()...)
		again := f.fixedAt(t)[inProgram]
		if first[0] == nil || again[0] == nil || !first[0].Equal(*again[0]) ||
			first[1] == nil || again[1] == nil || !first[1].Equal(*again[1]) {
			t.Errorf("the fix was dated %v due %v, then %v due %v; want both unmoved",
				first[0], first[1], again[0], again[1])
		}
		repo.serving(strings.Replace(dockerIndex, "Version: 1.7.28-1", "Version: 1.7.29-1", 1))
		later := f.asking(t, repo)
		later.Now = func() time.Time { return time.Now().Add(30 * 24 * time.Hour) }
		if _, err := later.Once(ctx); err != nil {
			t.Fatal(err)
		}
		f.applied(t, aptScan()...)
		if row := f.judgedRows(t)[[3]string{inProgram, "golang.org/x/net", "runc"}]; row.fixed != "containerd.io 1.7.29-1" {
			t.Errorf("after the repository listed 1.7.29-1 the module is fixed in %q", row.fixed)
		}
		// A version only the Debian ordering reads, an epoch before it, is a
		// candidate it orders.
		repo.serving(strings.Replace(dockerIndex, "Version: 1.7.28-1", "Version: 1:1.7.30-1", 1))
		epoch := f.asking(t, repo)
		epoch.Now = func() time.Time { return time.Now().Add(60 * 24 * time.Hour) }
		if _, err := epoch.Once(ctx); err != nil {
			t.Fatal(err)
		}
		f.applied(t, aptScan()...)
		components, _, err = f.store.ComponentGroups(ctx, f.holding(t, access.PublicRead), f.scope, 50, 0, finding.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		candidates = nil
		for _, group := range components {
			if group.Component == "golang.org/x/net" {
				candidates = group.Upgrades
			}
		}
		if len(candidates) != 1 || candidates[0].To != "1:1.7.30-1" || !candidates[0].Ordered {
			t.Errorf("with an epoch listed the module's candidates are %+v, want 1:1.7.30-1, ordered", candidates)
		}
		moved := f.fixedAt(t)[inProgram]
		if moved[0] == nil || !first[0].Equal(*moved[0]) || moved[1] == nil || !first[1].Equal(*moved[1]) {
			t.Errorf("the fix was dated %v due %v, then %v due %v once later versions were listed; want both unmoved",
				first[0], first[1], moved[0], moved[1])
		}
	})
}

func TestAPackageItsRepositoryListsNoNewerVersionOfLeavesItsFindingWaiting(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		doc, err := sbom.Read(strings.NewReader(aptImage), sbom.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		f.shipped(t, doc.Snapshot(graph.Described{Name: "image", Version: "1.0"}))
		f.namingNone(t)
		repo := newAptRepository(t, "Package: containerd.io\nVersion: 1.7.27-1\n")
		if _, err := f.asking(t, repo).Once(ctx); err != nil {
			t.Fatal(err)
		}
		f.applied(t, aptScan()...)
		if row := f.judgedRows(t)[[3]string{inProgram, "golang.org/x/net", "runc"}]; row.state != finding.FixAwaitingPackage ||
			row.fixed != "" || row.dueSet {
			t.Errorf("with the version installed the newest listed, the module is %s, fixed in %q, deadline %v; "+
				"want it waiting on its package", row.state, row.fixed, row.dueSet)
		}
	})
}

func TestTheDistributionsRecordIsAskedBeforeANewerPackage(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		doc, err := sbom.Read(strings.NewReader(aptImage), sbom.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		f.shipped(t, doc.Snapshot(graph.Described{Name: "image", Version: "1.0"}))
		if err := catalog.NewStore(f.db.DB).SetOwnPackages(ctx, f.productID, []string{}); err != nil {
			t.Fatal(err)
		}
		repo := newAptRepository(t, dockerIndex)
		if _, err := f.asking(t, repo).Once(ctx); err != nil {
			t.Fatal(err)
		}
		f.store.Distributing(&distribution{says: func(installer graph.Component, _ []string) string {
			if installer.Name == "containerd.io" {
				return debianFixed
			}
			return ""
		}})
		f.applied(t, aptScan()...)
		at := [3]string{inProgram, "golang.org/x/net", "runc"}
		if _, open := f.judgedRows(t)[at]; open {
			t.Errorf("%v is open although the record says the package installed is fixed", at)
		}
	})
}

// The epoch a producer leaves out of the version installed is read as the
// newest's, so the same release is not taken for an older one.
func TestAPackageStatingNoEpochIsComparedAtItsRepositorysEpoch(t *testing.T) {
	for _, c := range []struct {
		installed, newest, want string
	}{
		{"28.0.1-1~debian.12~bookworm", "5:28.0.1-1~debian.12~bookworm", ""},
		{"28.0.0-1~debian.12~bookworm", "5:28.0.1-1~debian.12~bookworm", "5:28.0.1-1~debian.12~bookworm"},
		{"5:28.0.1-1~debian.12~bookworm", "5:28.0.1-1~debian.12~bookworm", ""},
		{"1.7.27-1", "1.7.27-1", ""},
		{"1.7.27-1", "1.7.26-1", ""},
		{"1.7.27-1", "not a version", ""},
	} {
		newest := c.newest
		got := finding.PackageToTake(graph.Component{Purl: "pkg:deb/docker/docker-ce@" + c.installed,
			Name: "docker-ce", Version: c.installed, LatestVersion: &newest})
		if got != c.want {
			t.Errorf("%s installed with %s listed takes %q, want %q", c.installed, c.newest, got, c.want)
		}
	}
	newest := "2.0"
	if got := finding.PackageToTake(graph.Component{Purl: "pkg:pypi/urllib3@1.0",
		Name: "urllib3", Version: "1.0", LatestVersion: &newest}); got != "" {
		t.Errorf("a Python package takes %q from its index, want nothing: only a Debian package has a package to take", got)
	}
}

// The newest version is held on the component every build shares, so a build
// whose own node states no repository for the package takes none of it.
func TestABuildStatingNoAptRepositoryTakesNoNewerPackage(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		stating, err := sbom.Read(strings.NewReader(aptImage), sbom.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		f.shipped(t, stating.Snapshot(graph.Described{Name: "image", Version: "1.0"}))
		f.namingNone(t)
		repo := newAptRepository(t, dockerIndex)
		if _, err := f.asking(t, repo).Once(ctx); err != nil {
			t.Fatal(err)
		}
		silent := strings.Replace(aptImage,
			`"externalReferences":[{"type":"distribution","url":"https://download.docker.com/linux/debian","comment":"bookworm/stable"}]`,
			`"externalReferences":[]`, 1)
		if silent == aptImage {
			t.Fatal("the image states no repository to leave out")
		}
		unstated, err := sbom.Read(strings.NewReader(silent), sbom.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		f.shipped(t, unstated.Snapshot(graph.Described{Name: "image", Version: "1.0"}))
		f.applied(t, aptScan()...)
		if row := f.judgedRows(t)[[3]string{inProgram, "golang.org/x/net", "runc"}]; row.state != finding.FixAwaitingPackage ||
			row.fixed != "" {
			t.Errorf("with the build stating no repository the module is %s, fixed in %q; want it waiting on its package",
				row.state, row.fixed)
		}
	})
}

// A component judged through a package at one occurrence and on its own at
// another names two fixes: a version of the package and one of its own. A row
// over both names neither, as a row whose occurrences disagree about whether
// upstream fixed it does, and never a version of one beside the other's name.
func TestARowWhoseOccurrencesNameDifferentPackagesNamesNoFix(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		twice := strings.Replace(aptImage, `{"ref":"root","dependsOn":["d-containerd","d-urllib3"]}`,
			`{"ref":"root","dependsOn":["d-containerd","d-urllib3","g-net"]}`, 1)
		if twice == aptImage {
			t.Fatal("the image gained no second occurrence")
		}
		doc, err := sbom.Read(strings.NewReader(twice), sbom.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		f.shipped(t, doc.Snapshot(graph.Described{Name: "image", Version: "1.0"}))
		f.namingNone(t)
		repo := newAptRepository(t, dockerIndex)
		if _, err := f.asking(t, repo).Once(ctx); err != nil {
			t.Fatal(err)
		}
		f.applied(t, aptScan()...)

		// Each occurrence holds its own fix.
		got := f.judgedRows(t)
		if row := got[[3]string{inProgram, "golang.org/x/net", "runc"}]; row.fixed != "containerd.io 1.7.28-1" {
			t.Fatalf("the module under runc is fixed in %q, want containerd.io 1.7.28-1", row.fixed)
		}
		if row := got[[3]string{inProgram, "golang.org/x/net", ""}]; row.fixed != "0.23.0" {
			t.Fatalf("the module on its own is fixed in %q, want its own 0.23.0", row.fixed)
		}

		reader := f.holding(t, access.PublicRead)
		listed, _, err := f.store.Groups(ctx, reader, f.scope, 50, 0, finding.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, group := range listed {
			if group.Vulnerability == inProgram && (group.FixedIn != "" || group.FixedPackage != "") {
				t.Errorf("the list names the fix %q of %q, want none", group.FixedIn, group.FixedPackage)
			}
		}
		sightings, _, _, err := f.store.Everywhere(ctx, reader, f.issueID(t, inProgram), 50)
		if err != nil {
			t.Fatal(err)
		}
		if len(sightings) == 0 {
			t.Fatal("the issue is nowhere")
		}
		for _, row := range sightings {
			if row.FixedIn != "" || row.FixedPackage != "" {
				t.Errorf("everywhere names the fix %q of %q, want none", row.FixedIn, row.FixedPackage)
			}
		}
		at, _, _, err := f.store.AtComponent(ctx, reader, f.build, f.componentID(t, "golang.org/x/net"), "", 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(at) == 0 {
			t.Fatal("nothing is open at the module")
		}
		for _, row := range at {
			if row.FixedIn != "" || row.FixedPackage != "" {
				t.Errorf("the component names the fix %q of %q, want none", row.FixedIn, row.FixedPackage)
			}
		}
		detail, err := f.store.Detail(ctx, reader, f.build, f.issueID(t, inProgram), f.componentID(t, "golang.org/x/net"))
		if err != nil {
			t.Fatal(err)
		}
		if detail.FixedIn != "" || detail.FixedPackage != "" {
			t.Errorf("the finding names the fix %q of %q, want none", detail.FixedIn, detail.FixedPackage)
		}
	})
}

// The architecture is read from the comment where the package identifier
// states none, as an apt source line states it. A package stating it nowhere,
// in a suite whose repository serves no Release file, is read from no index:
// its finding waits on its package as before, and the pass and the scan
// carry on.
func TestAPackagesArchitectureIsReadFromItsCommentAndItsAbsenceAsksNothing(t *testing.T) {
	const ref = `"comment":"bookworm/stable"`
	unqualified := strings.Replace(aptImage, "containerd.io@1.7.27-1?arch=amd64", "containerd.io@1.7.27-1", 1)
	if unqualified == aptImage || !strings.Contains(unqualified, ref) {
		t.Fatal("the image's package states no qualifier to leave out")
	}
	for _, c := range []struct {
		why, image string
		asked      bool
	}{
		{"the comment's architecture", strings.Replace(unqualified, ref, `"comment":"bookworm/stable amd64"`, 1), true},
		{"no architecture anywhere", unqualified, false},
	} {
		t.Run(c.why, func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				ctx := t.Context()
				doc, err := sbom.Read(strings.NewReader(c.image), sbom.Limits{})
				if err != nil {
					t.Fatal(err)
				}
				f.shipped(t, doc.Snapshot(graph.Described{Name: "image", Version: "1.0"}))
				f.namingNone(t)
				repo := newAptRepository(t, dockerIndex)
				if _, err := f.asking(t, repo).Once(ctx); err != nil {
					t.Fatalf("the pass failed: %v", err)
				}
				indexed := false
				for _, path := range repo.requested() {
					indexed = indexed || strings.Contains(path, "/binary-")
				}
				if indexed != c.asked {
					t.Errorf("the repository was asked for %v, want an index read %v", repo.requested(), c.asked)
				}
				f.applied(t, aptScan()...)
				row := f.judgedRows(t)[[3]string{inProgram, "golang.org/x/net", "runc"}]
				switch {
				case c.asked && (row.state != finding.FixedUpstream || row.fixed != "containerd.io 1.7.28-1"):
					t.Errorf("the module is %s, fixed in %q; want containerd.io 1.7.28-1", row.state, row.fixed)
				case !c.asked && (row.state != finding.FixAwaitingPackage || row.fixed != "" || row.dueSet):
					t.Errorf("the module is %s, fixed in %q, deadline %v; want it waiting on its package",
						row.state, row.fixed, row.dueSet)
				}
			})
		})
	}
}
