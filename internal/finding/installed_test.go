// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/sbom"
)

// A component an operating system package built elsewhere installed is judged
// through that package (REQ-31). The image these tests ship holds each case
// once:
//
//	python3-urllib3 (deb)  -> urllib3 (pypi)
//	containerd.io (deb)    -> runc (a program) -> golang.org/x/net (golang)
//	sonic-utilities (deb, the product's own) -> click (pypi)
//	python3-requests (deb) -> requests (pypi), which sonic-cfggen, a program
//	the root holds, also pulls in
var (
	urllib3Deb = graph.Described{Purl: "pkg:deb/debian/python3-urllib3@2.3.0-3", Name: "python3-urllib3", Version: "2.3.0-3"}
	urllib3    = graph.Described{Purl: "pkg:pypi/urllib3@2.3.0", Name: "urllib3", Version: "2.3.0"}
	containerd = graph.Described{Purl: "pkg:deb/docker/containerd.io@1.7.27-1", Name: "containerd.io", Version: "1.7.27-1"}
	xnet       = graph.Described{Purl: "pkg:golang/golang.org/x/net@v0.20.0", Name: "golang.org/x/net", Version: "v0.20.0"}
	click      = graph.Described{Purl: "pkg:pypi/click@8.0.0", Name: "click", Version: "8.0.0"}
	requests   = graph.Described{Purl: "pkg:pypi/requests@2.31.0", Name: "requests", Version: "2.31.0"}
)

const (
	onBoth         = "CVE-2025-66471" // urllib3 and the deb that installs it
	onChildOnly    = "CVE-2026-97001" // urllib3 alone
	inProgram      = "CVE-2026-97002" // golang.org/x/net inside runc
	underOwn       = "CVE-2026-97003" // click under the product's own package
	twoWaysReached = "CVE-2026-97004" // requests, from the root and from a deb
)

// installedImage is the image as a CycloneDX document: in the dependencies
// array, or as components nested inside the one that installs them.
func installedImage(nested bool) string {
	if nested {
		return `{"bomFormat":"CycloneDX","specVersion":"1.6",
"metadata":{"component":{"type":"operating-system","name":"sonic","version":"1.0","bom-ref":"root"}},
"components":[
 {"type":"library","name":"python3-urllib3","version":"2.3.0-3","purl":"pkg:deb/debian/python3-urllib3@2.3.0-3",
  "components":[{"type":"library","name":"urllib3","version":"2.3.0","purl":"pkg:pypi/urllib3@2.3.0"}]},
 {"type":"library","name":"containerd.io","version":"1.7.27-1","purl":"pkg:deb/docker/containerd.io@1.7.27-1",
  "components":[{"type":"application","name":"runc","version":"1.2.5",
   "components":[{"type":"library","name":"golang.org/x/net","version":"v0.20.0","purl":"pkg:golang/golang.org/x/net@v0.20.0"}]}]},
 {"type":"library","name":"sonic-utilities","version":"1.2","purl":"pkg:deb/sonic/sonic-utilities@1.2",
  "components":[{"type":"library","name":"click","version":"8.0.0","purl":"pkg:pypi/click@8.0.0"}]},
 {"type":"library","name":"python3-requests","version":"2.31.0-1","purl":"pkg:deb/debian/python3-requests@2.31.0-1",
  "components":[{"type":"library","name":"requests","version":"2.31.0","purl":"pkg:pypi/requests@2.31.0"}]},
 {"type":"application","name":"sonic-cfggen","version":"1.0",
  "components":[{"type":"library","name":"requests","version":"2.31.0","purl":"pkg:pypi/requests@2.31.0"}]}
]}`
	}
	return `{"bomFormat":"CycloneDX","specVersion":"1.6",
"metadata":{"component":{"type":"operating-system","name":"sonic","version":"1.0","bom-ref":"root"}},
"components":[
 {"type":"library","name":"python3-urllib3","version":"2.3.0-3","purl":"pkg:deb/debian/python3-urllib3@2.3.0-3","bom-ref":"d-urllib3"},
 {"type":"library","name":"urllib3","version":"2.3.0","purl":"pkg:pypi/urllib3@2.3.0","bom-ref":"p-urllib3"},
 {"type":"library","name":"containerd.io","version":"1.7.27-1","purl":"pkg:deb/docker/containerd.io@1.7.27-1","bom-ref":"d-containerd"},
 {"type":"application","name":"runc","version":"1.2.5","bom-ref":"runc"},
 {"type":"library","name":"golang.org/x/net","version":"v0.20.0","purl":"pkg:golang/golang.org/x/net@v0.20.0","bom-ref":"g-net"},
 {"type":"library","name":"sonic-utilities","version":"1.2","purl":"pkg:deb/sonic/sonic-utilities@1.2","bom-ref":"d-utilities"},
 {"type":"library","name":"click","version":"8.0.0","purl":"pkg:pypi/click@8.0.0","bom-ref":"p-click"},
 {"type":"library","name":"python3-requests","version":"2.31.0-1","purl":"pkg:deb/debian/python3-requests@2.31.0-1","bom-ref":"d-requests"},
 {"type":"library","name":"requests","version":"2.31.0","purl":"pkg:pypi/requests@2.31.0","bom-ref":"p-requests"},
 {"type":"application","name":"sonic-cfggen","version":"1.0","bom-ref":"cfggen"}
],
"dependencies":[
 {"ref":"root","dependsOn":["d-urllib3","d-containerd","d-utilities","d-requests","cfggen"]},
 {"ref":"cfggen","dependsOn":["p-requests"]},
 {"ref":"d-urllib3","dependsOn":["p-urllib3"]},
 {"ref":"d-containerd","dependsOn":["runc"]},
 {"ref":"runc","dependsOn":["g-net"]},
 {"ref":"d-utilities","dependsOn":["p-click"]},
 {"ref":"d-requests","dependsOn":["p-requests"]}
]}`
}

// namingNone states that the product builds no operating system package of
// its own, so every one is built elsewhere.
func (f *fixture) namingNone(t *testing.T) {
	t.Helper()
	if err := catalog.NewStore(f.db.DB).SetOwnPackages(t.Context(), f.productID, []string{}); err != nil {
		t.Fatal(err)
	}
}

// eachShape runs a test over both shapes of the image.
func eachShape(t *testing.T, fn func(t *testing.T, f *fixture)) {
	for _, shape := range []struct {
		name   string
		nested bool
	}{{"dependencies", false}, {"nested", true}} {
		t.Run(shape.name, func(t *testing.T) {
			each(t, func(t *testing.T, f *fixture) {
				doc, err := sbom.Read(strings.NewReader(installedImage(shape.nested)), sbom.Limits{})
				if err != nil {
					t.Fatal(err)
				}
				if err := catalog.NewStore(f.db.DB).SetOwnPackages(t.Context(), f.productID,
					[]string{"pkg:deb/sonic/"}); err != nil {
					t.Fatal(err)
				}
				f.shipped(t, doc.Snapshot(graph.Described{Name: "sonic", Version: "1.0"}))
				fn(t, f)
			})
		})
	}
}

// installedScan is what a scan of the image reports: what the distributor
// says of its package, with no fix scheduled, and what each ecosystem says of
// its own, fixed.
func installedScan() []finding.Reported {
	fixed := func(id string, at graph.Described, in string) finding.Reported {
		r := found(id, at)
		r.FixedIn = in
		return r
	}
	unscheduled := found(onBoth, urllib3Deb)
	unscheduled.FixState, unscheduled.FixedIn = finding.Unscheduled, ""
	return []finding.Reported{
		unscheduled,
		fixed(onBoth, urllib3, "2.5.0"),
		fixed(onChildOnly, urllib3, "2.6.0"),
		fixed(inProgram, xnet, "0.23.0"),
		fixed(underOwn, click, "8.1.0"),
		fixed(twoWaysReached, requests, "2.32.0"),
	}
}

// judged is each open finding's fix state, fixed version and deadline, by
// issue, component and consumer name.
type judged struct {
	state  finding.FixState
	fixed  string
	dueSet bool
}

func (f *fixture) judgedRows(t *testing.T) map[[3]string]judged {
	t.Helper()
	var rows []struct {
		Issue     string           `bun:"issue"`
		Component string           `bun:"component"`
		Consumer  string           `bun:"consumer"`
		FixState  finding.FixState `bun:"fix_state"`
		FixedIn   string           `bun:"fixed_in"`
		Package   string           `bun:"fixed_package"`
		DueAt     *time.Time       `bun:"due_at"`
	}
	if err := f.db.DB.NewSelect().
		TableExpr(`"finding" AS "f"`).
		Join(`JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id"`).
		Join(`JOIN "component" AS "c" ON "c"."id" = "f"."component_id"`).
		Join(`LEFT JOIN "component" AS "uc" ON "uc"."id" = "f"."consumer_id"`).
		ColumnExpr(`"v"."identifier" AS "issue", "c"."name" AS "component"`).
		ColumnExpr(`COALESCE("uc"."name", '') AS "consumer"`).
		ColumnExpr(`"f"."fix_state", COALESCE("f"."fixed_in", '') AS "fixed_in", "f"."due_at"`).
		ColumnExpr(`COALESCE("f"."fixed_package", '') AS "fixed_package"`).
		Where(`"f"."build_id" = ?`, f.build).
		Where(`"f"."closed_at" IS NULL`).
		Scan(t.Context(), &rows); err != nil {
		t.Fatal(err)
	}
	out := map[[3]string]judged{}
	for _, row := range rows {
		// The package to take ahead of its version, as a person reads the fix.
		fixed := strings.TrimSpace(row.Package + " " + row.FixedIn)
		out[[3]string{row.Issue, row.Component, row.Consumer}] = judged{row.FixState, fixed, row.DueAt != nil}
	}
	return out
}

func TestAComponentAPackageBuiltElsewhereInstalledIsJudgedThroughIt(t *testing.T) {
	eachShape(t, func(t *testing.T, f *fixture) {
		f.applied(t, installedScan()...)
		got := f.judgedRows(t)
		for _, want := range []struct {
			why      string
			at       [3]string
			state    finding.FixState
			fixed    string
			deadline bool
		}{
			{"the distributor's own finding stands as it is reported",
				[3]string{onBoth, "python3-urllib3", ""}, finding.Unscheduled, "", false},
			{"the package carries the issue, so it is counted there",
				[3]string{onBoth, "urllib3", "python3-urllib3"}, finding.FixAtPackage, "", false},
			{"the package does not carry it, so a newer package is the fix",
				[3]string{onChildOnly, "urllib3", "python3-urllib3"}, finding.FixAwaitingPackage, "", false},
			{"a module inside a program a package installed is judged through the package",
				[3]string{inProgram, "golang.org/x/net", "runc"}, finding.FixAwaitingPackage, "", false},
			{"the product's own package installs nothing judged elsewhere",
				[3]string{underOwn, "click", "sonic-utilities"}, finding.FixedUpstream, "8.1.0", true},
			{"pulled in by a program the root holds, a component is judged on its own",
				[3]string{twoWaysReached, "requests", "sonic-cfggen"}, finding.FixedUpstream, "2.32.0", true},
			{"the same component under a package is judged through it",
				[3]string{twoWaysReached, "requests", "python3-requests"}, finding.FixAwaitingPackage, "", false},
		} {
			row, held := got[want.at]
			if !held {
				t.Errorf("%s: no open finding at %v among %v", want.why, want.at, got)
				continue
			}
			if row.state != want.state || row.fixed != want.fixed || row.dueSet != want.deadline {
				t.Errorf("%s: %v is %s, fixed in %q, deadline %v; want %s, %q, %v", want.why, want.at,
					row.state, row.fixed, row.dueSet, want.state, want.fixed, want.deadline)
			}
		}
		if len(got) != 7 {
			t.Errorf("%d findings are open, want 7: %v", len(got), got)
		}
	})
}

func TestAnIssueAtItsInstallingPackageIsCountedOnce(t *testing.T) {
	eachShape(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		f.applied(t, installedScan()...)
		who := f.holding(t, access.PublicRead)

		// Five issues at components: the one at urllib3 that its deb carries
		// is counted at the deb alone.
		const counted = 5
		byProduct, err := f.store.OpenBy(ctx, who, finding.Scope{}, finding.ByProduct)
		if err != nil {
			t.Fatal(err)
		}
		if got := byProduct[f.productID]; got != counted {
			t.Errorf("the catalog counts %d open, want %d", got, counted)
		}
		_, listed, err := f.store.Groups(ctx, who, f.scope, 50, 0, finding.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		if listed != counted {
			t.Errorf("the list shows %d, want %d", listed, counted)
		}
		left, err := f.store.AtPackage(ctx, who, f.scope, finding.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		if left != 1 {
			t.Errorf("the list says %d are counted at their package, want 1", left)
		}

		// Asked for by name, what is counted at its package is listed, and
		// nothing is said to be left out.
		asked := finding.Filter{FixStates: []finding.FixState{finding.FixAtPackage}}
		groups, named, err := f.store.Groups(ctx, who, f.scope, 50, 0, asked)
		if err != nil {
			t.Fatal(err)
		}
		if named != 1 || len(groups) != 1 || groups[0].Vulnerability != onBoth {
			t.Errorf("asking for what is at its package listed %d: %+v", named, groups)
		}
		if left, err := f.store.AtPackage(ctx, who, f.scope, asked); err != nil || left != 0 {
			t.Errorf("asking for them by name still says %d are left out (%v)", left, err)
		}

		// Fixable is a version to take at every place an issue sits. Nothing
		// a package built elsewhere installed offers one, so urllib3 is not
		// fixable, and neither is requests, which one such package installs.
		_, fixable, err := f.store.Groups(ctx, who, f.scope, 50, 0, finding.Filter{HasFix: true})
		if err != nil {
			t.Fatal(err)
		}
		if fixable != 1 {
			t.Errorf("%d are fixable, want click's alone", fixable)
		}

		burned, err := f.store.Burndown(ctx, who, finding.Scope{}, time.Time{}, "", finding.Within{}, true)
		if err != nil {
			t.Fatal(err)
		}
		if len(burned.Points) == 0 {
			t.Fatal("the burndown drew no day, so this checked nothing")
		}
		today := burned.Points[len(burned.Points)-1]
		if today.Left != counted {
			t.Errorf("the burndown leaves %d, want %d", today.Left, counted)
		}
		// The deb's own, urllib3's alone and the module in runc have no
		// version to take; requests has one where sonic-cfggen pulls it in.
		if today.NoFix != 3 {
			t.Errorf("the burndown's floor is %d, want 3", today.NoFix)
		}
	})
}

func TestTheProductsOwnPackagesAreReadAtEachScan(t *testing.T) {
	// Unset judges nothing through a package; none judges every operating
	// system package as built elsewhere; a prefix exempts what it names.
	each(t, func(t *testing.T, f *fixture) {
		doc, err := sbom.Read(strings.NewReader(installedImage(false)), sbom.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		f.shipped(t, doc.Snapshot(graph.Described{Name: "sonic", Version: "1.0"}))
		store := catalog.NewStore(f.db.DB)
		under := [3]string{underOwn, "click", "sonic-utilities"}
		inDeb := [3]string{onChildOnly, "urllib3", "python3-urllib3"}
		for _, step := range []struct {
			why          string
			set          func() error
			click, deb   finding.FixState
			clickFixedIn string
		}{
			{"unset", func() error { return nil },
				finding.FixedUpstream, finding.FixedUpstream, "8.1.0"},
			{"naming none", func() error { return store.SetOwnPackages(t.Context(), f.productID, []string{}) },
				finding.FixAwaitingPackage, finding.FixAwaitingPackage, ""},
			{"naming sonic-utilities", func() error {
				return store.SetOwnPackages(t.Context(), f.productID, []string{"pkg:deb/sonic/sonic-*"})
			}, finding.FixedUpstream, finding.FixAwaitingPackage, "8.1.0"},
			{"unset again", func() error { return store.UnsetOwnPackages(t.Context(), f.productID) },
				finding.FixedUpstream, finding.FixedUpstream, "8.1.0"},
		} {
			if err := step.set(); err != nil {
				t.Fatal(err)
			}
			f.applied(t, installedScan()...)
			got := f.judgedRows(t)
			if got[under].state != step.click || got[under].fixed != step.clickFixedIn {
				t.Errorf("%s: click is %s fixed in %q, want %s fixed in %q", step.why,
					got[under].state, got[under].fixed, step.click, step.clickFixedIn)
			}
			if got[inDeb].state != step.deb {
				t.Errorf("%s: urllib3 under its deb is %s, want %s", step.why, got[inDeb].state, step.deb)
			}
		}
	})
}

func TestAProgramTwoPackagesInstallIsJudgedOnItsOwn(t *testing.T) {
	// One program both containerd.io and another Docker package ship: no one
	// package answers for what is inside it, so nothing is judged through one.
	each(t, func(t *testing.T, f *fixture) {
		program := graph.Described{Name: "runc", Version: "1.2.5"}
		cli := graph.Described{Purl: "pkg:deb/docker/docker-ce@28.0.0-1", Name: "docker-ce", Version: "28.0.0-1"}
		f.namingNone(t)
		f.shipped(t, graph.Snapshot{
			Root:       root,
			Components: []graph.Described{containerd, cli, program, xnet},
			Dependencies: []graph.Dependency{
				{Parent: root, Child: containerd},
				{Parent: root, Child: cli},
				{Parent: containerd, Child: program},
				{Parent: cli, Child: program},
				{Parent: program, Child: xnet},
			},
		})
		f.applied(t, found(inProgram, xnet))
		got := f.judgedRows(t)[[3]string{inProgram, "golang.org/x/net", "runc"}]
		if got.state != finding.FixedUpstream {
			t.Errorf("inside a program two packages install, the module is %s, want %s",
				got.state, finding.FixedUpstream)
		}
	})
}

func TestAProgramTheRootAlsoHoldsIsJudgedOnItsOwn(t *testing.T) {
	// The root holds runc as well as containerd.io shipping it, so a route
	// reaches the module inside without crossing a package built elsewhere.
	each(t, func(t *testing.T, f *fixture) {
		program := graph.Described{Name: "runc", Version: "1.2.5"}
		f.namingNone(t)
		f.shipped(t, graph.Snapshot{
			Root:       root,
			Components: []graph.Described{containerd, program, xnet},
			Dependencies: []graph.Dependency{
				{Parent: root, Child: containerd},
				{Parent: root, Child: program},
				{Parent: containerd, Child: program},
				{Parent: program, Child: xnet},
			},
		})
		f.applied(t, found(inProgram, xnet))
		got := f.judgedRows(t)[[3]string{inProgram, "golang.org/x/net", "runc"}]
		if got.state != finding.FixedUpstream {
			t.Errorf("inside a program the root also holds, the module is %s, want %s",
				got.state, finding.FixedUpstream)
		}
	})
}

func TestAnIssueAtItsPackageAtOneOccurrenceIsAtItsPackageAtEveryOneJudgedThroughOne(t *testing.T) {
	// urllib3 sits under its own deb and under requests, which python3-requests
	// installs. Only the urllib3 deb carries the issue, and the issue at urllib3
	// is one piece of work, so it is counted at that deb alone.
	each(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		requestsDeb := graph.Described{Purl: "pkg:deb/debian/python3-requests@2.31.0-1",
			Name: "python3-requests", Version: "2.31.0-1"}
		f.namingNone(t)
		f.shipped(t, graph.Snapshot{
			Root:       root,
			Components: []graph.Described{urllib3Deb, urllib3, requestsDeb, requests},
			Dependencies: []graph.Dependency{
				{Parent: root, Child: urllib3Deb},
				{Parent: root, Child: requestsDeb},
				{Parent: urllib3Deb, Child: urllib3},
				{Parent: requestsDeb, Child: requests},
				{Parent: requests, Child: urllib3},
			},
		})
		unscheduled := found(onBoth, urllib3Deb)
		unscheduled.FixState, unscheduled.FixedIn = finding.Unscheduled, ""
		fixed := found(onBoth, urllib3)
		fixed.FixedIn = "2.5.0"
		f.applied(t, unscheduled, fixed)

		got := f.judgedRows(t)
		for _, at := range [][3]string{
			{onBoth, "urllib3", "python3-urllib3"},
			{onBoth, "urllib3", "requests"},
		} {
			if got[at].state != finding.FixAtPackage {
				t.Errorf("%v is %s, want %s", at, got[at].state, finding.FixAtPackage)
			}
		}
		who := f.holding(t, access.PublicRead)
		byProduct, err := f.store.OpenBy(ctx, who, finding.Scope{}, finding.ByProduct)
		if err != nil {
			t.Fatal(err)
		}
		if byProduct[f.productID] != 1 {
			t.Errorf("the catalog counts %d open, want the deb's alone", byProduct[f.productID])
		}
		_, listed, err := f.store.Groups(ctx, who, f.scope, 50, 0, finding.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		if listed != 1 {
			t.Errorf("the list shows %d, want the deb's alone", listed)
		}
	})
}

func TestListingWhatIsCountedAtItsPackageListsAGroupAlsoJudgedOnItsOwn(t *testing.T) {
	// requests is judged on its own under sonic-cfggen and through
	// python3-requests under that deb, which carries the issue too. The list
	// says the group's occurrence at the deb is left out, and asking for it
	// lists it.
	eachShape(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		requestsDeb := graph.Described{Purl: "pkg:deb/debian/python3-requests@2.31.0-1",
			Name: "python3-requests", Version: "2.31.0-1"}
		f.applied(t, append(installedScan(), found(twoWaysReached, requestsDeb))...)
		if got := f.judgedRows(t)[[3]string{twoWaysReached, "requests", "python3-requests"}]; got.state != finding.FixAtPackage {
			t.Fatalf("requests under its deb is %s, want %s", got.state, finding.FixAtPackage)
		}
		who := f.holding(t, access.PublicRead)
		left, err := f.store.AtPackage(ctx, who, f.scope, finding.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		if left != 2 {
			t.Errorf("the list says %d are counted at their package, want 2", left)
		}
		asked := finding.Filter{FixStates: []finding.FixState{finding.FixAtPackage}}
		groups, named, err := f.store.Groups(ctx, who, f.scope, 50, 0, asked)
		if err != nil {
			t.Fatal(err)
		}
		if named != left {
			t.Errorf("asking for what is at its package listed %d of the %d said to be left out: %+v",
				named, left, groups)
		}
	})
}

func TestWorkCountedAtItsPackageIsOnePieceInEveryQueue(t *testing.T) {
	// The deb's issue and the same issue at urllib3 are one piece of work, in
	// the queue of what nobody holds and in what somebody holds.
	eachShape(t, func(t *testing.T, f *fixture) {
		ctx := t.Context()
		f.applied(t, installedScan()...)
		who := f.holding(t, access.PublicTriage, access.Assigner)
		const counted = 5

		_, unassigned, err := f.store.Unassigned(ctx, who, finding.Scope{}, "", 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		if unassigned != counted {
			t.Errorf("nobody holds %d pieces of work, want %d", unassigned, counted)
		}
		_, since, err := f.store.UnassignedSince(ctx, who, finding.Scope{}, time.Time{}, 50)
		if err != nil {
			t.Fatal(err)
		}
		if since != counted {
			t.Errorf("the digest of what nobody holds counts %d, want %d", since, counted)
		}

		for _, row := range f.open(t) {
			if _, _, err := f.store.Assign(ctx, who, f.build, row.VulnerabilityID, row.ComponentID,
				ptr(int64(7)), nil); err != nil {
				t.Fatal(err)
			}
		}
		held, err := f.store.HeldBy(ctx, who, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(held) != 1 || held[0].Open != counted {
			t.Errorf("what is held reads %+v, want one holder of %d", held, counted)
		}
		_, mine, err := f.store.AssignedTo(ctx, kind.Assignment, "", who, []int64{7}, finding.Scope{}, 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		if mine != counted {
			t.Errorf("the holder's own list counts %d, want %d", mine, counted)
		}
	})
}
