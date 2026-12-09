// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/vercmp"
)

// A component an operating system package installed is judged through that
// package (REQ-31). Which package that is comes from the build's edges alone,
// never from a property a producer names it by (REQ-08).

// osPackageTypes are the package identifier types an operating system's
// package manager installs.
var osPackageTypes = []string{"deb", "rpm", "apk"}

// osPackage reports whether a package identifier names an operating system
// package.
func osPackage(purl string) bool {
	return slices.Contains(osPackageTypes, graph.Ecosystem(purl))
}

// ownPackages is the package identifier prefixes a product names as its own
// operating system packages: built here, so nothing beneath one is judged
// through it.
type ownPackages []graph.PurlPrefix

// parseOwnPackages reads the prefixes a product states. A prefix naming
// nothing is left out.
func parseOwnPackages(typed []string) ownPackages {
	out := ownPackages{}
	for _, one := range typed {
		if prefix := graph.ParsePurlStart(one); !prefix.Empty() {
			out = append(out, prefix)
		}
	}
	return out
}

// ownPackagesOf reads the prefixes a product names as its own packages, and
// whether it states them at all. A product that does not judges nothing
// through a package.
func ownPackagesOf(ctx context.Context, db bun.IDB, productID int64) (ownPackages, bool, error) {
	var stated struct {
		OwnPackages *string `bun:"own_packages"`
	}
	if err := db.NewSelect().
		TableExpr(`"product" AS "p"`).
		ColumnExpr(`"p"."own_packages"`).
		Where(`"p"."id" = ?`, productID).
		Scan(ctx, &stated); err != nil {
		return nil, false, fmt.Errorf("read this product's own packages: %w", err)
	}
	if stated.OwnPackages == nil {
		return nil, false, nil
	}
	return parseOwnPackages(strings.Split(*stated.OwnPackages, "\n")), true, nil
}

// owns reports whether a package identifier names one of the product's own
// packages.
func (o ownPackages) owns(purl string) bool {
	return slices.ContainsFunc(o, func(p graph.PurlPrefix) bool { return p.Matches(purl) })
}

// builtElsewhere reports whether a component is an operating system package
// the product does not name as its own.
func (o ownPackages) builtElsewhere(c graph.Component) bool {
	return osPackage(c.Purl) && !o.owns(c.Purl)
}

// installers is which package built elsewhere each component of one build
// was installed by, worked out once per build from its edges.
//
// A component's installer is the operating system package nearest above it on
// a route from the root, and it is installed by one where every route meets
// the same such package before anything else would place it: the root, one of
// the product's own packages, or another operating system package. Two
// passes: what the root reaches without crossing a package built elsewhere,
// then what each such package reaches before the next operating system
// package.
type installers struct {
	// placed is every component the root reaches without crossing a package
	// built elsewhere.
	placed map[int64]bool
	// nearest is, for every other component, the packages built elsewhere
	// that reach it first.
	nearest map[int64]map[int64]bool
	inv     inventory
	own     ownPackages
}

// installing works out the installers of a build from its components, what
// each component pulls in, and the product's own packages. Zero among the
// consumers is the root.
func installing(inv inventory, children map[int64][]int64, places consumers,
	own ownPackages) *installers {

	in := &installers{placed: map[int64]bool{}, nearest: map[int64]map[int64]bool{},
		inv: inv, own: own}
	// A component no edge reaches sits under the root.
	queue := slices.Clone(children[0])
	for id := range inv.byID {
		if _, reached := places[id]; !reached {
			queue = append(queue, id)
		}
	}
	for len(queue) > 0 {
		at := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if in.placed[at] {
			continue
		}
		in.placed[at] = true
		if !own.builtElsewhere(inv.byID[at]) {
			queue = append(queue, children[at]...)
		}
	}
	for id, c := range inv.byID {
		if !own.builtElsewhere(c) {
			continue
		}
		seen := map[int64]bool{}
		queue = slices.Clone(children[id])
		for len(queue) > 0 {
			at := queue[len(queue)-1]
			queue = queue[:len(queue)-1]
			if seen[at] {
				continue
			}
			seen[at] = true
			if in.nearest[at] == nil {
				in.nearest[at] = map[int64]bool{}
			}
			in.nearest[at][id] = true
			if !osPackage(inv.byID[at].Purl) {
				queue = append(queue, children[at]...)
			}
		}
	}
	return in
}

// of is the package built elsewhere an occurrence is judged through, or zero
// where it is judged on its own.
//
// An operating system package is judged on its own, as is anything directly
// under the root or one of the product's own packages. Under a package built
// elsewhere, that package. Under anything else, the package its consumer was
// installed by.
//
// A product that leaves its own packages unset has no installers, and judges
// every occurrence on its own.
func (in *installers) of(componentID, consumerID int64) int64 {
	if in == nil || consumerID == 0 || osPackage(in.inv.byID[componentID].Purl) {
		return 0
	}
	consumer := in.inv.byID[consumerID]
	switch {
	case in.own.builtElsewhere(consumer):
		return consumerID
	case osPackage(consumer.Purl):
		return 0
	}
	return in.installer(consumerID)
}

// installer is the package built elsewhere a component was installed by, or
// zero where a route reaches it without one, or where two such packages reach
// it first.
func (in *installers) installer(componentID int64) int64 {
	if in.placed[componentID] || len(in.nearest[componentID]) != 1 {
		return 0
	}
	for id := range in.nearest[componentID] {
		return id
	}
	return 0
}

// packageToTake is the fix a finding at an occurrence this package installed
// has to take, where the package's own apt repository lists a newer version
// than the one installed: that version of the package. Empty where none is
// known (REQ-31).
//
// The newest version is the upstream-currency pass's answer, which only a
// Debian package stating its apt repository has. An installed version stating
// no epoch is read at the newest's: a producer that drops the epoch would
// otherwise make every package of an epoch look behind its repository.
func packageToTake(installer graph.Component) string {
	if graph.EcosystemOf(installer.Purl) != "deb" || installer.LatestVersion == nil {
		return ""
	}
	newest, installed := strings.TrimSpace(*installer.LatestVersion), strings.TrimSpace(installer.Version)
	if epoch, _, stated := strings.Cut(newest, ":"); stated && !strings.Contains(installed, ":") {
		installed = epoch + ":" + installed
	}
	if n, ok := vercmp.Order(vercmp.Debian, newest, installed); !ok || n <= 0 {
		return ""
	}
	return newest
}

// statingAptRepository is each component the build's node at a moment states
// an apt repository for.
func statingAptRepository(ctx context.Context, db bun.IDB, buildID int64,
	at graph.Moment) (map[int64]bool, error) {

	holding, args := at.Held("n")
	var ids []int64
	if err := db.NewSelect().TableExpr(`"graph_node" AS "n"`).
		ColumnExpr(`DISTINCT "n"."component_id"`).
		Where(`"n"."build_id" = ?`, buildID).
		Where(holding, args...).
		Where(`"n"."apt_repository" IS NOT NULL`).
		Scan(ctx, &ids); err != nil {
		return nil, fmt.Errorf("read which packages the build states an apt repository for: %w", err)
	}
	stating := make(map[int64]bool, len(ids))
	for _, id := range ids {
		stating[id] = true
	}
	return stating, nil
}

// Distributions answers what a distribution's own record says of an issue at
// one of its packages (REQ-31).
type Distributions interface {
	// Excludes is the record's lines saying the package, at the version
	// installed, is fixed or unaffected by the issue under any of its names,
	// in the shape a CVE record's lines are kept in; empty where the record
	// says neither.
	Excludes(ctx context.Context, installer graph.Component, names []string) (string, error)
}

// CountedAt is the condition that a finding under an alias is counted at its own
// component: every finding but one whose installing package carries the same
// issue, which is counted there (REQ-31). A fix state is held on every row the
// group index holds, so a count asks it from the index alone.
func CountedAt(alias string) (string, []any) {
	return fmt.Sprintf(`("%[1]s"."fix_state" IS NULL OR "%[1]s"."fix_state" <> ?)`, alias),
		[]any{FixAtPackage}
}

// countedHere narrows a statement over finding AS "f" to the findings counted
// at their own component (CountedAt).
func countedHere(q *bun.SelectQuery) *bun.SelectQuery {
	where, args := CountedAt("f")
	return q.Where(where, args...)
}

// OSPackageTypes is the package identifier types an operating system's
// package manager installs.
func OSPackageTypes() []string { return slices.Clone(osPackageTypes) }
