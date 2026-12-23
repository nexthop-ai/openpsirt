// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package assignapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

// PerBuildBody is one build's answer about a source package.
type PerBuildBody struct {
	BranchOrTag string `json:"branch_or_tag"`
	Variant     string `json:"variant"`
	Source      string `json:"source" doc:"The source package: what the inventory says the binaries were built from, or the binary's own name where it says nothing"`
	Version     string `json:"version" doc:"The version the source package was built at"`
	// Ecosystem is read out of the identifiers rather than stored, and every
	// binary of one fold shares it: the package type is part of the fold.
	Ecosystem string `json:"ecosystem,omitempty" doc:"The ecosystem the package identifiers name"`
	// Packages are the binaries, each with its own identifier, address and
	// counts. A graph and a trend are about one of them.
	Packages []FoldPackageBody `json:"packages" doc:"The binary packages this build ships from the source package, by name"`
	// A count has a shape. Forty issues and three criticals are different
	// work, and a number with nothing beside it says which is which.
	BySeverity map[string]int `json:"by_severity,omitempty" doc:"Everything open across the source package here by how it was rated. 'unrated' is what nobody scored, and the bands sum to the issue count"`
	Exploited  bool           `json:"exploited" doc:"Whether any of what is open here is known to be exploited"`
	// Incident is the other exploitation signal, and the one that
	// outranks it. Separate, because a feed's word about the world and a
	// person's word about this product are different facts.
	Incident bool `json:"incident,omitempty" doc:"Whether an incident stands in this product through any of what is open here"`
	Fixable  int  `json:"fixable" doc:"The number of open issues any version fixes, counted once per issue however many binaries carry it"`
	Issues   int  `json:"issues" doc:"Distinct vulnerabilities open across the source package here, counted once however many binaries carry each"`
	// Consumers is the unit somebody acts in: one decision covers the whole
	// fold, and what varies underneath it is the set of consumers pulling the
	// package in.
	Consumers   int `json:"consumers" doc:"The number of things outside the source package pulling any of its binaries in here. One binary pulling in another is not counted"`
	Occurrences int `json:"occurrences" doc:"The number of times those sit somewhere in this build. What the ceiling on one action is measured against"`
	// Upgrades are the versions this build could move to.
	Upgrades []core.UpgradeBody `json:"upgrades,omitempty" doc:"Versions upstream released that would close some of what is open here, most-closing first. Per build, because a branch or tag on a maintained older line and one that has moved on need different upgrades"`
	DueAt    string             `json:"due_at,omitempty" doc:"The earliest deadline among what is open here. A commitment at or before it needs no approval; past it a second person agrees"`
	// CommittedTo is the promise already made for this build, read off the
	// decisions.
	CommittedTo string `json:"committed_to,omitempty" doc:"The date the work promised here is due"`
	UpgradeTo   string `json:"upgrade_to,omitempty" doc:"The version somebody has committed to moving this build to"`
}

// FoldPackageBody is one binary package of a source package, as one build
// ships it.
type FoldPackageBody struct {
	Name    string `json:"name" doc:"The binary package's name"`
	Version string `json:"version" doc:"The version this build ships the binary at"`
	// Purl is the identifier an ecosystem and an upstream address are read out
	// of.
	Purl string `json:"purl,omitempty" doc:"The package identifier this build ships it under"`
	// Namespace is read out of the identifier, for the few binaries a build
	// holds twice at one name and one version.
	Namespace string `json:"namespace,omitempty" doc:"The namespace the package identifier names, where it names one. Send it back with the version and ecosystem where a build holds one name at one version as two components"`
	// PackagePageURL is where the package is published, worked out from
	// the identifier by the one table that does that. A second table in the
	// interface, with a different membership, answers differently for the same
	// identifier — sending an Ubuntu package to Debian's tracker, which is a
	// record for different code.
	//
	// Named for what it is rather than "upstream", which already means
	// something else in this vocabulary: on a finding it is what a fork was
	// made from, and on a component it is the source package a binary was
	// built from.
	PackagePageURL  string `json:"package_page_url,omitempty" doc:"The address this package is published at, worked out from its identifier. Absent for a kind of package this has no address for, which is what a private registry, a vendored fork and a distribution with no package browser all look like"`
	PackagePageName string `json:"package_page_name,omitempty" doc:"The name for that address on screen — which distribution's or which index's record it is"`
	// Summary is the ecosystem index's own description of the package, where
	// one was asked and answered. Absent is the ordinary case rather than a
	// gap.
	Summary string `json:"summary,omitempty" doc:"One line saying what the package is, as its ecosystem's index states it. Absent where no index serves one — the Go module protocol has no such field — and where no index is asked, which is every distribution package"`
	// Description is the inventory's own line about the package, which a
	// screen shows where Summary is absent.
	Description   string            `json:"description,omitempty" doc:"One line saying what the package is, as the inventory states it: a CycloneDX component's description, or an SPDX package's summary, else its description. Cut to 300 characters on one line. The first inventory stating one is kept, and a later one fills it only where none was stated. Absent where no inventory says"`
	ProjectURL    string            `json:"project_url,omitempty" doc:"The address the index gives for where the package is developed. Absent where it does not say"`
	Vendor        string            `json:"vendor,omitempty" doc:"Who supplied the package, as this build's own SBOM states it: a distribution, a company, a project"`
	VendorAbsent  core.LabelAbsence `json:"vendor_absent,omitempty" doc:"Why there is no vendor. not-stated: the SBOM names none. not-recorded: the build's SBOM was read before vendors were kept for each build, and what it states is not known until an SBOM is read for the build again"`
	License       string            `json:"license,omitempty" doc:"The license this build's own SBOM states for the package, as its producer wrote it: an SPDX expression where the producer wrote one, a producer's own license names joined with AND where it listed several, and what somebody concluded where nothing was declared"`
	LicenseAbsent core.LabelAbsence `json:"license_absent,omitempty" doc:"Why there is no license, in the words vendor_absent uses"`
	SPDXLicense   string            `json:"spdx_license,omitempty" doc:"The license by its SPDX License List identifier, an expression where the SBOM names several. A name the list does not know is in it as the SBOM wrote it. Absent where the list knows none of them"`
	SPDXAbsent    core.SPDXAbsence  `json:"spdx_license_absent,omitempty" doc:"Why there is no SPDX license. no-spdx-name: the SBOM states a license and none of the names in it is on the SPDX License List, or names no one license there. The others are the words vendor_absent uses"`
	Unlisted      []string          `json:"unlisted_licenses,omitempty" doc:"The names in spdx_license that are not on the SPDX License List, as the SBOM wrote them. Absent where every name is on it"`
	Newest        string            `json:"newest_version,omitempty" doc:"The newest version the ecosystem's index knows of. Absent where no index is asked, which is every distribution package"`
	NewestAt      string            `json:"newest_released_at,omitempty" doc:"The date that version shipped, where the index said"`
	FirstSeen     string            `json:"first_seen" doc:"The moment a scan of this deployment first reported the package"`
	Issues        int               `json:"issues" doc:"Distinct vulnerabilities open against this binary alone"`
	Consumers     int               `json:"consumers" doc:"The number of things pulling this binary in here"`
	// StatedVersions is what a container image was stamped with, build by
	// build. An image is identified by its name, so its version is not
	// part of what it is.
	StatedVersions []StatedVersionBody `json:"stated_versions,omitempty" doc:"Every version this build stated for a container image, newest first. A container image is identified by its name, and the version a build stamps it with is recorded here rather than in Version. Absent for everything else"`
}

// StatedVersionBody is one version a build stated for a container image.
type StatedVersionBody struct {
	Version string `json:"version" doc:"The version as the build stated it, empty where it stated none"`
	Purl    string `json:"purl,omitempty" doc:"The package identifier as the build stated it, version and qualifiers included"`
	From    string `json:"from" doc:"The build time of the first scan that stated it"`
	Until   string `json:"until,omitempty" doc:"The build time of the scan that stated something else. Absent while it is what the build states"`
}

// registerComponent answers a component across the builds that carry it.
//
// The by-component view answers where the weight is. Clicking a component into
// a filtered list of its findings leaves it read and never acted on, and the
// act of upgrading one on a screen of its own, keyed on version pairs, puts
// the thing somebody does on a different page from the thing it is done to.
func registerComponent(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "get-component", Method: http.MethodGet,
		Path:    "/v1/products/{product}/components/{component}",
		Summary: "Show a source package across the builds that ship it",
		Description: "One entry per build per source package: the binaries the build ships " +
			"from it, what is open across them, where it could go, and what has already been " +
			"promised.\n\n" +
			"`component` is a binary name or a source package name, matched without regard " +
			"to capitals. A binary name answers for the source package it was built from, so " +
			"`libcurl4t64` and `curl` answer alike. A binary whose inventory names no source " +
			"package is its own source. A source shipped at two versions in one build is two " +
			"entries: two pieces of code, decided about separately.\n\n" +
			"Answered per build, because the answer differs by build. A branch or tag staying " +
			"on a maintained older line and a branch or tag that has moved on are different work.\n\n" +
			"Counts cover the source package: an issue open on three of its binaries is one " +
			"issue. Each entry in `packages` carries its own counts.\n\n" +
			"Where it could go carries two counts. `fixed_here` is how many of what is " +
			"open name that exact version as their fix; `reached` is how many the upgrade " +
			"closes altogether, counting everything fixed at or before it. Where the " +
			"ecosystem's ordering is not defined the two counts are equal, `ordered` is " +
			"false, and the list is not ranked.\n\n" +
			"A build is listed because it ships the source package, not because something is " +
			"open against it.\n\n" +
			"`due_at` is what a commitment about that build is gated against, and is absent " +
			"where nothing is open.",
		Tags: []string{"Findings"},
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		Product     string `path:"product"`
		Component   string `path:"component"`
		BranchOrTag string `query:"branch_or_tag" doc:"Limit to one branch or tag of the product"`
		Variant     string `query:"variant" doc:"Limit to one variant of the product, independent of the branch"`
	}) (*core.ListOutput[PerBuildBody], error) {
		in := core.Of(ctx, in)
		subject, err := core.Reading(ctx)
		if err != nil {
			return nil, err
		}
		scope, err := core.Scoped(ctx, in, subject, core.ScopeQuery{
			Product: input.Product, BranchOrTag: input.BranchOrTag, Variant: input.Variant})
		if err != nil {
			return nil, err
		}
		builds, err := finding.NewStore(in.DB.DB).AcrossBuilds(ctx, subject, scope, input.Component)
		if err != nil {
			return nil, core.RefusedFinding(in, err)
		}
		out := &core.ListOutput[PerBuildBody]{}
		out.Body.Items = make([]PerBuildBody, 0, len(builds))
		for _, build := range builds {
			upgrades := make([]core.UpgradeBody, 0, len(build.Upgrades))
			for _, each := range build.Upgrades {
				upgrades = append(upgrades, core.UpgradeBody{To: each.To, FixedHere: each.FixedHere,
					Reached: each.Reached, Ordered: each.Ordered})
			}
			packages := make([]FoldPackageBody, 0, len(build.Packages))
			ecosystem := ""
			for _, one := range build.Packages {
				page, called := finding.PackagePage(one.Purl)
				var stated []StatedVersionBody
				for _, each := range one.Stated {
					stated = append(stated, StatedVersionBody{Version: each.Version, Purl: each.Purl,
						From: core.Stamp(each.From), Until: core.StampAt(each.Until)})
				}
				if ecosystem == "" {
					ecosystem = graph.EcosystemOf(one.Purl)
				}
				spdx, read := one.License.SPDX()
				packages = append(packages, FoldPackageBody{
					Name: one.Name, Version: one.Version, Purl: one.Purl,
					Namespace:      graph.NamespaceOf(one.Purl),
					PackagePageURL: page, PackagePageName: called,
					Summary: one.Summary, ProjectURL: one.ProjectURL,
					Vendor: one.Vendor.Value, VendorAbsent: core.LabelAbsence(one.Vendor.Absent),
					License: one.License.Value, LicenseAbsent: core.LabelAbsence(one.License.Absent),
					SPDXLicense: spdx.Value, SPDXAbsent: core.SPDXAbsence(spdx.Absent), Unlisted: read.Unlisted(),
					Description: one.Description,
					Newest:      one.Newest, NewestAt: core.StampAt(one.NewestAt), FirstSeen: core.Stamp(one.FirstSeen),
					Issues: one.Issues, Consumers: one.Consumers,
					StatedVersions: stated,
				})
			}
			out.Body.Items = append(out.Body.Items, PerBuildBody{
				BranchOrTag: build.BranchOrTag, Variant: build.Variant,
				Source: build.Source, Version: build.SourceVersion, Ecosystem: ecosystem,
				Packages:   packages,
				BySeverity: build.BySeverity, Exploited: build.Exploited,
				Incident: build.Incident, Fixable: build.Fixable,
				Issues: build.Issues, Consumers: build.Consumers, Occurrences: build.Occurrences,
				Upgrades: upgrades,
				DueAt:    core.StampAt(build.DueAt), CommittedTo: core.StampAt(build.CommittedTo), UpgradeTo: build.UpgradeTo,
			})
		}
		return out, nil
	})
}

// PlanUpgradeBody is a promise to move a component in the builds named.
type PlanUpgradeBody struct {
	To string `json:"to" minLength:"1" maxLength:"191" doc:"The version this moves to, as whoever packages it writes it"`
	// Version picks one source version where a release ships two.
	Version string `json:"version,omitempty" maxLength:"191" doc:"The source version this is about, as the component's entries name it. Required where a release named ships the source package at more than one version, which is refused with the versions listed; otherwise optional"`
	By      string `json:"by" doc:"The date the work lands, as 2026-03-31. A missed target is measured against it"`
	// Builds is which releases this is promised for. The same component
	// can be promised a different version in another release, which is the
	// ordinary case.
	Builds    []core.BuildNamed `json:"builds" minItems:"1" maxItems:"2000" doc:"The releases this is promised for. A branch or tag staying on a maintained older line takes its own promise with its own version"`
	Reasoning string            `json:"reasoning" minLength:"1" doc:"The reason this is the answer here. Required like every other decision: what an auditor reads is the reasoning, not the outcome"`
	// Person is who carries it. A team as readily as a person: moving a
	// package is work a queue tracks rather than a decision one person
	// makes.
	Person string `json:"person,omitempty" doc:"The party carrying it, by sign-in identity. Leave both out and it is held by nobody"`
	Team   string `json:"team,omitempty" doc:"A team carrying it, by name. A queue rather than a holding: it stays unheld until somebody takes it"`
}

// PlannedUpgradeBody is the record of one act.
type PlannedUpgradeBody struct {
	DecisionID  int64 `json:"decision_id" doc:"The one decision the whole upgrade was recorded under"`
	Occurrences int   `json:"occurrences" doc:"Occurrences answered"`
	Issues      int   `json:"issues" doc:"Distinct vulnerabilities it covers"`
	Targets     int   `json:"targets" doc:"Build-level intents recorded, which is what the planned upgrades screen reads"`
	Components  int   `json:"components" doc:"The number of packages of the source it reached. Naming any binary of a source package reaches all of them, because they move together"`
	// Waiting says a second person has to agree, which happens when the date
	// is past the earliest deadline among what this covers.
	Waiting bool `json:"waiting" doc:"Whether this needs a second person. True when the date is past the earliest deadline among what it covers, because that defers the worst thing in it"`
	// Held is how many findings were handed to whoever is carrying it. A
	// different number from the occurrences answered: assignment is
	// product-wide and a decision applies per occurrence.
	Held int `json:"held,omitempty" doc:"Findings handed to whoever is carrying this. Product-wide, like every assignment, because who moves the package on one release is who moves it on the next"`
}

// registerPlanUpgrade records moving a component as the answer to what is
// open.
//
// The act the component screen exists for. A planned upgrade is recorded as a
// decision with the version and the date as its payload rather than as a
// record beside one, so what somebody decided and what a release is waiting on
// cannot come to disagree.
func registerPlanUpgrade(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "plan-upgrade", Method: http.MethodPost,
		Path:    "/v1/products/{product}/components/{component}/upgrade",
		Summary: "Record moving a component as the answer to what is open against it",
		Description: "Answers everything open against a component in the releases named, in one " +
			"act: each is recorded as `upgrade-needed`, carrying the version it moves to and " +
			"the date the work will be done.\n\n" +
			"Coverage is the component, not a version pair. Moving to 3.5.2 states " +
			"that it answers what is open on the package — including findings recorded as " +
			"fixed in 3.5.0 — and the next scan says which of that was true.\n\n" +
			"Whether a second person agrees depends on the date. At or before the " +
			"earliest deadline among what this covers, it stands on its own: nothing is " +
			"hidden for longer than the policy already allowed. Past it, the promise defers " +
			"the worst thing it covers and it waits for approval. The response says which.\n\n" +
			"Not bounded, unlike a bulk decision: this one covers as many occurrences as the " +
			"component has open findings in the releases named.\n\n" +
			"Saying who carries it is part of the act, not a second one: name a `person` " +
			"or a `team`, and every finding the promise covers is handed to them in the same " +
			"transaction, so a promise nobody is carrying and a holder with no promise are " +
			"both impossible. A team is a perfectly good holder — moving a package is work a " +
			"queue tracks rather than a decision one person makes — and it stays unheld until " +
			"somebody on it takes it. The handover is product-wide like every other, because " +
			"the promise is per build and who is carrying the work is not. A person is given " +
			"it only where they hold a role in the product, have not been deactivated, and may " +
			"read every visibility it holds; anybody else is refused with 422.",
		Tags: []string{"Triage"}, DefaultStatus: http.StatusCreated,
	}, core.PerProduct, "", core.TriageRights()...), func(ctx context.Context, input *struct {
		Product   string `path:"product"`
		Component string `path:"component"`
		Body      PlanUpgradeBody
	}) (*struct{ Body PlannedUpgradeBody }, error) {
		in := core.Of(ctx, in)
		subject, store, err := core.Triaging(ctx, in)
		if err != nil {
			return nil, err
		}
		by, err := dateOnly(strings.TrimSpace(input.Body.By),
			"say when this will be done, as a date like 2026-03-31")
		if err != nil {
			return nil, err
		}
		product, err := core.ProductNamedVisibly(ctx, in, subject, input.Product)
		if err != nil {
			return nil, err
		}
		// Authorized before any name in the body is resolved: a build, or
		// the person or team carrying the work. Resolved first, a held and
		// an unheld name are refused differently (REQ-42).
		if !subject.TriagesIn(product.ID) {
			return nil, huma.Error403Forbidden("not authorized")
		}
		// Whoever carries it is authorized and resolved before any build is,
		// and asked about the whole set inside the transaction that records
		// the promise: one embargoed finding among fifty makes the handover
		// the disclosure.
		holder, err := receiverOf(ctx, in, subject, product.ID, input.Body.Person, input.Body.Team)
		if err != nil {
			return nil, err
		}

		builds, err := core.BodyBuilds(ctx, in, subject, input.Product, input.Body.Builds)
		if err != nil {
			return nil, err
		}

		// No limit read, because this one is not bounded. The setting bounds
		// a bulk decision, which nothing re-checks; the next scan re-checks
		// every row a promise names.
		done, err := store.PlanUpgrade(ctx, subject, triage.Upgrade{
			ProductID: product.ID, Component: input.Component, Version: input.Body.Version,
			To: input.Body.To, By: by, Builds: builds, Reasoning: input.Body.Reasoning,
			HoldBy: holder.to, Admits: holder.admits,
		})
		if err != nil {
			return nil, recipient(err, func(err error) error {
				return oneVersion(err, func(err error) error { return core.RefusedDecision(in.Logger, err) })
			})
		}
		return &struct{ Body PlannedUpgradeBody }{Body: PlannedUpgradeBody{
			DecisionID: done.DecisionID, Occurrences: done.Occurrences,
			Issues: done.Issues, Targets: done.Targets, Components: done.Components,
			Waiting: done.Waiting, Held: done.Held,
		}}, nil
	})
}

// oneVersion answers a name a release ships at two source versions with the
// versions to choose from, and anything else as otherwise.
func oneVersion(err error, otherwise func(error) error) error {
	var several *graph.Ambiguous
	if errors.As(err, &several) {
		return core.SeveralComponents(several, `"version" in the body`)
	}
	return otherwise(err)
}

// mayHandOver refuses a party nobody may be given work as, and a flaw record the
// subject may not make.
//
// One helper because the rule is one rule. Two routes stating it answer the
// same request differently: they drift over which status a refused flaw record
// is, so the two paths to the same act contradict each other about what
// happened.
//
// Putting work into a team's queue is dispatching; taking it out again is not,
// and that asymmetry is the whole of a team queue rather than a holding.
// Matched without regard to capitals, because an identity is stored folded:
// somebody typing their own name with the capitals they use is told they need
// the right to give work away, to themselves. Folded the way the lookup folds
// it, so a name this reads as the caller is the name the lookup finds.
//
// A 422 rather than a 404, which is the API's rule: a 404 answers a
// *name*, and this answers an act on a finding already shown to them.
func mayHandOver(subject access.Subject, productID int64, person, team string) error {
	if person != "" && team != "" {
		return huma.Error422UnprocessableEntity(
			"work is held by one party: name a person or a team, not both")
	}
	// Assigning to yourself, or to nobody, is not giving work away and needs
	// no more than the triage right the route has already asked for.
	givingAway := team != "" ||
		(person != "" && access.Folded(person) != subject.Identity)
	if givingAway && !subject.Holds(access.Assigner, productID) {
		return huma.Error422UnprocessableEntity(
			"you may take what nobody owns and hand back your own; giving this to " +
				"somebody else needs the right that names it")
	}
	return nil
}
