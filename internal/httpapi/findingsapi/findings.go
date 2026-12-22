// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package findingsapi

import (
	"context"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/patchbranch"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

// FindingBody is one issue in one component, with its occurrences.
type FindingBody struct {
	// Product is present only where the list spans products. Inside one
	// product every row would repeat it, and a column every row agrees
	// about is width the parts that differ need.
	Product     string `json:"product,omitempty" doc:"The product this is open in. Present only on the list that spans products"`
	ProductName string `json:"product_name,omitempty" doc:"That product's display name, or its name where it has none"`

	Vulnerability string `json:"vulnerability" doc:"The issue, under the name it is most widely known by"`
	// Summary is the one line of the issue's own words the row shows. Without
	// it a list of fifty reads "CVE-2026-74280 · linux-image" fifty times, and
	// telling two rows apart costs a click each.
	Summary string `json:"summary,omitempty" doc:"The first line of what the issue says about itself, cut to fit a row. The whole of it is on the finding"`
	// The rating in force rather than the published one, which is what the
	// row is ranked, filtered and clocked by — so a word saying "as the
	// scanner rated it" means the published rating on the evidence and the
	// in-force one here, which is the disagreement this list exists not to
	// have.
	Severity     string        `json:"severity,omitempty" doc:"The rating in force: what we rate it where we have said something, and what was published otherwise. A word, not a score"`
	Component    string        `json:"component" doc:"The component that carries it"`
	Version      string        `json:"version" doc:"The version that ships"`
	Upstream     string        `json:"upstream,omitempty" doc:"The upstream a fork was made from, where it is one"`
	Source       string        `json:"source,omitempty" doc:"The source package this binary was built from, where the two differ. Every binary of one source at one version carrying one issue is one row; packages counts them"`
	Ecosystem    string        `json:"ecosystem,omitempty" doc:"The kind of package, as its identifier spells it — deb, apk, rpm, golang, cargo, pypi, npm, gem, generic, oci, github, maven and whatever else a producer emits. Read out of the identifier rather than chosen from a list, so the set is open. With the component and version it tells one row from another, which those two alone do not: one build can hold one name at one version as two components, a source repository and the package built from it"`
	Namespace    string        `json:"namespace,omitempty" doc:"The namespace the package identifier names, where it names one. With the ecosystem it tells apart two components one build holds at one name and one version"`
	FixState     core.FixState `json:"fix_state,omitempty" doc:"Upstream's answer about it, or how its installing package answers for it"`
	FixedIn      string        `json:"fixed_in,omitempty" doc:"The version that resolves it, where one exists: of fixed_package where that is set, and of the component otherwise"`
	FixedPackage string        `json:"fixed_package,omitempty" doc:"The operating system package fixed_in is a version of, where the fix to take is a newer version of the package that installed the component"`
	// Matched is the route the scanner reached this by, the thing to ask about
	// a distribution's packages. "advisory" is the people who package it
	// saying so, and what they say about a fix is about the version actually
	// installed. "identifier" is a published identifier compared against an
	// upstream version range, which cannot see a backported patch: a
	// distribution that has already fixed this looks the same as one that has
	// not. Empty where the scanner said nothing.
	Matched core.MatchRoute `json:"matched,omitempty" doc:"The scanner's route to this"`
	// Consumers counts the consumers that pull this component in here, and
	// Answered how many of those the build has already argued about. Both
	// ends of the way down, with the middle collapsed. Those two are what
	// differ between sibling rows; the steps between them rarely
	// distinguish anything, so they are counted rather than named.
	Owner  string `json:"owner,omitempty" doc:"The part of the product this belongs to; a component nothing pulls in is its own. Absent where every way up from it is longer than the tree is drawn"`
	Parent string `json:"parent,omitempty" doc:"The component that directly pulls it in, which is what a decision is about"`
	Middle int    `json:"middle,omitempty" doc:"The number of steps between those two"`
	Chains int    `json:"chains,omitempty" doc:"The number of distinct ways down. More than one means the pair above is one of them"`
	// Builds is where the selection is more than one build, the four above
	// are absent — a chain belongs to one build's graph — and these three
	// take their place.
	Builds          int    `json:"builds,omitempty" doc:"The number of builds in the selection holding this. Absent where the selection is one build"`
	BranchOrTag     string `json:"branch_or_tag,omitempty" doc:"A branch or tag holding this, for linking to. One of them, not the only one: builds says how many there are. Absent where the selection is one build"`
	BranchOrTagName string `json:"branch_or_tag_name,omitempty" doc:"The branch or tag as it was spelled, or its name where no spelling was recorded"`
	Variant         string `json:"variant,omitempty" doc:"The variant of that build"`
	VariantName     string `json:"variant_name,omitempty" doc:"The variant as it was spelled, or its name where no spelling was recorded"`

	// Labels are the words people put on this, as they were typed. On the
	// row because the point of marking work is finding it again in a list,
	// and a mark only the detail screen shows is one nobody sees.
	Labels []string `json:"labels,omitempty" doc:"The labels somebody put on this. Free text, no fixed vocabulary"`

	// Fold is the row's subject: the source package at the version it was
	// built at. Two binaries of one source are one row, because deciding about
	// them is one decision, upgrading them is one act and assigning them is one
	// rule.
	Fold string `json:"fold" doc:"The row's subject: the source package at the version it was built at, in the ecosystem and distribution it came from"`
	// Packages and Consumers are the numbers a reader is shown, counted in
	// the units they act in. Occurrences is the unit the bulk cap is measured in
	// and the unit the disposition register expands to.
	Packages    int `json:"packages" doc:"The number of binaries of the source package here. More than one means deciding on this row decides about all of them"`
	Consumers   int `json:"consumers" doc:"The number of things pulling those in here. The build itself counts as one where anything is pulled in directly"`
	Occurrences int `json:"occurrences" doc:"The number of findings under this row. The bulk cap counts these, and the disposition register expands to them, so it is not a number to reconcile with the two above"`
	Answered    int `json:"answered,omitempty" doc:"The number of those the build has already argued do not apply"`
	// State is how far we have decided this group, by the definition the
	// state filter uses, so a row and the filter that found it agree.
	State    core.Standing `json:"state,omitempty" doc:"The decision state: undecided when no occurrence has a decision of any kind, waiting when a decision stands proposed and nobody has agreed, agreed when every occurrence is answered by a standing decision, lapsed when a decision here stopped applying and nothing replaced it. Absent where some occurrences are approved and the rest never decided"`
	SentBack bool          `json:"sent_back,omitempty" doc:"A live decision at one of these occurrences is currently with its author, sent back for more"`

	// Opened, Due and NoDeadline are the clock on the row. The age is this
	// finding's own rather than the year in the identifier, which the
	// identifier already carries: an issue assigned in 2019 that first
	// appeared here last week has been somebody's problem for a week.
	Opened string `json:"opened,omitempty" doc:"The earliest of these occurrences opening here, as a date. The age a deadline relates to"`
	// PublicationUnknown says the opening above is the widest it could be.
	PublicationUnknown bool   `json:"publication_unknown,omitempty" doc:"Publication date unknown: an occurrence a replaced inventory's check recorded opens from that inventory's last scan, because no date is known for the issue. Only on a list read with open_on"`
	Due                string `json:"due,omitempty" doc:"The date it is due. Absent where there is none, and then no_deadline gives the reason"`
	DaysLeft           *int   `json:"days_left,omitempty" doc:"Negative once it is overdue. Absent where there is no deadline"`
	// Undisclosed says nothing here has been announced, and DiscloseAt
	// when the embargo ends. On the row because a person deciding what may
	// be said about something has to be told before they say it, and the
	// finding screen's notice is the primary signal rather than this.
	Undisclosed bool   `json:"undisclosed,omitempty" doc:"Nothing here has been announced. Anything said about it outside this deployment discloses it"`
	DiscloseAt  string `json:"disclose_at,omitempty" doc:"The date the embargo ends. Reaching it discloses nothing by itself"`

	NoDeadline core.NoDeadline `json:"no_deadline,omitempty" doc:"The reason there is no deadline: not-rated when a flaw recorded here has no severity yet, below-minimum-severity when this product does not consider it worth triaging, nothing-to-take when upstream has released no fix, or has scheduled none on an issue nobody is exploiting, or an operating system package built elsewhere installed the component and no newer version of that package is known, out-of-support when its release is past end of life or was built once. Where more than one holds, the narrowest is the one reported"`
	// Exploited is the reason a row sits at the top. A position nobody
	// can explain is one people stop trusting, and then they sort by something
	// else and lose the point of the order entirely.
	Exploited bool `json:"exploited,omitempty" doc:"Somebody is known to be exploiting this"`
	// Incident is the other reason a row sits at the top, and the one
	// that outranks everything: a person here recorded this product being
	// attacked through the issue. Carried apart from the flag above because
	// the two are different facts, and a row showing one where the other
	// holds is the confusion the pair exists to prevent.
	Incident bool `json:"incident,omitempty" doc:"Whether an incident stands in this product through this issue"`
	// Likelihood separates one medium from another, and from a high. It ranks
	// between reachability and severity, so a list ordering by it and not
	// showing it reads as unsorted.
	Likelihood float64 `json:"likelihood,omitempty" doc:"Published estimate that this will be exploited, 0 to 1"`
	// Score is the number a severity order compares inside one band. It is the
	// recording product's own for a recorded flaw the issue holds no score for,
	// and that score orders nothing: the order reads the published one.
	Score float64 `json:"score,omitempty" doc:"The severity as a number. The published score orders the findings inside one band when the list is sorted by severity"`
	// ScoreVersion is the scheme that number is on. Two schemes are scorable
	// here and their numbers are not comparable, so a row carrying the number
	// without the scheme invites the comparison it cannot support.
	ScoreVersion string `json:"score_version,omitempty" doc:"The scoring system the number is on"`
}

// FindingsOutput is a page of what is open.
type FindingsOutput struct {
	Body struct {
		Items []FindingBody `json:"items"`
		// Total counts the things to decide about, which is not the number of
		// findings: one issue in one component can occupy sixty
		// occurrences and is one decision.
		Total int `json:"total"`
		// Hidden counts the rows the minimum severity keeps out, and
		// MinimumSeverity is the severity itself. Stated rather than silently subtracted: a list
		// showing a smaller number with nothing explaining it is how
		// two people quote different figures for one question.
		Hidden          int    `json:"hidden,omitempty" doc:"Findings this product does not consider worth triaging, kept out of the list. Still recorded and still counted"`
		MinimumSeverity string `json:"minimum_severity,omitempty" doc:"The minimum severity they are below"`
		AtPackage       int    `json:"at_package,omitempty" doc:"Rows kept out of the list because the package that installed the component carries the same issue, whose row is the one counted. Asking for the fix state at_package lists them"`
	}
}

// ComponentFindingBody is one component at one version, with what is open
// against it counted.
type ComponentFindingBody struct {
	Component   string `json:"component"`
	Version     string `json:"version"`
	Upstream    string `json:"upstream,omitempty" doc:"The upstream a fork was cut from, where one is known"`
	Source      string `json:"source_package,omitempty" doc:"The source package this was built from, where one is recorded. What an assignment rule matches on: several binary packages of one source move together, so a rule names the source rather than each binary"`
	Ecosystem   string `json:"ecosystem,omitempty" doc:"The kind of package, as its identifier spells it. With the component and version it tells one row from another, which those two alone do not"`
	Namespace   string `json:"namespace,omitempty" doc:"The namespace the package identifier names, where it names one. With the ecosystem it tells apart two components of one name at one version"`
	Issues      int    `json:"issues" doc:"Distinct vulnerabilities open against it, which is how many rows it contributes to the findings list"`
	Occurrences int    `json:"occurrences" doc:"The number of times those sit somewhere in the build"`
	Exploited   bool   `json:"exploited" doc:"Whether any of them is known-exploited"`
	Incident    bool   `json:"incident,omitempty" doc:"Whether an incident stands in this product through any of them"`
	// BySeverity and Worst are the parts of the weight. Ranking by count
	// alone answers this view's own question with the opposite of what
	// somebody needs: a package with forty-four issues outranks one with three
	// criticals, and the count says nothing about which.
	BySeverity map[string]int `json:"by_severity,omitempty" doc:"Those issues by how they were rated. 'unrated' is what nobody scored"`
	Worst      core.Band      `json:"worst,omitempty" doc:"The highest band among them. Absent where nothing here was rated"`
	// Upgrades is the versions this can move to, the decision somebody reading
	// a package is making.
	Upgrades []core.UpgradeBody `json:"upgrades,omitempty" doc:"Versions upstream released that would close some of what is open here, furthest along first where the ecosystem defines an ordering and unranked where it does not"`
}

// ComponentFindingsOutput is a page of what is open, by component.
type ComponentFindingsOutput struct {
	Body struct {
		Items []ComponentFindingBody `json:"items"`
		Total int                    `json:"total"`
	}
}

func registerFindings(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "list-findings", Method: http.MethodGet,
		Path:    "/v1/products/{product}/findings",
		Summary: "List vulnerability findings",
		Description: "Returns one row per issue and source package at a version, not one row per " +
			"binary package or per occurrence. Each row gives the number of occurrences it has and " +
			"how many of those the build's VEX documents already answer.\n\n" +
			"Ordered by urgency — known-exploited first, then whether the build ships to " +
			"customers, then severity, then likelihood. Supports limit and offset.\n\n" +
			"Every filter is applied here, and `total` counts what it admits rather than " +
			"what the page holds.\n\n" +
			"`under` keeps what one container holds directly; `beneath` keeps what sits at a " +
			"component or anywhere under it, which is what the dependency tree's cumulative " +
			"count counts. The tree counts distinct issues and this list is one row per issue " +
			"and component, so a subtree holding one issue at two components is two rows here " +
			"and one there.\n\n" +
			"`branch_or_tag` and `variant` are optional and independent. With both named the list is " +
			"one build. With either left out it answers for every build under the product " +
			"that matches the rest: a row is still one issue in one component, its occurrence " +
			"count is across every build it is in, and `builds` says how many those are. " +
			"Across more than one build a row carries `branch_or_tag` and `variant` naming one of " +
			"them to link to, and carries no `owner`, `parent`, `middle` or `chains` — a " +
			"chain belongs to one build's graph. `beneath` is a walk over one build's edges " +
			"and is refused unless both are named.",
		Tags: []string{"Findings"},
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		Product     string `path:"product"`
		BranchOrTag string `query:"branch_or_tag" doc:"Limit to one branch or tag. Left out, every one under the product"`
		Variant     string `query:"variant" doc:"Limit to one variant. Left out, every one under the product, and independent of the branch"`
		core.AtOneBuild
		core.Narrowing
		core.Paging
	}) (*FindingsOutput, error) {
		in := core.Of(ctx, in)
		at, err := core.ListNarrowed(ctx, in, core.ScopeQuery{
			Product: input.Product, BranchOrTag: input.BranchOrTag, Variant: input.Variant,
		}, input.AtOneBuild, input.Narrowing, "cannot tell what is worth triaging here")
		if err != nil {
			return nil, err
		}
		subject, scope, floor, narrowed, store := at.Subject, at.Scope, at.MinimumSeverity, at.Filter, at.Store
		groups, total, err := store.Groups(ctx, subject, scope,
			input.Limit, input.Offset, narrowed)
		if err != nil {
			return nil, core.Refused(in.Logger, err, "cannot read what is open")
		}
		hidden, err := store.Hidden(ctx, subject, scope, narrowed)
		if err != nil {
			return nil, core.Refused(in.Logger, err, "cannot read what is open")
		}
		atPackage, err := store.AtPackage(ctx, subject, scope, narrowed)
		if err != nil {
			return nil, core.Refused(in.Logger, err, "cannot read what is open")
		}

		out := &FindingsOutput{}
		out.Body.Total = total
		out.Body.Hidden = hidden
		out.Body.AtPackage = atPackage
		if hidden > 0 {
			out.Body.MinimumSeverity = floor.Word
		}
		out.Body.Items = make([]FindingBody, 0, len(groups))
		now := time.Now().UTC()
		for _, group := range groups {
			row := findingBody(group, now)
			out.Body.Items = append(out.Body.Items, row)
		}
		return out, nil
	})
}

// findingBody is one row of a findings list, however the list was narrowed.
//
// One spelling for both, because a row means the same thing on the list that
// spans products as on the one that does not — and two spellings is how a
// column comes to say something slightly different on one screen.
func findingBody(group finding.Group, now time.Time) FindingBody {
	row := FindingBody{
		Product: group.Product, ProductName: group.ProductName,
		Vulnerability: group.Vulnerability, Summary: group.Summary,
		Severity:  group.Severity,
		Component: group.Component, Version: group.Version, Upstream: group.Upstream,
		Source:    group.Source,
		Ecosystem: group.Ecosystem, Namespace: group.Namespace,
		FixState: core.FixState(group.FixState), FixedIn: group.FixedIn, FixedPackage: group.FixedPackage,
		Matched: core.MatchRoute(group.Matched),
		Owner:   group.Owner, Parent: group.Parent,
		Middle: group.Middle, Chains: group.Chains,
		Builds: group.Builds, BranchOrTag: group.BranchOrTag, Variant: group.Variant,
		BranchOrTagName: group.BranchOrTagName,
		VariantName:     group.VariantName,
		Labels:          group.Labels,
		Fold:            group.Fold, Packages: group.Packages, Consumers: group.Consumers,
		Occurrences: group.Occurrences, Answered: group.Answered,
		State: core.Standing(group.State), SentBack: group.SentBack,
		Exploited: group.Exploited, Incident: group.Incident,
		Likelihood:         float64(group.LikelihoodPPM) / 1_000_000,
		Score:              float64(group.ScoreCenti) / 100,
		ScoreVersion:       group.ScoreVersion,
		NoDeadline:         core.NoDeadline(group.NoDeadline),
		Undisclosed:        group.Undisclosed,
		PublicationUnknown: group.PublicationUnknown,
	}
	if group.DiscloseAt != nil {
		row.DiscloseAt = group.DiscloseAt.UTC().Format(time.DateOnly)
	}
	if !group.OpenedAt.IsZero() {
		row.Opened = group.OpenedAt.UTC().Format(time.DateOnly)
	}
	if group.DueAt != nil {
		row.Due = group.DueAt.UTC().Format(time.DateOnly)
		// Rounded down, not toward zero, the way the running-out list
		// rounds it: truncation reports something twelve hours overdue
		// as having zero days left, which reads as due today.
		left := int(math.Floor(group.DueAt.Sub(now).Hours() / 24))
		row.DaysLeft = &left
	}
	return row
}

func registerComponentFindings(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "list-finding-components", Method: http.MethodGet,
		Path:    "/v1/products/{product}/findings/components",
		Summary: "List findings by component",
		Description: "One row per component and version, with how many distinct issues are " +
			"open against it and how many occurrences those have. The level above the findings " +
			"list: it answers where the weight is rather than what is wrong, which is the " +
			"question somebody asks before deciding what to read and what to put aside.\n\n" +
			"It is also how a person finds the one package worth hiding. On a switch " +
			"operating-system image the kernel carried 4,943 of 6,822 findings rows and the " +
			"next largest contributor carried 58 — a fact no list of issues makes visible, " +
			"because ordered by urgency it just looks like a long list.\n\n" +
			"Takes the same filters as the findings list, so the two agree about what is " +
			"being counted. Ordered by how many issues, not by urgency: making urgency the " +
			"default would reproduce the findings list at worse resolution. Each row says " +
			"what its weight is made of — the issues by severity, and the worst among them — " +
			"because ranking by count alone answers this view's own question backwards: a " +
			"package with forty-four issues outranks one with three criticals. `sort` takes " +
			"every key the findings list takes, read of the package rather than of one " +
			"finding — the worst of what is open against it (`severity`, `urgency`, `epss`), " +
			"the oldest thing in it (`age`), the soonest deadline in it (`deadline`) and how " +
			"far it reaches (`occurrences`) — and `asc` orders the other way.\n\n" +
			"`branch_or_tag` and `variant` are optional and independent, as they are on the findings " +
			"list: with either left out this counts across every build under the product that " +
			"matches the rest. `beneath` is a walk over one build's edges and is refused " +
			"unless both are named.\n\n" +
			"`limit=0` returns `total` alone, with no rows.",
		Tags: []string{"Findings"},
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		Product     string `path:"product"`
		BranchOrTag string `query:"branch_or_tag" doc:"Limit to one branch or tag. Left out, every one under the product"`
		Variant     string `query:"variant" doc:"Limit to one variant. Left out, every one under the product, and independent of the branch"`
		core.AtOneBuild
		core.Narrowing
		core.CountedPaging
	}) (*ComponentFindingsOutput, error) {
		in := core.Of(ctx, in)
		at, err := core.ListNarrowed(ctx, in, core.ScopeQuery{
			Product: input.Product, BranchOrTag: input.BranchOrTag, Variant: input.Variant,
		}, input.AtOneBuild, input.Narrowing, "cannot tell what is worth triaging here")
		if err != nil {
			return nil, err
		}
		subject, scope, narrowed := at.Subject, at.Scope, at.Filter
		store := finding.NewStore(in.DB.DB)
		out := &ComponentFindingsOutput{}
		if input.Limit == 0 {
			total, err := store.CountComponentGroups(ctx, subject, scope, narrowed)
			if err != nil {
				return nil, core.Refused(in.Logger, err, "cannot read what is open")
			}
			out.Body.Total = total
			out.Body.Items = []ComponentFindingBody{}
			return out, nil
		}
		groups, total, err := store.ComponentGroups(ctx, subject, scope,
			input.Limit, input.Offset, narrowed)
		if err != nil {
			return nil, core.Refused(in.Logger, err, "cannot read what is open")
		}

		out.Body.Total = total
		out.Body.Items = make([]ComponentFindingBody, 0, len(groups))
		for _, group := range groups {
			upgrades := make([]core.UpgradeBody, 0, len(group.Upgrades))
			for _, each := range group.Upgrades {
				upgrades = append(upgrades, core.UpgradeBody{To: each.To, Package: each.Package, FixedHere: each.FixedHere,
					Reached: each.Reached, Ordered: each.Ordered})
			}
			out.Body.Items = append(out.Body.Items, ComponentFindingBody{
				Component: group.Component, Version: group.Version, Upstream: group.Upstream,
				Source:     group.UpstreamName,
				Ecosystem:  group.Ecosystem,
				Namespace:  group.Namespace,
				BySeverity: group.BySeverity, Worst: core.Band(group.Worst),
				Issues: group.Issues, Occurrences: group.Occurrences, Exploited: group.Exploited,
				Incident: group.Incident,
				Upgrades: upgrades,
			})
		}
		return out, nil
	})
}

// ReferenceBody is somewhere an issue is written up, or fixed.
type ReferenceBody struct {
	URL  string             `json:"url"`
	Kind core.ReferenceKind `json:"kind" doc:"The kind of reference. A patch is the change itself"`
	// Branches is filled from a copy of the repository a patch link names,
	// where this deployment keeps one (REQ-78). A fix is backported as a
	// separate commit to each maintained branch, and this says which link is
	// which.
	Branches    []string `json:"branches,omitempty" doc:"The branches of its repository that contain the commit this patch link names, in version order. At most 100 are listed"`
	BranchCount int      `json:"branch_count,omitempty" doc:"How many branches contain the commit, which may be more than are listed"`
	Lookup      string   `json:"lookup,omitempty" enum:"found,absent" doc:"'found' is a commit the copy of its repository holds. 'absent' is a hash the copy does not resolve to one commit: no commit has it, or it is an abbreviation more than one object shares. Omitted where no copy has been asked, or where the link names no commit"`
}

// LinkBody is somewhere to read about this issue or this package, worked out
// from the identifiers held here.
type LinkBody struct {
	URL  string `json:"url"`
	Name string `json:"name" doc:"The destination — the issue's record, a distribution's answer about it, or the package's own page"`
}

// StepBody is one component on the way down to another.
type StepBody struct {
	Component string `json:"component"`
	Version   string `json:"version,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty" doc:"The kind of package the step is, as its identifier spells it"`
	Namespace string `json:"namespace,omitempty" doc:"The namespace its package identifier names, where it names one"`
}

// BuildClaimBody is one claim the build makes about a finding.
type BuildClaimBody struct {
	Status        string `json:"status" doc:"What the build says, in the VEX vocabulary"`
	Justification string `json:"justification,omitempty" doc:"The VEX justification term it gave"`
	Statement     string `json:"statement,omitempty" doc:"The words it gave: why the flaw does not apply, or the workaround where it does"`
	Notes         string `json:"notes,omitempty" doc:"The status notes it gave, at any status: an OpenVEX statement's status_notes. Plain text, never markdown"`
	Subject       string `json:"subject" doc:"The component the claim names"`
	Version       string `json:"version,omitempty" doc:"The version of that component the claim names, where it names one"`
	Within        string `json:"within,omitempty" doc:"The product of the build the claim names the component as shipping inside, where it names one. The claim applies beneath that product"`
	WithinVersion string `json:"within_version,omitempty" doc:"The version of that product"`
	Pedigree      bool   `json:"pedigree,omitempty" doc:"Whether the claim arrived on the component itself, as a patch declaring what it fixes"`
	Publisher     string `json:"publisher,omitempty" doc:"Whose VEX document the claim came from, where it was uploaded on its own rather than with the inventory"`
	Document      string `json:"document,omitempty" doc:"The VEX document the claim came from, where it was uploaded on its own"`
}

// SittingBody is one occurrence of a component in this build.
type SittingBody struct {
	Occurrence string `json:"occurrence" doc:"Name this when recording a decision about it"`
	// Component is the package of the fold this occurrence holds. A finding covers
	// every binary one source package was built at one version, so an occurrence
	// named only by its consumer leaves a reader unable to tell one from
	// another.
	Component string `json:"component" doc:"The package of the source package this occurrence is"`
	Consumer  string `json:"consumer,omitempty" doc:"The consumer that pulls the component in. Absent where the build holds it directly"`
	// DeclaredAs is the producer's own word and nothing here reads it. It is
	// not a rank input, not a prefilled outcome, and nothing is hidden by it:
	// reading "build" as "does not ship" is wrong for every compiled language.
	DeclaredAs         string `json:"declared_as,omitempty" doc:"The producer's own word for this dependency, where it said anything: a CycloneDX component scope, or an SPDX lifecycle scope. Evidence, and nothing acts on it"`
	Suppressed         bool   `json:"suppressed,omitempty" doc:"The build has already argued this occurrence away"`
	AnsweredBy         string `json:"answered_by,omitempty" doc:"The supplier whose statement answers this occurrence on the routes that run through their product. The occurrence stays open for the routes outside it"`
	AnsweredIn         string `json:"answered_in,omitempty" doc:"The supplier's product those routes run through"`
	DecisionOccurrence int64  `json:"decision_occurrence,omitempty" doc:"The decision already standing at this occurrence, where one does. Not the same as suppressed, which is the build's own argument"`
	Decision           int64  `json:"decision,omitempty" doc:"The decision that occurrence belongs to, so a decision shown on this finding can name the occurrences it covers rather than only count them"`
	// DeferredDays is what a deferral asked for here is added to before it is
	// measured against the threshold, so the form can say which side of it a
	// date falls on before it is sent. Fractional, because the threshold is
	// compared with exact durations and a whole number of days moves the line.
	DeferredDays float64 `json:"deferred_days,omitempty" doc:"The total this occurrence has been put off for, in days and parts of a day, across every deferral recorded about it, taken back ones included for the span they stood"`
	// Chain is display rather than identity. A decision occurrence is keyed on the
	// direct consumer and nothing else, which is what keeps one decision from
	// multiplying by every route through the graph.
	Chain []StepBody `json:"chain,omitempty" doc:"The way down to here, the build first and this component last; for a component nothing pulls in, the build and itself. Empty where every way up from it is longer than the tree is drawn"`
}

// RatingBody is one published rating of an issue.
type RatingBody struct {
	Version string  `json:"version" doc:"The scoring system's version, as the report states it"`
	Score   float64 `json:"score" doc:"The score the publisher states for the vector"`
	Vector  string  `json:"vector" doc:"The vector the score is worked out from"`
	Source  string  `json:"source,omitempty" doc:"The publisher, where the report names them"`
	Kind    string  `json:"kind,omitempty" doc:"The rating's rank: primary or secondary"`
}

// ratingBodies is the ratings an issue holds, in the order they were read.
func ratingBodies(ratings []finding.CVSS) []RatingBody {
	if len(ratings) == 0 {
		return nil
	}
	out := make([]RatingBody, 0, len(ratings))
	for _, rating := range ratings {
		version := rating.Version
		if version == "" {
			version = strconv.Itoa(rating.Generation)
		}
		out = append(out, RatingBody{
			Version: version, Score: float64(rating.ScoreCenti) / 100,
			Vector: rating.Vector, Source: rating.Source, Kind: rating.Kind,
		})
	}
	return out
}

// EvidenceBody is everything held about one issue in one component.
type EvidenceBody struct {
	Vulnerability string   `json:"vulnerability"`
	Aliases       []string `json:"aliases,omitempty" doc:"Other names the same issue is known by"`
	AliasesByHand []string `json:"aliases_by_hand,omitempty" doc:"Every name somebody recorded by hand, the one it is filed under included, which are the ones that may be removed"`
	Severity      string   `json:"severity,omitempty" doc:"As the data rates it. A word"`
	// Assessed is our own rating, where somebody has recorded one.
	// Both are carried and both are shown: a rating of ours put where the
	// world's goes reads as the world's, and the first person to check
	// against the public record finds a discrepancy nobody declared.
	Assessed string  `json:"assessed,omitempty" doc:"This deployment's own rating, where somebody has said something. This is what ranks; severity is the published word"`
	Score    float64 `json:"score,omitempty" doc:"The same judgment as a number, where one is published"`
	Vector   string  `json:"vector,omitempty" doc:"The score's assumptions — reachability, privilege, interaction"`
	// ScoreVersion is where the number came from. Everything else a scan
	// says carries its provenance; the one number a deadline is set from
	// carries none.
	ScoreVersion string       `json:"score_version,omitempty" doc:"The scoring system the number is on, as the report states it"`
	ScoreSource  string       `json:"score_source,omitempty" doc:"The publisher, where the report names them"`
	ScoreKind    string       `json:"score_kind,omitempty" doc:"The rating's rank: primary or secondary"`
	Ratings      []RatingBody `json:"ratings,omitempty" doc:"Every published rating of the issue, one per generation of the scoring system, newest first"`
	Exploited    bool         `json:"exploited,omitempty" doc:"Somebody is known to be exploiting this"`
	Likelihood   float64      `json:"likelihood,omitempty" doc:"Published probability of exploitation, 0 to 1"`
	// Incident is what has been recorded in this product about being
	// exploited through the issue, newest first. Not the flag above: that is a
	// feed's word about the world, and this is somebody here saying this
	// product was the thing attacked.
	//
	// Cleared records are among them rather than hidden. What was said and
	// then taken back is part of the answer to what was known and when.
	Incidents []core.IncidentBody `json:"incidents,omitempty" doc:"The incidents recorded in this product through this issue, newest first. At most one of them stands; the rest were cleared"`
	// LikelihoodPercentile ranks the estimate against every other published
	// one, and the day beside it dates the forecast. The probability alone is
	// unreadable — nobody acts on 0.00042 — and it is a thirty-day forecast
	// recomputed daily, so the day it covers is part of it.
	LikelihoodPercentile float64             `json:"likelihood_percentile,omitempty" doc:"The estimate's standing among all published ones, 0 to 1"`
	LikelihoodOn         string              `json:"likelihood_on,omitempty" doc:"The day the estimate was computed for, as a date"`
	Weaknesses           []core.WeaknessBody `json:"weaknesses,omitempty" doc:"The kinds of flaw, as CWE identifiers with their names, the root cause first"`
	Description          string              `json:"description,omitempty"`
	Advisory             string              `json:"advisory,omitempty" doc:"The issue's write-up"`
	// References carries patches first, because for somebody deciding whether
	// to backport rather than upgrade, the change itself is the answer.
	References []ReferenceBody `json:"references,omitempty"`
	// Links are derived here rather than relayed. A scanner points at whatever
	// its data carried, which for a package matched by identifier is often
	// another distribution's write-up and need not include the issue's own
	// record at all.
	Links []LinkBody `json:"links,omitempty"`

	Component    string        `json:"component"`
	Version      string        `json:"version"`
	Upstream     string        `json:"upstream,omitempty" doc:"The upstream a fork was made from, where it is one"`
	FixState     core.FixState `json:"fix_state,omitempty"`
	FixedIn      string        `json:"fixed_in,omitempty" doc:"The version that resolves it: of fixed_package where that is set, and of the component otherwise"`
	FixedPackage string        `json:"fixed_package,omitempty" doc:"The operating system package fixed_in is a version of, where the fix to take is a newer version of the package that installed the component"`
	// Matched is the route this occurrence was reached by and MatchedFrom the data
	// that supplied it. The source sits here rather than on the issue because
	// one issue reached through two ecosystems has two answers and the issue
	// holds one, which is how a package from one distribution links to
	// another's tracker.
	Matched     core.MatchRoute `json:"matched,omitempty"`
	MatchedFrom string          `json:"matched_from,omitempty" doc:"The source of this match"`
	// The evidence for the judgment `matched` asks for, rather than a second
	// way of making it. Recorded as the scanner wrote them and never parsed:
	// deciding whether a version falls inside a range needs an ordering per
	// ecosystem, which this does not have and does not attempt.
	MatchedIn      string   `json:"matched_in,omitempty" doc:"The body of vulnerability data that answered, as the scanner names it — an ecosystem's own advisories against the national database's identifiers"`
	MatchedRange   string   `json:"matched_range,omitempty" doc:"The version range this match fired on. For a distribution's package reached by identifier it is an upstream range, which names no packaging revision and so cannot see a backported fix"`
	MatchedThrough string   `json:"matched_through,omitempty" doc:"The source package the scanner matched this through, where every detail of the match was through it. Absent where the match was on the package's own name, a CPE or more than one source, or where the scan that last applied it did not record sources"`
	MatchedNames   []string `json:"matched_names,omitempty" doc:"The other names the component's product is filed under in the National Vulnerability Database that the scanner matched this under, each as vendor:product, with the CPE's part in front where the two are the component's own, as o:linux:linux_kernel. Absent where it matched under the component's own name, or another way"`
	RecordFiles    []string `json:"record_files,omitempty" doc:"The source files the issue's CVE record says it is in, as the last scan reading the record had them"`
	FixedAt        string   `json:"fixed_at,omitempty" doc:"The date that version became available"`
	// ArrivedFrom says somebody moved this version and the issue came with it.
	// A different sentence aimed at a different person: whoever did the bump,
	// rather than whoever triages.
	ArrivedFrom string `json:"arrived_from,omitempty" doc:"The version this was upgraded from, where the upgrade did not resolve it"`

	// Labels are the words people put on this, as they were typed.
	Labels []string `json:"labels,omitempty" doc:"The labels somebody put on this. Free text, no fixed vocabulary"`

	// Opened and FoundBy are when this first appeared here and what
	// produced it. The run that answered is not the run that answers now,
	// so this cannot be worked out again later — and without it the scanner
	// and vulnerability database behind a finding dismissed on 3 March have no
	// record at all.
	Opened string `json:"opened,omitempty" doc:"The earliest of these occurrences first appearing here, as a date"`
	// Due and NoDeadline are the same pair the list carries. The screen
	// somebody decides on needs both.
	Due      string `json:"due,omitempty" doc:"The date it runs out. The earliest among its occurrences, which is the one that makes the whole finding late"`
	DaysLeft *int   `json:"days_left,omitempty" doc:"Negative once it is overdue"`
	// The same words the list body declares, and the words the store emits.
	// A consumer validating against the published document rejects a body
	// carrying a word the enum omits, and a TypeScript one cannot narrow on it.
	NoDeadline core.NoDeadline    `json:"no_deadline,omitempty" doc:"The reason there is no deadline: not-rated when a flaw recorded here has no severity yet, below-minimum-severity when this product does not consider it worth triaging, nothing-to-take when upstream has released no fix, or has scheduled none on an issue nobody is exploiting, or an operating system package built elsewhere installed the component and no newer version of that package is known, out-of-support when its release is past end of life or was built once. Where more than one holds, the narrowest is the one reported"`
	FoundBy    *core.MeasuredBody `json:"found_by,omitempty" doc:"The provenance: the scanner, its version, and the vulnerability database it read at the time. Absent on something a person recorded, which no run found"`

	// Recorded says a person entered this rather than a scanner reporting it,
	// which is the one thing that decides whether it can be closed by hand.
	Recorded bool `json:"recorded,omitempty" doc:"Somebody recorded this here rather than a scanner reporting it. Only such a finding can be closed as fixed by hand"`

	// Undisclosed says this has not been announced and DiscloseAt when the
	// embargo ends. The screen's standing notice is what somebody has to
	// be unable to miss before they say anything about it.
	Undisclosed bool   `json:"undisclosed,omitempty" doc:"This has not been announced. Anything said about it outside this deployment discloses it"`
	DiscloseAt  string `json:"disclose_at,omitempty" doc:"The date the embargo ends. Reaching it discloses nothing by itself"`

	// LatestVersion is what upstream has released. Absent unless this
	// deployment has turned asking on, which is off by default because it
	// sends a component's name to a public index.
	LatestVersion    string `json:"latest_version,omitempty" doc:"The newest version the ecosystem's own index knows of"`
	LatestReleasedAt string `json:"latest_released_at,omitempty" doc:"The date that version shipped"`
	NothingSince     bool   `json:"nothing_since,omitempty" doc:"Upstream has released nothing since the year this issue was named, and there is no fix. Two dates compared — it says why there is no fix, not that the project is abandoned"`

	Occurrences []SittingBody `json:"occurrences"`
	// Claimed is what the build says about the occurrences shown, in its own
	// words: the reason an occurrence is marked or closed, and the workaround where
	// the build says the flaw applies.
	Claimed []BuildClaimBody `json:"claimed" doc:"The build's own claims covering any of the occurrences shown, the ones that answer an occurrence first"`

	// AssignedTo is who is dealing with this, by sign-in identity. Empty means
	// nobody — and it is the same field the assignment route writes, so the
	// screen somebody reads a finding on is the screen they can hand it over
	// from. Being able to record a decision about something and not to say who
	// is dealing with it is a strange half of the same job.
	//
	// One name for the whole finding, because assignment is set for the whole
	// group at once. Where the occurrences somehow disagree it is left empty rather
	// than naming one of them, which is the same rule the deadline list uses.
	AssignedTo string `json:"assigned_to,omitempty" doc:"The party dealing with this, by sign-in identity. Empty means nobody, or not everywhere the same person"`
	// AssignedByRule names the assignment rule that placed this, where a rule did
	// rather than a person. A placement nobody can explain is one nobody
	// can correct.
	AssignedByRule string `json:"assigned_by_rule,omitempty" doc:"The assignment rule that placed this, where one did. Empty means a person did, or nobody has"`

	// Standing is the decisions in force here, so the finding is the
	// working screen after a decision as well as before it: the live
	// decisions covering any of its occurrences, the decisions that
	// stopped applying with their reasoning offered back, and approved
	// decisions about other issues at the same occurrences that may reach this one.
	Standing []core.StandingDecisionBody `json:"standing" doc:"Live decisions covering any of this finding's occurrences, newest first. A proposed one needing approval is waiting for a second person, and one needing nobody is in force"`
	Previous []core.EarlierBody          `json:"previous" doc:"Decisions made at these occurrences that lapsed or were withdrawn, newest first, with their reasoning"`
	Similar  []core.SimilarBody          `json:"similar" doc:"Approved not-applicable decisions about other issues at the same component and consumer, which extends can carry to this one. At most five"`
	// Elsewhere is another product's decision about this same issue at this
	// same occurrence. Evidence and a prefill, never an outcome: the software
	// shipped around a component differs between products, which is the whole
	// reason an occurrence is a component at a position.
	Elsewhere []core.ElsewhereBody `json:"elsewhere" doc:"Approved decisions about this same issue at this same occurrence in another product. Evidence to read and quote, and never a decision about this product. At most five"`

	// Said is the third layer beside the build's own claims and our
	// decisions: the claims a distribution, an upstream security team or a
	// supplier has published about this component. Evidence and a prefill. A
	// supplier's statement about its own product is applied by the run, at
	// the occurrences inside that product, and is here as the evidence for it.
	Said []core.SaidBody `json:"said" doc:"What publishers have said about this, from VEX documents and supplier advisories uploaded here or read from a supplier's directory. Evidence, and a prefill; a supplier's statement that its own product is not affected closes the occurrences inside that product at the next scan"`
}

func registerFindingDetail(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "get-finding", Method: http.MethodGet,
		Path: "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}" +
			"/findings/{issue}/components/{component}",
		Summary: "Get everything known about one finding",
		Description: "Returns the full record for one issue in one component of a build: the " +
			"description, the advisory, every reference the data carries with patches listed " +
			"first, the score and what it assumes, whether it is known to be exploited and how " +
			"likely exploitation is, the weakness classification, what upstream has done about " +
			"it, and every occurrence of the component here.\n\n" +
			"This is what a triage decision is made from, so it is gathered into one request. " +
			"Each entry in `occurrences` carries the `occurrence` identity to name when recording a " +
			"decision about it.\n\n" +
			"A component name is not unique within a build. `version` says which where it ships " +
			"at several, `ecosystem` where two share a version, and `namespace` where two share " +
			"an ecosystem. A name that still matches more than one is refused with 409, naming " +
			"the choices; where the issue is open at only one of them, that one is answered.",
		Tags: []string{"Findings"},
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		Product       string `path:"product"`
		BranchOrTag   string `path:"branch_or_tag"`
		Variant       string `path:"variant"`
		Vulnerability string `path:"issue" doc:"The issue, by any name it is known under"`
		Component     string `path:"component" doc:"The component's name, as the findings list gives it"`
		core.ComponentQuery
	}) (*struct{ Body EvidenceBody }, error) {
		in := core.Of(ctx, in)
		subject, err := core.Reading(ctx)
		if err != nil {
			return nil, err
		}
		named, err := core.LocatedVisibly(ctx, in, subject, input.Product, input.BranchOrTag, input.Variant)
		if err != nil {
			return nil, err
		}
		build, err := core.BuildRow(ctx, in, named.BranchOrTagID, named.VariantID)
		if err != nil {
			return nil, err
		}

		issue, err := core.IssueHere(ctx, in, subject, named.ProductID, input.Vulnerability)
		if err != nil {
			return nil, err
		}
		// Name and version together, because a name alone is not unique: a
		// real image ships three vendored versions of one library, and
		// resolving the name on its own answers about whichever was interned
		// first — for two of the three rows, an issue it does not carry.
		component, err := core.ComponentCarrying(ctx, in, subject, build.ID, issue,
			input.Component, input.Choice(), func(err error) error { return core.AmbiguousOrMissing(in.Logger, err) })
		if err != nil {
			return nil, err
		}

		evidence, err := finding.NewStore(in.DB.DB).Detail(ctx, subject, build.ID, issue, component)
		if err != nil {
			return nil, core.Absent(in.Logger, err, "that finding could not be read", core.NoSuchFinding)
		}
		body := evidenceBody(*evidence)
		if err := labelPatches(ctx, in.DB.DB, body.References); err != nil {
			return nil, core.WentWrong(in.Logger, "which branches carry the patches could not be read", err)
		}
		if err := putOff(ctx, in, subject, named.ProductID, issue, body.Occurrences); err != nil {
			return nil, core.WentWrong(in.Logger, "how long these occurrences were put off could not be read", err)
		}
		// The record kept in this product, where one stands. Read here rather
		// than in the detail because it is the triage record's, and what it
		// carries — the moment something became known, the grounds, who wrote
		// them — is what a reader of the finding is asking about when the row
		// is at the top of the list and nothing on the page says why.
		if body.Incidents, err = incidentAt(ctx, in, subject,
			named.ProductID, issue, input.Vulnerability); err != nil {
			return nil, core.WentWrong(in.Logger,
				"what this product was exploited through could not be read", err)
		}

		// The build's own occurrences, with the versions it ships at each:
		// what stands is matched by key, and a key carries versions an
		// occurrence's name alone does not.
		keyed, err := finding.NewStore(in.DB.DB).OccurrencesFor(ctx, subject, build.ID, issue, component)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "where this sits could not be read", err)
		}
		body.Standing, body.Previous, body.Similar, body.Elsewhere, err = decidedAbout(ctx, in,
			subject, named.ProductID, issue, keyed)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "what was decided here could not be read", err)
		}

		// What publishers have said, matched on every name the issue is known
		// by: the identifier a publisher chose is a preference of whichever
		// database they consulted rather than a property of the issue.
		said, err := finding.NewStore(in.DB.DB).SaidAbout(ctx, subject, named.ProductID,
			issue, append([]string{body.Vulnerability}, body.Aliases...),
			body.Component, evidence.Purl, build.ID, component)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "what publishers say could not be read", err)
		}
		for _, one := range said {
			// Offered for the version this occurrence ships, because a statement
			// naming a version is about that version: a publisher saying
			// something is fixed in one is saying nothing about another.
			// The component's own identifier where it has one, and its stated
			// version otherwise. The two spellings differ — a Go module is
			// `go1.26.3` and its identifier says `1.26.3` — and the matching
			// path already asks it this way, so asking differently here makes
			// a claim about exactly the version shipped offer nothing.
			at := graph.PartsOfPurl(evidence.Purl).Version
			if at == "" {
				at = evidence.Version
			}
			offers, _ := one.PrefillsFor(at)
			// A declined statement is offered to nobody.
			if one.DeclinedAt != nil {
				offers = ""
			}
			body.Said = append(body.Said, core.SaidBody{
				ID: one.ID, Publisher: one.Publisher,
				Source: core.EvidenceSource(one.Source), Identifier: one.Identifier,
				Status: one.Status, About: one.About,
				Justification: one.Justification, Statement: one.Statement, Notes: one.Notes,
				Document: one.Document, At: one.UploadedAt.UTC().Format(time.DateOnly),
				Offers:     core.OutcomeOffered(offers),
				ForAnybody: one.Placement == finding.PlacedAnybody,
				Declined:   one.DeclinedAt != nil,
			})
		}
		return &struct{ Body EvidenceBody }{Body: body}, nil
	})
}

func evidenceBody(e finding.Evidence) EvidenceBody {
	body := EvidenceBody{
		Vulnerability: e.Vulnerability, Aliases: e.Aliases, AliasesByHand: e.AliasesByHand,
		Severity: e.Severity,
		Assessed: e.Assessed,
		Score:    float64(e.ScoreCenti) / 100, Vector: e.Vector,
		ScoreVersion: e.ScoreVersion, ScoreSource: e.ScoreSource, ScoreKind: e.ScoreKind,
		Ratings:   ratingBodies(e.Ratings),
		Exploited: e.Exploited, Likelihood: float64(e.LikelihoodPPM) / 1_000_000,
		LikelihoodPercentile: float64(e.LikelihoodPercentilePPM) / 1_000_000,
		// The day rather than an instant: the estimate is computed per day,
		// and a timestamp would state a precision the feed does not have.
		LikelihoodOn: core.DayOf(e.LikelihoodOn),
		Weaknesses:   core.Weaknesses(e.Weaknesses), Description: e.Description, Advisory: e.Advisory,
		Component: e.Component, Version: e.Version, Upstream: e.Upstream,
		FixState: core.FixState(e.FixState), FixedIn: e.FixedIn, FixedPackage: e.FixedPackage,
		ArrivedFrom: e.ArrivedFrom,
		Matched:     core.MatchRoute(e.Matched), MatchedFrom: e.MatchedFrom,
		MatchedIn: e.MatchedIn, MatchedRange: e.MatchedRange, Recorded: e.Recorded,
		MatchedThrough: e.MatchedThrough, MatchedNames: e.MatchedNames, RecordFiles: e.RecordFiles,
		LatestVersion: e.LatestVersion, NothingSince: e.NothingSince,
		AssignedTo: e.AssignedTo, Undisclosed: e.Undisclosed, AssignedByRule: e.AssignedByRule,
		Labels:      e.Labels,
		Occurrences: make([]SittingBody, 0, len(e.Occurrences)),
		Claimed:     make([]BuildClaimBody, 0, len(e.Claimed)),
		Standing:    []core.StandingDecisionBody{}, Previous: []core.EarlierBody{}, Similar: []core.SimilarBody{},
		Elsewhere: []core.ElsewhereBody{},
		Said:      []core.SaidBody{},
	}
	if !e.OpenedAt.IsZero() {
		body.Opened = e.OpenedAt.UTC().Format(time.DateOnly)
	}
	if e.DueAt != nil {
		body.Due = e.DueAt.UTC().Format(time.DateOnly)
		// Rounded down, not toward zero, the way every other screen rounds it:
		// truncation reports something twelve hours overdue as having zero
		// days left, which reads as due today rather than as late.
		left := int(math.Floor(time.Until(*e.DueAt).Hours() / 24))
		body.DaysLeft = &left
	} else {
		body.NoDeadline = core.NoDeadline(e.NoDeadline)
	}
	if e.FoundBy != nil {
		body.FoundBy = &core.MeasuredBody{
			Scanner: e.FoundBy.Scanner, ScannerVersion: e.FoundBy.ScannerVersion,
			DatabaseVersion: e.FoundBy.DatabaseVersion, RecordsVersion: e.FoundBy.RecordsVersion,
			RanHere: e.FoundBy.RanHere,
		}
		if e.FoundBy.RanAt != nil {
			body.FoundBy.RanAt = core.Stamp(*e.FoundBy.RanAt)
		}
	}
	if e.LatestReleasedAt != nil {
		body.LatestReleasedAt = e.LatestReleasedAt.UTC().Format(time.DateOnly)
	}
	if e.FixedAt != nil {
		body.FixedAt = e.FixedAt.UTC().Format(time.DateOnly)
	}
	if e.DiscloseAt != nil {
		body.DiscloseAt = e.DiscloseAt.UTC().Format(time.DateOnly)
	}
	for _, reference := range e.References {
		body.References = append(body.References, ReferenceBody{
			URL: reference.URL, Kind: core.ReferenceKind(reference.Kind),
		})
	}
	for _, link := range e.Links {
		body.Links = append(body.Links, LinkBody{URL: link.URL, Name: link.Name})
	}
	for _, decision := range e.Claimed {
		body.Claimed = append(body.Claimed, BuildClaimBody{
			Status: decision.Status, Justification: decision.Justification, Statement: decision.Statement,
			Notes:   decision.Notes,
			Subject: decision.Subject, Version: decision.Version,
			Within: decision.Within, WithinVersion: decision.WithinVersion,
			Pedigree: decision.Pedigree, Publisher: decision.Publisher, Document: decision.Document,
		})
	}
	for _, occurrence := range e.Occurrences {
		sitting := SittingBody{
			Occurrence: occurrence.OccurrenceIdentity, Component: occurrence.Component,
			Consumer: occurrence.Consumer, Suppressed: occurrence.Suppressed,
			AnsweredBy: occurrence.AnsweredBy, AnsweredIn: occurrence.AnsweredIn,
			DeclaredAs: occurrence.DeclaredAs,
		}
		if occurrence.DecisionOccurrence != nil {
			sitting.DecisionOccurrence = *occurrence.DecisionOccurrence
		}
		if occurrence.Decision != nil {
			sitting.Decision = *occurrence.Decision
		}
		for _, step := range occurrence.Chain {
			sitting.Chain = append(sitting.Chain, StepBody{
				Component: step.Name, Version: step.Version,
				Ecosystem: graph.EcosystemOf(step.Purl), Namespace: graph.NamespaceOf(step.Purl),
			})
		}
		body.Occurrences = append(body.Occurrences, sitting)
	}
	return body
}

// putOff fills in how long each occurrence has been put off for, in one read.
func putOff(ctx context.Context, in core.Deps, subject access.Subject, productID,
	vulnerabilityID int64, occurrences []SittingBody) error {
	if len(occurrences) == 0 {
		return nil
	}
	names := make([]string, 0, len(occurrences))
	for _, occurrence := range occurrences {
		names = append(names, occurrence.Occurrence)
	}
	totals, err := triage.NewStore(in.DB.DB).DeferredAt(ctx, subject, productID, vulnerabilityID, names)
	if err != nil {
		return err
	}
	for i := range occurrences {
		occurrences[i].DeferredDays = totals[occurrences[i].Occurrence].Hours() / 24
	}
	return nil
}

// labelPatches fills in the branches each patch link's commit is on, where a
// copy of its repository has been asked.
func labelPatches(ctx context.Context, db bun.IDB, references []ReferenceBody) error {
	var links []string
	for _, reference := range references {
		if reference.Kind == core.ReferenceKind(finding.Patch) {
			links = append(links, reference.URL)
		}
	}
	if len(links) == 0 {
		return nil
	}
	labels, err := patchbranch.Labels(ctx, db, links)
	if err != nil {
		return err
	}
	for i, reference := range references {
		label, ok := labels[reference.URL]
		if !ok || reference.Kind != core.ReferenceKind(finding.Patch) {
			continue
		}
		references[i].Branches = label.Branches
		references[i].BranchCount = label.Count
		references[i].Lookup = "absent"
		if label.Found {
			references[i].Lookup = "found"
		}
	}
	return nil
}
