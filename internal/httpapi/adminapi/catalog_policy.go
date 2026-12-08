// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package adminapi

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/danielgtaylor/huma/v2"
	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/publish"
	"github.com/nexthop-ai/openpsirt/internal/trail"
)

// Stating policy on what exists.
//
// Per-product policy that changes what the tool reports without anything
// being scanned. What moves what carries a deadline at all queues a rewrite of
// deadlines in its transaction: the line a product triages at, a product's end
// of life and a branch or tag's end of life. A release's details and a
// product's pair thresholds move no deadline and queue nothing; they sit here
// as the same kind of policy rather than beside the declarations they amend.
func registerCatalogPolicy(api huma.API, d core.Declaring) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "set-product-pair-thresholds", Method: http.MethodPut,
		Path:    "/v1/products/{product}/pair-thresholds",
		Summary: "Set when one pair's agreements are raised for a product",
		Description: "Sets this product's own thresholds for telling administrators that one " +
			"pair of people is agreeing to most of its work: the share of its agreements, as " +
			"a percentage, and the fewest people who may approve here for that share to count. " +
			"Both are replaced by what is sent, and zero or left off follows the deployment " +
			"again. Recorded in the administrative trail.",
		Tags: []string{"Catalog"}, DefaultStatus: http.StatusNoContent,
	}, core.DeploymentWide, ""), func(ctx context.Context, in *struct {
		Product string `path:"product"`
		Body    core.PairThresholdsBody
	}) (*struct{}, error) {
		d := d.In(ctx)
		if err := core.Administrating(ctx); err != nil {
			return nil, err
		}
		var share, approvers *int
		if in.Body.Share > 0 {
			share = &in.Body.Share
		}
		if in.Body.Approvers > 0 {
			approvers = &in.Body.Approvers
		}
		return &struct{}{}, core.Changing(ctx, d.DB, func(ctx context.Context, tx bun.Tx) error {
			store, product, err := core.ProductIn(ctx, d, tx, in.Product)
			if err != nil {
				return err
			}
			was, became := thresholdsSaid(product.PairShare, product.PairApprovers), thresholdsSaid(share, approvers)
			if was == became {
				return nil
			}
			if err := store.SetPairThresholds(ctx, product.ID, share, approvers); err != nil {
				return core.WentWrong(d.Logger, "those thresholds could not be recorded", err)
			}
			if err := core.Noted(ctx, tx, trail.Setting, "pair thresholds of "+product.Name,
				trail.Said(was, was != ""), trail.Said(became, became != "")); err != nil {
				return core.NotRecorded(d.Logger, err)
			}
			return nil
		})
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "set-product-own-packages", Method: http.MethodPut,
		Path:    "/v1/products/{product}/own-packages",
		Summary: "Set a product's own packages",
		Description: "Sets the package identifier prefixes naming this product's own operating " +
			"system packages: the deb, rpm and apk packages built here, such as pkg:deb/sonic/. " +
			"Every other operating system package is built elsewhere, and a component one " +
			"installs, such as a Python package or the Go modules inside a program it ships, " +
			"is judged through that package: where a scan reports the same issue against the " +
			"package, the package's finding is the one counted; otherwise the component's " +
			"finding stands with no fix to take until a newer version of the package is known.\n\n" +
			"Replaced by what is sent. An empty list names none, so every operating system " +
			"package is built elsewhere; a product whose own packages are unset judges nothing " +
			"through a package. Each build reads them at its next scan. A prefix that names " +
			"nothing, names a package of another kind, or holds a space or line break is " +
			"refused, naming it. Recorded in the administrative trail.",
		Tags: []string{"Catalog"}, DefaultStatus: http.StatusNoContent,
	}, core.DeploymentWide, ""), func(ctx context.Context, in *struct {
		Product string `path:"product"`
		Body    core.OwnPackagesBody
	}) (*struct{}, error) {
		d := d.In(ctx)
		if err := core.Administrating(ctx); err != nil {
			return nil, err
		}
		prefixes, err := ownPackages(in.Body.Prefixes)
		if err != nil {
			return nil, err
		}
		return &struct{}{}, core.Changing(ctx, d.DB, func(ctx context.Context, tx bun.Tx) error {
			store, product, err := core.ProductIn(ctx, d, tx, in.Product)
			if err != nil {
				return err
			}
			was, became := ownSaid(product.OwnPrefixes()), ownSaid(prefixes, true)
			if was != nil && *was == *became {
				return nil
			}
			if err := store.SetOwnPackages(ctx, product.ID, prefixes); err != nil {
				return core.WentWrong(d.Logger, "those packages could not be recorded", err)
			}
			if err := core.Noted(ctx, tx, trail.Setting, "own packages of "+product.Name,
				was, became); err != nil {
				return core.NotRecorded(d.Logger, err)
			}
			return nil
		})
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "list-product-package-namespaces", Method: http.MethodGet,
		Path:    "/v1/products/{product}/own-packages/namespaces",
		Summary: "List a product's package namespaces",
		Description: "Lists the namespaces of deb, rpm and apk packages in this product's most " +
			"recent build, the one whose scan was applied last, each as the package identifier " +
			"prefix naming it, such as pkg:deb/sonic/, with how many of the build's components " +
			"sit in it. These are the prefixes a product can name as its own packages. A package " +
			"whose identifier has no namespace is not listed. Empty where no scan of the product " +
			"was applied.",
		Tags: []string{"Catalog"},
	}, core.DeploymentWide, ""), func(ctx context.Context, in *struct {
		Product string `path:"product"`
	}) (*core.ListOutput[core.PackageNamespaceBody], error) {
		d := d.In(ctx)
		if err := core.Administrating(ctx); err != nil {
			return nil, err
		}
		subject, err := core.Reading(ctx)
		if err != nil {
			return nil, err
		}
		_, product, err := core.ProductIn(ctx, d, d.DB, in.Product)
		if err != nil {
			return nil, err
		}
		namespaces, err := d.Scans().PackageNamespaces(ctx, subject, product.ID)
		if err != nil {
			return nil, core.Refused(d.Logger, err, "cannot read this product's packages")
		}
		out := &core.ListOutput[core.PackageNamespaceBody]{}
		out.Body.Items = make([]core.PackageNamespaceBody, 0, len(namespaces))
		for _, one := range namespaces {
			out.Body.Items = append(out.Body.Items,
				core.PackageNamespaceBody{Prefix: one.Prefix, Components: one.Components})
		}
		return out, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "unset-product-own-packages", Method: http.MethodDelete,
		Path:    "/v1/products/{product}/own-packages",
		Summary: "Unset a product's own packages",
		Description: "Leaves this product's own operating system packages unset, so nothing it " +
			"ships is judged through an operating system package: every component keeps its own " +
			"fix state. To say the product builds no packages of its own, set an empty list " +
			"instead. Each build reads it at its next scan. Recorded in the administrative trail.",
		Tags: []string{"Catalog"}, DefaultStatus: http.StatusNoContent,
	}, core.DeploymentWide, ""), func(ctx context.Context, in *struct {
		Product string `path:"product"`
	}) (*struct{}, error) {
		d := d.In(ctx)
		if err := core.Administrating(ctx); err != nil {
			return nil, err
		}
		return &struct{}{}, core.Changing(ctx, d.DB, func(ctx context.Context, tx bun.Tx) error {
			store, product, err := core.ProductIn(ctx, d, tx, in.Product)
			if err != nil {
				return err
			}
			was := ownSaid(product.OwnPrefixes())
			if was == nil {
				return nil
			}
			if err := store.UnsetOwnPackages(ctx, product.ID); err != nil {
				return core.WentWrong(d.Logger, "those packages could not be unset", err)
			}
			if err := core.Noted(ctx, tx, trail.Setting, "own packages of "+product.Name,
				was, nil); err != nil {
				return core.NotRecorded(d.Logger, err)
			}
			return nil
		})
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "set-product-publication", Method: http.MethodPut,
		Path:    "/v1/products/{product}/publication",
		Summary: "Set whether a product's security documents are published",
		Description: "Sets whether this product's security documents are served to anybody " +
			"who asks, without signing in: its advisories once they have gone out and may " +
			"travel, a CSAF VEX document per issue, and an OpenVEX document per branch or tag. " +
			"Nothing is served for any product while the deployment does not publish at all, " +
			"and nothing about an undisclosed flaw is ever served.\n\n" +
			"Turned off, the product's documents are withdrawn and stop being served at once. " +
			"Turned on, they are written again by the next pass, a few minutes later. " +
			"Recorded in the administrative trail.",
		Tags: []string{"Catalog"}, DefaultStatus: http.StatusNoContent,
	}, core.DeploymentWide, ""), func(ctx context.Context, in *struct {
		Product string `path:"product"`
		Body    core.PublicationBody
	}) (*struct{}, error) {
		d := d.In(ctx)
		if err := core.Administrating(ctx); err != nil {
			return nil, err
		}
		return &struct{}{}, core.Changing(ctx, d.DB, func(ctx context.Context, tx bun.Tx) error {
			store, product, err := core.ProductIn(ctx, d, tx, in.Product)
			if err != nil {
				return err
			}
			held, err := store.Publishes(ctx)
			if err != nil {
				return core.WentWrong(d.Logger, "whether it publishes could not be read", err)
			}
			before := held[product.ID]
			// Withdrawn whenever it is off, stated again included, so stating
			// it off always leaves nothing of it served.
			if !in.Body.Publishes {
				if err := publish.NewStore(tx).TurnOff(ctx, product.ID); err != nil {
					return core.WentWrong(d.Logger, "its documents could not be withdrawn", err)
				}
			} else if !before {
				if err := store.SetPublishes(ctx, product.ID, true); err != nil {
					return core.WentWrong(d.Logger, "whether it publishes could not be recorded", err)
				}
			}
			if before == in.Body.Publishes {
				return nil
			}
			if err := core.Noted(ctx, tx, trail.Setting, "publication of "+product.Name,
				trail.Said(publishing(before), true),
				trail.Said(publishing(in.Body.Publishes), true)); err != nil {
				return core.NotRecorded(d.Logger, err)
			}
			return nil
		})
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "set-product-minimum-severity", Method: http.MethodPut,
		Path:    "/v1/products/{product}/minimum-severity",
		Summary: "Set a product's minimum severity",
		Description: "Sets the least severity worth triaging for one product, overriding what " +
			"the deployment says. Below it a finding is still recorded, still counted and " +
			"still reportable, and it carries no deadline — it is out of the working list, not " +
			"out of the system.\n\n" +
			"An empty value clears the override, so the product follows the deployment again. " +
			"Clearing is not the same as stating the deployment's current minimum severity: a product that " +
			"stated it would stop following when the deployment changed.\n\n" +
			"Deadlines are rewritten afterwards by a queued job, because moving the minimum " +
			"severity moves what is on a clock at all. The response returns before that has finished. " +
			"Stating the value already in force changes nothing and records nothing. " +
			"A full queue refuses the change with 503, recording nothing; send it again later.",
		Tags: []string{"Catalog"}, DefaultStatus: http.StatusNoContent,
	}, core.DeploymentWide, ""), func(ctx context.Context, in *struct {
		Product string `path:"product"`
		Body    core.MinimumSeverityBody
	}) (*struct{}, error) {
		d := d.In(ctx)
		if err := core.Administrating(ctx); err != nil {
			return nil, err
		}
		// The same words the deployment's minimum severity takes, checked the same way. A
		// product that could be set to something the deployment could not
		// would be a second vocabulary for one idea.
		word := strings.TrimSpace(strings.ToLower(string(in.Body.MinimumSeverity)))
		if word != "" && !slices.Contains(minimumSeverities, word) {
			return nil, huma.Error422UnprocessableEntity(
				fmt.Sprintf("%q is not a minimum severity — write one of %s, "+
					"or nothing at all to follow the deployment",
					in.Body.MinimumSeverity, strings.Join(minimumSeverities, ", ")))
		}
		if err := core.Changing(ctx, d.DB, func(ctx context.Context, tx bun.Tx) error {
			store, product, err := core.ProductIn(ctx, d, tx, in.Product)
			if err != nil {
				return err
			}
			// Absent means the product follows the deployment, which is a
			// different act from stating the deployment's current minimum severity: a
			// blank and an unset value have to stay distinguishable in the
			// record.
			before, err := store.MinimumSeverityOf(ctx, product.ID)
			if err != nil {
				return core.WentWrong(d.Logger, "that minimum severity could not be recorded", err)
			}
			if (before == nil && word == "") || (before != nil && *before == word) {
				return nil
			}
			if err := store.SetMinimumSeverity(ctx, product.ID, word); err != nil {
				return core.WentWrong(d.Logger, "that minimum severity could not be recorded", err)
			}
			// One product's minimum severity, recorded like the deployment's
			// own: it is one of the three levers that rewrite what this tool
			// reports without anything being scanned.
			if err := core.Noted(ctx, tx, trail.Setting, "minimum severity of "+product.Name,
				trail.Said(core.OrBlank(before), before != nil),
				trail.Said(word, word != "")); err != nil {
				return core.NotRecorded(d.Logger, err)
			}
			return d.RewriteDeadlines(ctx, tx)
		}); err != nil {
			return nil, err
		}
		return &struct{}{}, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "set-product-end-of-life", Method: http.MethodPut,
		Path:    "/v1/products/{product}/end-of-life",
		Summary: "Set when a product goes out of support",
		Description: "Sets the date support ends for every release of a product that has not " +
			"stated its own. Past it, nothing on the product carries a remediation deadline and " +
			"a build that stops being scanned is expected rather than a fault.\n\n" +
			"Nothing is deleted or hidden: the findings and the history stay, and stay " +
			"reportable. What ends is what is expected of us.\n\n" +
			"An empty date clears it, because extended support happens. Deadlines are rewritten " +
			"afterwards by a queued job; the response returns before that has finished. " +
			"Stating the date already in force changes nothing and records nothing. " +
			"A full queue refuses the change with 503, recording nothing; send it again later.",
		Tags: []string{"Catalog"}, DefaultStatus: http.StatusNoContent,
	}, core.DeploymentWide, ""), func(ctx context.Context, in *struct {
		Product string `path:"product"`
		Body    core.EndOfLifeBody
	}) (*struct{}, error) {
		d := d.In(ctx)
		if err := core.Administrating(ctx); err != nil {
			return nil, err
		}
		on, err := core.CalendarDate(in.Body.On)
		if err != nil {
			return nil, err
		}
		if err := core.Changing(ctx, d.DB, func(ctx context.Context, tx bun.Tx) error {
			store, product, err := core.ProductIn(ctx, d, tx, in.Product)
			if err != nil {
				return err
			}
			before := product.EOLOn
			if sameCalendarDay(before, on) {
				return nil
			}
			if err := store.SetProductEndOfLife(ctx, product.ID, on); err != nil {
				return core.WentWrong(d.Logger, "that date could not be recorded", err)
			}
			if err := core.Noted(ctx, tx, trail.Support, product.Name,
				onDay(before), onDay(on)); err != nil {
				return core.NotRecorded(d.Logger, err)
			}
			return d.RewriteDeadlines(ctx, tx)
		}); err != nil {
			return nil, err
		}
		return &struct{}{}, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "set-release-details", Method: http.MethodPut,
		Path:    "/v1/products/{product}/branches-and-tags/{branch_or_tag}/release",
		Summary: "Set when a release went out and what it was cut from",
		Description: "Records the day a tag actually shipped, and the branch it was cut " +
			"from.\n\n" +
			"Both are settable after the fact, because that is when they are usually " +
			"known. A tag is declared here so scans can be filed against it, which happens " +
			"whenever somebody gets to it — before the release, months after, or while " +
			"backfilling a year. Fixed at declaration, a release recorded late ordered after " +
			"ones that came out before it, and a year entered in an afternoon plotted as a " +
			"single day.\n\n" +
			"The date orders and labels the release-over-release chart. Left unset, the day " +
			"the release was declared here stands in.\n\n" +
			"The parent fills in, and never changes. It is what a branch is " +
			"compared against for release notes, and a pipeline that does not know declares " +
			"the tag without it — so saying it late is the same act arriving late, because " +
			"nothing had been said for it to contradict. Naming a different branch is refused, " +
			"and so is clearing one: a tag is one frozen point and it came from wherever it " +
			"came from. It is a branch and nothing is cut from itself; both are refused rather " +
			"than stored, because a cycle here is a comparison that never returns.\n\n" +
			"An empty date clears the date. An empty parent leaves whatever stands alone.",
		Tags: []string{"Catalog"}, DefaultStatus: http.StatusNoContent,
	}, core.DeploymentWide, ""), func(ctx context.Context, in *struct {
		Product     string `path:"product"`
		BranchOrTag string `path:"branch_or_tag"`
		Body        struct {
			ReleasedOn string `json:"released_on" doc:"The day it went out, as 2026-03-31. Empty clears it, and the day it was declared here stands in"`
			CutFrom    string `json:"cut_from,omitempty" doc:"The branch it was cut from, by name. Fills in where nothing has been said; naming a different one is refused, and empty leaves whatever stands alone"`
		}
	}) (*struct{}, error) {
		d := d.In(ctx)
		if err := core.Administrating(ctx); err != nil {
			return nil, err
		}
		on, err := core.CalendarDate(in.Body.ReleasedOn)
		if err != nil {
			return nil, err
		}
		// Both writes or neither, and every name they turn on resolved inside
		// the transaction that acts on it. Written apart, a date that cannot
		// be recorded leaves the parent filled in permanently — and the parent
		// is what a comparison walks, so the caller's refusal describes a
		// state the database no longer has.
		if err := core.Changing(ctx, d.DB, func(ctx context.Context, tx bun.Tx) error {
			store, product, branchOrTag, err := core.BranchOrTagIn(ctx, d, tx, in.Product, in.BranchOrTag)
			if err != nil {
				return err
			}
			if named := strings.TrimSpace(in.Body.CutFrom); named != "" {
				from, err := store.BranchOrTagByName(ctx, product.ID, named)
				if err != nil {
					return core.Undeclared(d.Logger, err, "the release it was cut from could not be looked up")
				}
				filled, err := store.FillInParent(ctx, branchOrTag.ID, from.ID)
				if err != nil {
					return core.Asked(d.Logger, err)
				}
				if filled {
					if err := core.Noted(ctx, tx, trail.Release, product.Name+" "+branchOrTag.Name+" cut from",
						nil, trail.Said(from.Name, true)); err != nil {
						return core.NotRecorded(d.Logger, err)
					}
				}
			}
			if sameCalendarDay(branchOrTag.ReleasedOn, on) {
				return nil
			}
			if err := store.SetReleasedOn(ctx, branchOrTag.ID, on); err != nil {
				return core.WentWrong(d.Logger, "that date could not be recorded", err)
			}
			if err := core.Noted(ctx, tx, trail.Release, product.Name+" "+branchOrTag.Name,
				onDay(branchOrTag.ReleasedOn), onDay(on)); err != nil {
				return core.NotRecorded(d.Logger, err)
			}
			return nil
		}); err != nil {
			return nil, err
		}
		return &struct{}{}, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "set-branch-or-tag-end-of-life", Method: http.MethodPut,
		Path:    "/v1/products/{product}/branches-and-tags/{branch_or_tag}/end-of-life",
		Summary: "Set when a branch or tag goes out of support",
		Description: "Sets the date support ends for one release, overriding what its product " +
			"says. Past it, nothing on the release carries a remediation deadline and a build " +
			"that stops being scanned is expected rather than a fault.\n\n" +
			"An empty date clears the override, so the release follows its product again. " +
			"Clearing is not the same as stating the product's current date: a release that " +
			"stated it would stop following when the product changed.\n\n" +
			"Deadlines are rewritten afterwards by a queued job; the response returns before " +
			"that has finished. Stating the date already in force changes " +
			"nothing and records nothing. " +
			"A full queue refuses the change with 503, recording nothing; send it again later.",
		Tags: []string{"Catalog"}, DefaultStatus: http.StatusNoContent,
	}, core.DeploymentWide, ""), func(ctx context.Context, in *struct {
		Product     string `path:"product"`
		BranchOrTag string `path:"branch_or_tag"`
		Body        core.EndOfLifeBody
	}) (*struct{}, error) {
		d := d.In(ctx)
		if err := core.Administrating(ctx); err != nil {
			return nil, err
		}
		on, err := core.CalendarDate(in.Body.On)
		if err != nil {
			return nil, err
		}
		if err := core.Changing(ctx, d.DB, func(ctx context.Context, tx bun.Tx) error {
			store, product, branchOrTag, err := core.BranchOrTagIn(ctx, d, tx, in.Product, in.BranchOrTag)
			if err != nil {
				return err
			}
			before := branchOrTag.EOLOn
			if sameCalendarDay(before, on) {
				return nil
			}
			if err := store.SetBranchOrTagEndOfLife(ctx, branchOrTag.ID, on); err != nil {
				return core.WentWrong(d.Logger, "that date could not be recorded", err)
			}
			if err := core.Noted(ctx, tx, trail.Support, product.Name+" "+branchOrTag.Name,
				onDay(before), onDay(on)); err != nil {
				return core.NotRecorded(d.Logger, err)
			}
			return d.RewriteDeadlines(ctx, tx)
		}); err != nil {
			return nil, err
		}
		return &struct{}{}, nil
	})
}

// sameCalendarDay reports whether two dates, either of which may be unset, name the
// same calendar day: a date stated again is no change to record.
func sameCalendarDay(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return core.DayOf(a) == core.DayOf(b)
}

// thresholdsSaid is a product's own pair thresholds as the trail records them,
// or empty where it follows the deployment on both.
func thresholdsSaid(share, approvers *int) string {
	var parts []string
	if share != nil {
		parts = append(parts, fmt.Sprintf("%d%%", *share))
	}
	if approvers != nil {
		parts = append(parts, fmt.Sprintf("%d approvers", *approvers))
	}
	return strings.Join(parts, ", ")
}

// ownSaid is a product's own packages as the trail says them: nil where
// unset, "none" where it names none.
func ownSaid(prefixes []string, stated bool) *string {
	switch {
	case !stated:
		return nil
	case len(prefixes) == 0:
		return new("none")
	}
	return new(strings.Join(prefixes, ", "))
}

// mostOwnPrefixLength is the longest prefix a product may name as its own,
// the bound a package identifier filter takes.
const mostOwnPrefixLength = 512

// ownPackages is the prefixes a product names as its own packages, trimmed,
// in lower case and each once, in the order sent. A prefix that names nothing,
// or a package no operating system installs, is refused: nothing would ever
// be judged differently by it.
func ownPackages(sent []string) ([]string, error) {
	out := make([]string, 0, len(sent))
	for _, one := range sent {
		typed := strings.ToLower(strings.TrimSpace(one))
		if typed == "" {
			continue
		}
		if strings.ContainsFunc(typed, unicode.IsSpace) {
			return nil, huma.Error422UnprocessableEntity(fmt.Sprintf(
				"%q holds a space or line break: send one prefix to an item", one))
		}
		if len(typed) > mostOwnPrefixLength {
			return nil, huma.Error422UnprocessableEntity(fmt.Sprintf(
				"a prefix is at most %d characters", mostOwnPrefixLength))
		}
		prefix := graph.ParsePurlStart(typed)
		if prefix.Empty() || !slices.Contains(finding.OSPackageTypes(), graph.EcosystemOf(typed)) {
			return nil, huma.Error422UnprocessableEntity(fmt.Sprintf(
				"%q names no deb, rpm or apk package: send one such as pkg:deb/sonic/", one))
		}
		if !slices.Contains(out, typed) {
			out = append(out, typed)
		}
	}
	return out, nil
}

// publishing is whether a product publishes, as the trail records it.
func publishing(publishes bool) string {
	if publishes {
		return "published"
	}
	return "not published"
}
