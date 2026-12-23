// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package findingsapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/cvss"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/markdown"
	"github.com/nexthop-ai/openpsirt/internal/notify"
	"github.com/nexthop-ai/openpsirt/internal/setting"
	"github.com/nexthop-ai/openpsirt/internal/triage"
	"github.com/nexthop-ai/openpsirt/internal/weblink"
)

// EmbargoedBody is one issue nobody has announced in one product, and when
// that ends.
type EmbargoedBody struct {
	Vulnerability string `json:"vulnerability"`
	Summary       string `json:"summary,omitempty"`
	core.ProductNamesBody
	Components []string             `json:"components" doc:"The components carrying the issue in the builds listed, by name"`
	Builds     []EmbargoedBuildBody `json:"builds" doc:"The builds carrying the issue, within the scope asked for"`
	Severity   string               `json:"severity,omitempty"`
	DiscloseAt string               `json:"disclose_at" doc:"The date the embargo ends. Reaching it discloses nothing"`
	// Passed says the date has arrived. It is a date to answer rather than a
	// trigger, so this is a row somebody has to act on rather than a record of
	// something that happened.
	Passed      bool `json:"passed" doc:"Whether the date has already arrived"`
	Occurrences int  `json:"occurrences" doc:"The number of findings this covers, across every build listed"`
}

// EmbargoedBuildBody is one build an embargoed issue sits in.
type EmbargoedBuildBody struct {
	core.BuildNamesBody
}

// EnteredBody is the record of a flaw entered.
type EnteredBody struct {
	// Identifier is the name it is filed under here, minted because a flaw
	// nobody has announced has no CVE to file it under.
	Identifier string          `json:"identifier" doc:"The identifier this deployment filed it under, such as SONIC-2026-0001"`
	Component  string          `json:"component" doc:"The component in the build that carries it"`
	Visibility core.Visibility `json:"visibility" doc:"Whether it has been disclosed"`
	DueAt      string          `json:"due_at,omitempty" doc:"The date it has to be answered by"`
	Builds     int             `json:"builds" doc:"The number of builds it was recorded against"`
	// Occurrences is how many findings that made. A component can have more
	// than one occurrence in a build, and a finding is a component at an
	// occurrence, so a flaw recorded against one build can open several —
	// which is what a scanned finding of the same flaw at the same component would open.
	Occurrences int `json:"occurrences" doc:"The number of findings that opened. One per occurrence of the component in each build"`
}

// FlawFields is what a recorded flaw says of itself, wherever one is recorded.
type FlawFields struct {
	Summary  string          `json:"summary" minLength:"1" doc:"The flaw, in your own words"`
	Severity core.Recordable `json:"severity,omitempty" doc:"The severity. May be left out during early triage, before anybody has worked that out — an unrated finding is carried and listed, and what it does not get is a deadline. Worked out from the vector where one is given"`
	// The vector rather than a score. The number is derived from it here, so
	// the two cannot say different things.
	Vector     string   `json:"vector,omitempty" doc:"A CVSS 3.0, 3.1 or 4.0 base vector. The score and the severity are worked out from it, so a score is never taken alongside it. Anything else is refused rather than scored with the wrong formula"`
	Weaknesses []string `json:"weaknesses,omitempty" maxItems:"16" pattern:"^(\\s*[Cc][Ww][Ee]-[1-9][0-9]{0,5})?\\s*$" doc:"The kind of flaw, by the classification the world uses, such as CWE-125: CWE- and a number, at most 16 of them. The first is the root cause — a published advisory states one weakness, and this is what says which"`
}

func registerEntry(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "record-finding", Method: http.MethodPost,
		Path:    "/v1/products/{product}/findings",
		Summary: "Record a flaw in what this product ships",
		Description: "Records a vulnerability in your own product — one no scanner reported, " +
			"usually because nobody outside knows about it yet.\n\n" +
			"It starts undisclosed, which needs the private triage role on the product. " +
			"Send `disclosed` for one that is already public, which needs the ordinary " +
			"one.\n\n" +
			"It is filed under an identifier this deployment mints — the product's name, " +
			"the year and a number. A CVE assigned later becomes another name for the same " +
			"issue; nothing about the finding, the decisions or the approvals moves.\n\n" +
			"`component` names what in the build carries it, as the build calls it. Leave it " +
			"out for the build itself, which is where a flaw in how the pieces fit together " +
			"goes. A name the build holds at more than one version is refused with the " +
			"choices rather than resolved to one; send `version`, `ecosystem` where two share " +
			"a version, and `namespace` where two share an ecosystem.\n\n" +
			"Every flaw is recorded with a vulnerability report. `from_report` records the " +
			"flaw from one already in this product and accepts it in the same act; it needs " +
			"private-triage. A report already judged, or under a ruling, is refused with " +
			"409. Without it, a report is written from `reported_by`, `contact`, `credit`, " +
			"`received` and `found_here`, already accepted as this flaw.\n\n" +
			"An undisclosed flaw reported from outside carries a disclosure date, counted " +
			"from `received`. One with `found_here` carries none.\n\n" +
			"The deadline uses the windows for flaws in our own products, counted from when " +
			"a severity is first given. Recorded without one, it has no deadline until it is " +
			"rated.\n\n" +
			"From here it behaves like any other finding: triaged, assigned, decided, on the " +
			"same clock and in the same reports. No scan will close it, so it is closed " +
			"by a person through the resolve endpoint or it stays open.",
		Tags: []string{"Findings"}, DefaultStatus: http.StatusCreated,
	}, core.PerProduct, "public-triage where the finding is disclosed, private-triage where it is not.", core.DisclosureTriageRights()...), func(ctx context.Context, input *struct {
		Product string `path:"product"`
		Body    struct {
			// Builds is which builds ship it, rather than one in
			// the path. The same code goes out on several lines
			// and as several variants at once, and the identifier
			// is minted per product — so the product is the level
			// this is recorded at and the builds are what it
			// names.
			Builds []core.BuildNamed `json:"builds" minItems:"1" maxItems:"200" doc:"Every build that ships it. One issue, and one finding for each occurrence of the component in each build — which is the shape a scanner's findings already take"`
			FlawFields
			Component string `json:"component,omitempty" doc:"The component that carries it. Omit for the build itself"`
			Version   string `json:"version,omitempty" doc:"The version, where the build holds that name at several"`
			Ecosystem string `json:"ecosystem,omitempty" doc:"The ecosystem, where two share a name and a version"`
			Namespace string `json:"namespace,omitempty" doc:"The namespace, where two share a name, a version and an ecosystem"`
			Disclosed bool   `json:"disclosed,omitempty" doc:"Whether this is already public. Undisclosed by default"`
			// ReportedBy is who told us, where somebody did. Every
			// field is optional: a flaw found by whoever is typing
			// has no reporter, and a form demanding one asks them
			// to invent an answer.
			ReportedBy string `json:"reported_by,omitempty" maxLength:"191" doc:"The finder, as they gave their name"`
			Contact    string `json:"contact,omitempty" maxLength:"191" doc:"The address to reach them at. A researcher has no account here, which is the shape of the thing"`
			Credit     string `json:"credit,omitempty" maxLength:"191" doc:"The credit they asked for in an advisory, where that is not the name they reported under. \"anonymous\" is a real answer"`
			Received   string `json:"received,omitempty" format:"date" doc:"The day it arrived. The embargo is counted from this rather than from when it was typed in — the reporter is counting from the day they sent it, and they are the party who will publish regardless"`
			FoundHere  bool   `json:"found_here,omitempty" doc:"Whether somebody here found it. Unset is a report from outside, which carries a disclosure date"`
			FromReport string `json:"from_report,omitempty" maxLength:"593" doc:"A vulnerability report in this product that this flaw is the record of, by its reference. It is accepted as this flaw in the same act, and who reported it and when come from the report, so the five fields above are refused beside it"`
		}
	}) (*struct {
		Status int
		Body   EnteredBody
	}, error) {
		in := core.Of(ctx, in)
		subject, err := core.Reading(ctx)
		if err != nil {
			return nil, err
		}
		buildIDs, err := core.BodyBuilds(ctx, in, subject, input.Product, input.Body.Builds)
		if err != nil {
			return nil, err
		}

		rows, identifier, err := finding.NewStore(in.DB.DB).Sweeping(in.Queue).Enter(ctx, subject, finding.Entering{
			BuildIDs: buildIDs, Component: input.Body.Component,
			Version: input.Body.Version, Ecosystem: input.Body.Ecosystem,
			Namespace: input.Body.Namespace,
			Summary:   input.Body.Summary, Severity: string(input.Body.Severity),
			Vector: input.Body.Vector, Weaknesses: input.Body.Weaknesses,
			Disclosed: input.Body.Disclosed,
			Told: finding.Told{
				ReportedBy: input.Body.ReportedBy, Contact: input.Body.Contact,
				Credit: input.Body.Credit, Received: input.Body.Received,
				FoundHere: input.Body.FoundHere,
			},
			FromReport: input.Body.FromReport,
		})
		if err != nil {
			return nil, refusedFlaw(in, err)
		}

		component, err := finding.NewStore(in.DB.DB).ComponentNameIn(ctx, rows[0].BuildID, rows[0].ComponentID)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "what carries it could not be read", err)
		}
		out := &struct {
			Status int
			Body   EnteredBody
		}{Status: http.StatusCreated}
		// Builds and occurrences are different numbers: one flaw at a component
		// that two things pull in is two findings in one build.
		builds := map[int64]bool{}
		for _, row := range rows {
			builds[row.BuildID] = true
		}
		out.Body = EnteredBody{
			Identifier: identifier, Component: component,
			Visibility: core.Visibility(rows[0].Visibility),
			Builds:     len(builds), Occurrences: len(rows),
		}
		// Every row got the same one, because they are the same flaw.
		if rows[0].DueAt != nil {
			out.Body.DueAt = core.Stamp(*rows[0].DueAt)
		}
		return out, nil
	})
}

// refusedFlaw is the answer to a recorded flaw the store turned away.
func refusedFlaw(in core.Deps, err error) error {
	// Each of these is the caller's to fix, and says which. Falling
	// through to the generic refusal would answer a name the build
	// holds twice, and a summary of nothing but spaces, with a 500
	// that says the request went wrong at our end.
	var several *graph.Ambiguous
	switch {
	case errors.As(err, &several):
		return core.SeveralComponents(several,
			"version, and ecosystem and namespace where two share one")
	case errors.Is(err, finding.ErrNoSuchComponent):
		return huma.Error404NotFound(finding.ErrNoSuchComponent.Error())
	case errors.Is(err, finding.ErrNothingSaid), errors.Is(err, finding.ErrNotAWeakness):
		return core.Asked(in.Logger, err)
	case errors.Is(err, cvss.ErrNotAVector):
		return core.Asked(in.Logger, err)
	case errors.Is(err, finding.ErrNothingScanned):
		return huma.Error404NotFound(finding.ErrNothingScanned.Error())
	case errors.Is(err, finding.ErrNoBuild), errors.Is(err, finding.ErrSeveralProducts):
		return core.Asked(in.Logger, err)
	case errors.Is(err, finding.ErrTooManyOccurrences):
		// The caller's to narrow, and the sentence says by how much.
		return core.Asked(in.Logger, err)
	case errors.Is(err, finding.ErrToldTwice):
		return core.Asked(in.Logger, err)
	case errors.Is(err, finding.ErrNoSuchReport):
		return huma.Error404NotFound(finding.ErrNoSuchReport.Error())
	case errors.Is(err, finding.ErrAlreadyJudged):
		return huma.Error409Conflict(finding.ErrAlreadyJudged.Error())
	case errors.Is(err, finding.ErrIssueReported):
		return huma.Error409Conflict(finding.ErrIssueReported.Error())
	}
	// A summary the writing policy refuses, answered with where to
	// look, as every other piece of writing is.
	var faults markdown.Faults
	if errors.As(err, &faults) {
		return core.RefusedText(faults)
	}
	return core.RefusedFinding(in, err)
}

// ResolvedBody is the record of a flaw marked fixed.
type ResolvedBody struct {
	Closed int    `json:"closed" doc:"The number of locations of the issue in this build that closed"`
	At     string `json:"at" doc:"The moment it closed"`
}

func registerResolution(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "resolve-finding", Method: http.MethodPost,
		Path: "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}" +
			"/findings/{issue}/resolve",
		Summary: "Close a recorded flaw as fixed in this build",
		Description: "Closes a flaw somebody recorded here, in one build, because it has been " +
			"fixed there. Every location of the issue in that build is closed together.\n\n" +
			"Only a flaw somebody recorded. Everywhere else, resolution is computed from " +
			"scans rather than declared, which is what stops a fix being reported that shipped " +
			"in nobody's release. A flaw recorded by hand is the one case with no such " +
			"evidence and no prospect of any — no scan reports it — so a person closes it or " +
			"nothing does. An issue a scanner found is refused.\n\n" +
			"A reason is required. A closure with no reason is a record saying somebody " +
			"closed it and nothing else.\n\n" +
			"Nothing reopens one. Closing is a considered act, and this is the way it is " +
			"undone: it is not.",
		Tags: []string{"Findings"},
	}, core.PerProduct, "", core.DisclosureTriageRights()...), func(ctx context.Context, input *struct {
		Product       string `path:"product"`
		BranchOrTag   string `path:"branch_or_tag"`
		Variant       string `path:"variant"`
		Vulnerability string `path:"issue"`
		Body          struct {
			Because string `json:"because" minLength:"1" doc:"The fix"`
		}
	}) (*struct{ Body ResolvedBody }, error) {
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
		issueID, err := core.IssueHere(ctx, in, subject, named.ProductID, input.Vulnerability)
		if err != nil {
			return nil, err
		}

		done, err := finding.NewStore(in.DB.DB).Resolve(ctx, subject,
			build.ID, issueID, input.Body.Because)
		if err != nil {
			switch {
			case errors.Is(err, finding.ErrNotOursToClose):
				return nil, core.Asked(in.Logger, err)
			case errors.Is(err, finding.ErrNoReason):
				return nil, core.Asked(in.Logger, err)
			case errors.Is(err, finding.ErrNothingOpenThere):
				return nil, core.NoSuchFinding()
			case errors.Is(err, access.ErrDenied):
				return nil, core.NoSuchFinding()
			}
			return nil, core.WentWrong(in.Logger, "that could not be closed", err)
		}
		return &struct{ Body ResolvedBody }{Body: ResolvedBody{
			Closed: done.Closed, At: core.Stamp(done.At),
		}}, nil
	})
}

func registerDisclosure(api huma.API, in core.Deps) {
	huma.Register(api, core.Answering(huma.Operation{
		OperationID: "list-approaching-disclosure", Method: http.MethodGet,
		Path:    "/v1/disclosure-deadlines",
		Summary: "List disclosure deadlines",
		Description: "Returns issues nobody has announced whose embargo is running out, " +
			"soonest first, and the ones whose date has already arrived. One item is one " +
			"issue in one product, the unit an embargo is moved and disclosed in, with the " +
			"builds and components carrying it and the findings counted across them.\n\n" +
			"Nothing here discloses anything. Reaching the date escalates: the row appears " +
			"and the people who can act on it are told.\n\n" +
			"A product you may not read undisclosed work in contributes nothing to it, not " +
			"even a count.\n\n" +
			"`within` is how many days ahead to look. Left off, it is this deployment's own " +
			"embargo length. `product`, `branch_or_tag` and `variant` narrow it to a scope, and " +
			"the builds an item lists are the ones inside that scope.",
		Tags: []string{"Findings"},
	}, core.PerProduct, "A product you may not read undisclosed work in contributes "+
		"nothing, not even a count.", core.PrivateRights()...), func(ctx context.Context, input *struct {
		core.ScopeQuery
		Within int `query:"within" minimum:"1" maximum:"365" doc:"The number of days ahead to look. Left off, this deployment's own embargo length"`
		Limit  int `query:"limit" default:"100" minimum:"1" maximum:"500"`
		Offset int `query:"offset" minimum:"0" doc:"The offset into the list"`
	}) (*core.ListOutput[EmbargoedBody], error) {
		in := core.Of(ctx, in)
		subject, err := core.Reading(ctx)
		if err != nil {
			return nil, err
		}
		scope, err := core.Scoped(ctx, in, subject, input.ScopeQuery)
		if err != nil {
			return nil, err
		}

		// The distance ahead to look, where the caller has not said: the length
		// this deployment gives an embargo. A fixed thirty days against the
		// ninety-day policy that ships draws an empty screen while embargoes
		// are running, which reads as "nothing is coming".
		within := time.Duration(input.Within) * 24 * time.Hour
		if input.Within == 0 {
			within, err = setting.NewStore(in.DB.DB).Duration(ctx, setting.DiscloseAfter,
				setting.DefaultDiscloseAfter)
			if err != nil {
				return nil, core.WentWrong(in.Logger, "the embargo length could not be read", err)
			}
		}

		store := finding.NewStore(in.DB.DB)
		rows, total, err := store.DisclosureDeadlinesPage(ctx, subject, scope,
			within, input.Limit, input.Offset)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "what is approaching disclosure could not be read", err)
		}

		now := time.Now().UTC()
		out := &core.ListOutput[EmbargoedBody]{}
		// The total, so a caller holding a full page can tell
		// a clipped page from the whole list.
		out.Body.Total = total
		out.Body.Items = make([]EmbargoedBody, 0, len(rows))
		for _, row := range rows {
			builds := make([]EmbargoedBuildBody, 0, len(row.Builds))
			for _, b := range row.Builds {
				builds = append(builds, EmbargoedBuildBody{BuildNamesBody: core.BuildNamesBody{
					BranchOrTag: b.BranchOrTag, BranchOrTagName: b.BranchOrTagName,
					Variant: b.Variant, VariantName: b.VariantName,
				}})
			}
			components := row.Components
			if components == nil {
				components = []string{}
			}
			out.Body.Items = append(out.Body.Items, EmbargoedBody{
				Vulnerability: row.Vulnerability, Summary: row.Summary,
				Product: row.Product, ProductName: row.ProductName,
				Components: components, Builds: builds, Severity: row.Severity,
				DiscloseAt: core.Stamp(row.DiscloseAt), Passed: row.Passed(now),
				Occurrences: row.Occurrences,
			})
		}
		return out, nil
	})
}

// MovementBody is one time somebody moved the end of an embargo.
type MovementBody struct {
	ID             int64    `json:"id"`
	Act            core.Act `json:"act" doc:"Which act this was. An extension ends the embargo later, a shortening ends it sooner, a disclosure ends it today and makes the issue public. A duplicate is a vulnerability report ruled a duplicate of the flaw, starting the end or bringing it earlier, and duplicate-undone is that ruling withdrawn and the end put back"`
	Was            string   `json:"was,omitempty" doc:"The embargo's previous end. Absent where it had none"`
	Until          string   `json:"until,omitempty" doc:"The end that was asked for. Absent where a withdrawn ruling left the embargo with none"`
	Ruling         int64    `json:"ruling,omitempty" doc:"The ruling on vulnerability reports that recorded this movement. Named only where you may read the product's reports"`
	Report         string   `json:"report,omitempty" doc:"The vulnerability report whose arrival the date counts from. Named only where you may read the product's reports"`
	Reason         string   `json:"reason"`
	AskedBy        string   `json:"asked_by" doc:"The person who asked, by sign-in identity"`
	AskedByName    string   `json:"asked_by_name,omitempty" doc:"Their display name, where it differs from their identity"`
	AskedAt        string   `json:"asked_at"`
	NeedsApproval  bool     `json:"needs_approval" doc:"Whether a second person had to agree"`
	ApprovedBy     string   `json:"approved_by,omitempty" doc:"The second person, by sign-in identity"`
	ApprovedByName string   `json:"approved_by_name,omitempty" doc:"Their display name, where it differs from their identity"`
	ApprovedAt     string   `json:"approved_at,omitempty"`
	// InForce says the date follows this one. A movement waiting for
	// agreement has moved nothing.
	InForce bool `json:"in_force"`
}

// PendingMovementBody is one request to move a date that is waiting for a
// second person, with the issue it is about.
type PendingMovementBody struct {
	ID            int64    `json:"id"`
	Product       string   `json:"product"`
	Vulnerability string   `json:"vulnerability"`
	Act           core.Act `json:"act" doc:"Which act is being asked for"`
	Was           string   `json:"was" doc:"The embargo's end now"`
	Until         string   `json:"until" doc:"The end being asked for"`
	Days          int      `json:"days" doc:"How far the date moves, in days, whichever way it moves"`
	By            string   `json:"by" doc:"The person who asked, by sign-in identity"`
	ByName        string   `json:"by_name,omitempty" doc:"Their display name, where it differs from their identity"`
	AskedAt       string   `json:"asked_at"`
	Reason        string   `json:"reason"`
	// Mine says you asked for this one, so you may not agree to it.
	Mine bool `json:"mine,omitempty" doc:"You asked for this, so you may not be the second person"`
}

func registerMovements(api huma.API, in core.Deps) {
	const path = "/v1/products/{product}/issues/{issue}/disclosure"

	// One handler for both acts. What differs between them is the act
	// recorded, the direction the date has to move and the words on the
	// operation; the authorization, the reason and the threshold are one rule
	// and a second copy of them is a second rule that drifts. Each act is
	// registered on its own line all the same, because the check that no two
	// operations claim one method and path counts registrations in this
	// source.
	type movingInput = struct {
		Product       string `path:"product"`
		Vulnerability string `path:"issue"`
		Body          struct {
			Until  string `json:"until" doc:"The date the embargo should end"`
			Reason string `json:"reason" minLength:"1" maxLength:"65536" doc:"The reason the date is moving"`
		}
	}
	type movingOutput = struct {
		Status int
		Body   MovementBody
	}
	moving := func(act finding.Act) func(context.Context, *movingInput) (*movingOutput, error) {
		return func(ctx context.Context, input *movingInput) (*movingOutput, error) {
			in := core.Of(ctx, in)
			subject, store, product, issue, err := embargoAt(ctx, in, input.Product, input.Vulnerability)
			if err != nil {
				return nil, err
			}
			until, err := time.Parse(time.DateOnly, input.Body.Until)
			if err != nil {
				return nil, huma.Error422UnprocessableEntity(
					"until has to be a date, as 2026-12-31")
			}

			move := store.Extend
			if act == finding.Shortening {
				move = store.BringForward
			}
			asked, err := move(ctx, subject, product, issue, until, input.Body.Reason)
			if err != nil {
				if errors.Is(err, finding.ErrNotEmbargoed) {
					return nil, core.NoSuchFinding()
				}
				return nil, refusedMovement(in, err)
			}
			body, err := movementBody(ctx, in, []finding.Movement{*asked})
			if err != nil {
				return nil, core.WentWrong(in.Logger, "the movement could not be read back", err)
			}
			return &movingOutput{Status: http.StatusCreated, Body: body[0]}, nil
		}
	}
	gated := func(operation huma.Operation) huma.Operation {
		return core.Requiring(operation, core.PerProduct, "A second person agrees past the threshold.",
			[]access.Role{access.PrivateTriage}...)
	}

	huma.Register(api, gated(huma.Operation{
		OperationID: "extend-disclosure", Method: http.MethodPost, Path: path + "/extension",
		Summary: "Extend a disclosure date",
		Description: "Moves the end of an embargo later, across every undisclosed finding of " +
			"this issue in this product.\n\n" +
			"A reason is required, always, however short the extension. One with no reason " +
			"is a record saying somebody moved it and nothing else.\n\n" +
			"Past a threshold it needs a second person, and the threshold is measured " +
			"against how far this embargo's end has already been carried rather than against " +
			"this request alone — measured per request, the exception swallows the rule three " +
			"weeks at a time. It is the same act a deferral is, and the same shape.\n\n" +
			"An extension that needs agreement moves nothing until it has it. The request " +
			"is on record either way; `in_force` says whether the date follows it.\n\n" +
			"A date sent earlier is refused here. Ending an embargo sooner is a different " +
			"act, recorded as one: `POST .../disclosure/shortening`.",
		Tags: []string{"Findings"}, DefaultStatus: http.StatusCreated,
	}), moving(finding.Extension))

	huma.Register(api, gated(huma.Operation{
		OperationID: "shorten-disclosure", Method: http.MethodPost, Path: path + "/shortening",
		Summary: "Bring a disclosure date forward",
		Description: "Moves the end of an embargo sooner, across every undisclosed finding of " +
			"this issue in this product. What a coordinator or a peer vendor publishing on a " +
			"date of their own asks for, and what a leak leaves.\n\n" +
			"Its own act rather than an extension sent a smaller date. Shortening an embargo " +
			"because it leaked and extending one because a fix slipped are different events, " +
			"and which of them happened is read off the record rather than inferred from the " +
			"direction a date moved.\n\n" +
			"A reason is required, and the same threshold applies: how far this embargo's end " +
			"has already been carried, counting a date brought forward the same distance as " +
			"one pushed back. Past it a second person agrees, and until they do the date " +
			"does not move.\n\n" +
			"A date sent later is refused here. Extend with `POST .../disclosure/extension`.",
		Tags: []string{"Findings"}, DefaultStatus: http.StatusCreated,
	}), moving(finding.Shortening))

	huma.Register(api, gated(huma.Operation{
		OperationID: "disclose-issue", Method: http.MethodPost, Path: path,
		Summary: "Disclose an issue",
		Description: "Makes this issue public in this product: every finding of it, open and " +
			"closed, and every decision, comment and note about it. It cannot be undone.\n\n" +
			"A reason is required. Recorded as a movement whose act is `disclosure`.\n\n" +
			"On or after the disclosure date it takes effect at once. Before the date it " +
			"brings the embargo's end to today, and the threshold that applies to a shortening " +
			"applies to it. A flaw with no disclosure date always needs a second person. " +
			"`in_force` says whether it took effect; one that needs agreement discloses nothing " +
			"until it has it, and appears in `GET /v1/disclosure-movements`.\n\n" +
			"Refused with 409 where the issue is already public here, or a disclosure of it is " +
			"already waiting for agreement.",
		Tags: []string{"Findings"}, DefaultStatus: http.StatusCreated,
	}), func(ctx context.Context, input *struct {
		Product       string `path:"product"`
		Vulnerability string `path:"issue"`
		Body          struct {
			Reason string `json:"reason" minLength:"1" maxLength:"65536" doc:"The reason the issue is being disclosed"`
		}
	}) (*movingOutput, error) {
		in := core.Of(ctx, in)
		subject, store, product, issue, err := embargoAt(ctx, in, input.Product, input.Vulnerability)
		if err != nil {
			return nil, err
		}
		asked, err := store.Disclose(ctx, subject, product, issue, input.Body.Reason)
		switch {
		case errors.Is(err, finding.ErrNotEmbargoed):
			return nil, core.NoSuchFinding()
		case errors.Is(err, finding.ErrDisclosed), errors.Is(err, finding.ErrDisclosureWaiting):
			return nil, huma.Error409Conflict(err.Error())
		case err != nil:
			return nil, refusedMovement(in, err)
		}
		if asked.InForce() {
			toldDisclosed(ctx, in, store, subject, product, issue)
		}
		body, err := movementBody(ctx, in, []finding.Movement{*asked})
		if err != nil {
			return nil, core.WentWrong(in.Logger, "the disclosure could not be read back", err)
		}
		return &movingOutput{Status: http.StatusCreated, Body: body[0]}, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "list-disclosure-movements", Method: http.MethodGet, Path: path,
		Summary: "List how an embargo has been moved",
		Description: "Every time this embargo was moved, oldest first, with which act it " +
			"was, why, and by whom.\n\n" +
			"Kept in full and never overwritten. One movement is a judgment and six is a " +
			"policy nobody wrote down, and the difference is invisible if each replaces the " +
			"last. A request still waiting for agreement is here too: what was asked for is " +
			"part of how long this stayed hidden, whether or not it was granted.\n\n" +
			"Readable to anybody who may read the issue once it is disclosed in the product.",
		Tags: []string{"Findings"},
	}, core.PerProduct, "Where you may read undisclosed work, or once the issue is disclosed in the product.",
		core.DisclosureReadRights()...), func(ctx context.Context, input *struct {
		Product       string `path:"product"`
		Vulnerability string `path:"issue"`
	}) (*core.ListOutput[MovementBody], error) {
		in := core.Of(ctx, in)
		subject, store, product, issue, err := embargoAt(ctx, in, input.Product, input.Vulnerability)
		if err != nil {
			return nil, err
		}
		rows, err := store.Movements(ctx, subject, product, issue)
		if err != nil {
			return nil, core.RefusedFinding(in, err)
		}
		items, err := movementBody(ctx, in, rows)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "the movements could not be read", err)
		}
		out := &core.ListOutput[MovementBody]{}
		out.Body.Items = items
		return out, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "list-pending-disclosure-movements", Method: http.MethodGet,
		Path:    "/v1/disclosure-movements",
		Summary: "List disclosure-date movements waiting for a second person",
		Description: "Every request to move a disclosure date that nobody has agreed to yet, " +
			"across the products you may read undisclosed work in, newest first. Every act " +
			"is here, and `act` says which each one is.\n\n" +
			"Your own requests are here too, marked as yours. You cannot agree to one.\n\n" +
			"Agree with `POST /v1/disclosure-movements/{id}/approval`.",
		Tags: []string{"Findings"},
	}, core.AnyPerson, "Only where you may read undisclosed work."), func(ctx context.Context, input *struct {
		Limit  int `query:"limit" default:"50" minimum:"1" maximum:"200"`
		Offset int `query:"offset" minimum:"0" doc:"The offset into the list"`
	}) (*core.ListOutput[PendingMovementBody], error) {
		in := core.Of(ctx, in)
		subject, err := core.Reading(ctx)
		if err != nil {
			return nil, err
		}
		rows, total, err := finding.NewStore(in.DB.DB).PendingPage(ctx, subject,
			input.Limit, input.Offset)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "what is waiting could not be read", err)
		}
		askers := make([]int64, 0, len(rows))
		for _, row := range rows {
			askers = append(askers, row.AskedBy)
		}
		who, err := core.WhoSigned(ctx, in.DB.DB, askers)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "who asked could not be read", err)
		}
		out := &core.ListOutput[PendingMovementBody]{}
		// The number waiting in all: without it a screen prints the length of
		// its own page as the number.
		out.Body.Total = total
		out.Body.Items = make([]PendingMovementBody, 0, len(rows))
		for _, row := range rows {
			out.Body.Items = append(out.Body.Items, PendingMovementBody{
				ID:      row.ID,
				Product: row.Product, Vulnerability: row.Vulnerability,
				Act: core.Act(row.Act),
				Was: dayOf(row.Was), Until: dayOf(row.Until),
				By:      who.Identity(row.AskedBy),
				ByName:  who.Label(row.AskedBy),
				AskedAt: core.Stamp(row.AskedAt),
				Reason:  row.Reason,
				// Said rather than left to be worked out: the person who asked
				// may not be the one who agrees, and a row somebody cannot act
				// on has to say why before they press it.
				Mine: row.AskedBy == subject.ID,
				// How far, whichever way. The act says which way.
				Days: int(row.Distance().Hours() / 24),
			})
		}
		return out, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "agree-to-disclosure-movement", Method: http.MethodPost,
		Path:    "/v1/disclosure-movements/{id}/approval",
		Summary: "Approve a disclosure-date movement",
		Description: "Records a second person agreeing, and moves the date. A disclosure " +
			"agreed to makes the issue public in its product.\n\n" +
			"The person who asked may not be the one who agrees. That is the control the " +
			"threshold exists to reach, and a movement somebody approved for themselves is " +
			"the same as one nobody approved.\n\n" +
			"A movement the date has since overtaken — an extension to a date no longer " +
			"later, or a shortening to one no longer earlier — is refused with 409. Ask " +
			"again from the date as it stands.\n\n" +
			"A duplicate ruling bringing a date earlier past the threshold waits here as a " +
			"shortening does. Once its ruling is withdrawn it is refused with 409.",
		Tags: []string{"Findings"}, DefaultStatus: http.StatusNoContent,
	}, core.PerProduct, "Not the person who asked for it.", []access.Role{access.PrivateTriage}...), func(ctx context.Context, input *struct {
		ID int64 `path:"id"`
	}) (*struct{}, error) {
		in := core.Of(ctx, in)
		subject, err := core.Reading(ctx)
		if err != nil {
			return nil, err
		}
		store := finding.NewStore(in.DB.DB)
		agreed, err := store.AgreeToMovement(ctx, subject, input.ID)
		switch {
		case errors.Is(err, finding.ErrNotEmbargoed):
			return nil, core.NoSuchFinding()
		case errors.Is(err, finding.ErrDisclosed):
			return nil, huma.Error409Conflict(err.Error())
		case errors.Is(err, finding.ErrSamePerson):
			return nil, huma.Error409Conflict(
				"the person who asked to move a date may not be the one who agrees to it")
		case errors.Is(err, finding.ErrWithdrawn):
			// A ruling's shortening whose ruling was taken back since.
			return nil, huma.Error409Conflict(
				"the ruling that asked for this has been withdrawn, so there is nothing to agree to")
		case errors.Is(err, finding.ErrAlreadyAgreed):
			// The same shape as the self-approval case beside it: somebody
			// else got there first, which is a conflict rather than a fault.
			return nil, huma.Error409Conflict(err.Error())
		case errors.Is(err, finding.ErrNotLater), errors.Is(err, finding.ErrNotEarlier):
			// The date moved after the request was made, and the request no
			// longer moves it the way its act says. The store's sentence says
			// what the act is, which reads as a malformed request; this says
			// what happened.
			return nil, huma.Error409Conflict(
				"the date has moved since this was asked for; ask again from the date as it stands")
		case err != nil:
			return nil, core.RefusedFinding(in, err)
		}
		if agreed.Act == finding.Disclosure {
			toldDisclosed(ctx, in, store, subject, agreed.ProductID, agreed.VulnerabilityID)
		}
		return &struct{}{}, nil
	})
}

// toldDisclosed tells whoever holds an occurrence of an issue that it is public
// now, apart from the person who made it so.
//
// After the write rather than inside it. A notice that could not be written
// leaves the disclosure standing, and a disclosure rolled back for want of a
// notice is the embargo held on a mail queue.
func toldDisclosed(ctx context.Context, in core.Deps, store *finding.Store,
	by access.Subject, product, issue int64) {

	told, err := store.ToTell(ctx, by, product, issue)
	if err != nil {
		in.Log().Error("could not read who holds a disclosed issue", "error", err)
		return
	}
	for _, person := range told.People {
		if person == by.ID {
			continue
		}
		core.Tell(ctx, in, "could not say that an issue was disclosed", notify.Telling{
			PersonID: person, Kind: notify.Disclosed,
			Body: told.Vulnerability + " is disclosed in " + told.Product +
				". Its findings, decisions and comments are public.",
			Link:            weblink.ProductFindings(told.Product, told.Vulnerability),
			ProductID:       &product,
			VulnerabilityID: &issue,
		}, "issue", told.Vulnerability)
	}
}

// refusedMovement is the answer to a movement of an embargo the store turned
// away. A reason missing or refused by the text policy is the caller's to fix.
func refusedMovement(in core.Deps, err error) error {
	var faults markdown.Faults
	if errors.As(err, &faults) {
		return core.RefusedText(faults)
	}
	var unreasoned finding.Unreasoned
	if errors.As(err, &unreasoned) {
		return huma.Error422UnprocessableEntity(unreasoned.Error())
	}
	// A date that moves the other way is the other act, which the caller
	// asks for by its own route.
	if errors.Is(err, finding.ErrNotLater) || errors.Is(err, finding.ErrNotEarlier) {
		return huma.Error422UnprocessableEntity(err.Error())
	}
	return core.RefusedFinding(in, err)
}

// embargoAt resolves a product and an issue for the disclosure endpoints.
func embargoAt(ctx context.Context, in core.Deps, productName, issueName string) (
	access.Subject, *finding.Store, int64, int64, error) {

	subject, err := core.Reading(ctx)
	if err != nil {
		return subject, nil, 0, 0, err
	}
	product, err := core.ProductNamedVisibly(ctx, in, subject, productName)
	if err != nil {
		return subject, nil, 0, 0, err
	}
	issue, err := core.IssueHere(ctx, in, subject, product.ID, issueName)
	if err != nil {
		return subject, nil, 0, 0, err
	}
	return subject, finding.NewStore(in.DB.DB), product.ID, issue, nil
}

// dayOf is a date as a day, or nothing where there is none. Only a movement a
// ruling recorded lacks one, and a movement waiting for a second person never
// is one.
func dayOf(at *time.Time) string {
	if at == nil {
		return ""
	}
	return at.UTC().Format(time.DateOnly)
}

// movementBody names the people a movement record refers to by the identity
// they sign in under, with the display name beside it.
func movementBody(ctx context.Context, in core.Deps, rows []finding.Movement) ([]MovementBody, error) {
	people := make([]int64, 0, len(rows)*2)
	for _, row := range rows {
		people = append(people, row.AskedBy)
		if row.ApprovedBy != nil {
			people = append(people, *row.ApprovedBy)
		}
	}
	who, err := core.WhoSigned(ctx, in.DB.DB, people)
	if err != nil {
		return nil, err
	}
	out := make([]MovementBody, 0, len(rows))
	for _, row := range rows {
		body := MovementBody{
			ID: row.ID, Act: core.Act(row.Act), Report: row.Report,
			Reason: row.Reason, AskedBy: who.Identity(row.AskedBy),
			AskedByName: who.Label(row.AskedBy),
			AskedAt:     core.Stamp(row.AskedAt), NeedsApproval: row.NeedsApproval,
			InForce: row.InForce(),
		}
		if row.Was != nil {
			body.Was = core.Stamp(*row.Was)
		}
		if row.Until != nil {
			body.Until = core.Stamp(*row.Until)
		}
		if row.RulingID != nil {
			body.Ruling = *row.RulingID
		}
		if row.ApprovedBy != nil {
			body.ApprovedBy = who.Identity(*row.ApprovedBy)
			body.ApprovedByName = who.Label(*row.ApprovedBy)
		}
		if row.ApprovedAt != nil {
			body.ApprovedAt = core.Stamp(*row.ApprovedAt)
		}
		out = append(out, body)
	}
	return out, nil
}

// affectsMost is the most builds one write of a flaw's affected builds names,
// and the most the read beside it answers: the bound both operations publish.
const affectsMost = 200

// AffectedBuildsBody is the builds of one product a flaw is filed against.
type AffectedBuildsBody struct {
	Items []core.BuildNamed `json:"items" maxItems:"200" doc:"The builds it is open at, ordered by branch or tag and variant, at most as many as one write names"`
	More  bool              `json:"more" doc:"Whether it is open at more builds than one write names, so items is not every build"`
}

// AffectsBody is the record of setting the builds.
type AffectsBody struct {
	Added  int `json:"added" doc:"Builds it is now filed against that it was not"`
	Closed int `json:"closed" doc:"Builds taken back out, closed as invalid because they were never affected"`
}

func registerAffects(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "set-affected-builds", Method: http.MethodPut,
		Path:    "/v1/products/{product}/issues/{issue}/builds",
		Summary: "Set which builds a recorded flaw affects",
		Description: "Makes the builds this flaw is filed against exactly the ones " +
			"named.\n\n" +
			"Widening opens findings; narrowing closes them as `invalid` — never " +
			"affected rather than no longer affected, so they count as no fix and appear in " +
			"no release note. The record stays, with the reason.\n\n" +
			"Adding a build withdraws a correction's answer, by source paths or by name, " +
			"that would call the flaw not affected there.\n\n" +
			"A reason is required whenever anything is taken out.\n\n" +
			"Only a flaw recorded here. Which builds hold an issue a scanner reported is " +
			"what the scans found, and this would overwrite it.\n\n" +
			"`invalid` never means the finding exists but does not apply. That is a triage " +
			"decision of `not-applicable` with the justification that fits.",
		Tags: []string{"Findings"},
	}, core.PerProduct, "public-triage where the finding is disclosed, private-triage where it is not.",
		core.DisclosureTriageRights()...), func(ctx context.Context, input *struct {
		Product       string `path:"product"`
		Vulnerability string `path:"issue" doc:"The identifier it was filed under"`
		Body          struct {
			Builds []core.BuildNamed `json:"builds" minItems:"1" maxItems:"200" doc:"Every build it affects, as the whole answer rather than a change to it. Bounded, because this is a complete list and every build absent from it is closed as never affected — so a caller that sent what it happened to have in hand would close the rest. Where an issue is open at more builds than this, the builds are answered one at a time from each build's own finding"`
			Reason string            `json:"reason,omitempty" doc:"The reason any build is being taken out. Required whenever one is"`
		}
	}) (*struct{ Body AffectsBody }, error) {
		in := core.Of(ctx, in)
		subject, err := core.Reading(ctx)
		if err != nil {
			return nil, err
		}
		// The rule for a route about one named issue, which is what this is —
		// and it is the rule the build lookup below applies. Gated on the
		// narrower one, a single request gives both answers about the same
		// subject and the same product: refused here as though the product did
		// not exist, and admitted four lines later.
		product, err := core.ProductForIssue(ctx, in, subject, input.Product)
		if err != nil {
			return nil, err
		}
		// The resolver everything else uses, so an issue found by a CVE it was
		// later given answers the same as one found by what we filed it under.
		issue, err := core.IssueHere(ctx, in, subject, product.ID, input.Vulnerability)
		if err != nil {
			return nil, err
		}

		buildIDs, err := core.BodyBuilds(ctx, in, subject, input.Product, input.Body.Builds)
		if err != nil {
			return nil, err
		}

		changed, err := finding.NewStore(in.DB.DB).Sweeping(in.Queue).Affects(ctx, subject,
			product.ID, issue, buildIDs, input.Body.Reason)
		if err != nil {
			var several *graph.Ambiguous
			switch {
			case errors.As(err, &several):
				return nil, core.SeveralComponents(several, "version, and ecosystem where two share one")
			case errors.Is(err, finding.ErrNotOursToSay),
				errors.Is(err, finding.ErrNoReason),
				errors.Is(err, finding.ErrTooManyOccurrences),
				errors.Is(err, finding.ErrNoBuild),
				errors.Is(err, finding.ErrSeveralProducts),
				errors.Is(err, finding.ErrSeveralLikeIt):
				return nil, core.Asked(in.Logger, err)
			case errors.Is(err, finding.ErrNoSuchComponent):
				return nil, huma.Error404NotFound(finding.ErrNoSuchComponent.Error())
			case errors.Is(err, finding.ErrNothingOpenThere):
				return nil, huma.Error404NotFound(finding.ErrNothingOpenThere.Error())
			}
			return nil, core.RefusedFinding(in, err)
		}
		if len(changed.Withdrawn) > 0 {
			// Withdrawn already, so a failure to say so is no failure to widen.
			told, err := triage.NewStore(in.DB.DB).AnswersWithdrawn(ctx, changed.Withdrawn)
			if err != nil {
				in.Log().ErrorContext(ctx, "whose answers were withdrawn could not be read", "error", err)
			}
			for _, one := range told {
				core.Tell(ctx, in, "could not say that a decision lapsed", notify.Lapse(one),
					"person", one.PersonID, "decision_occurrence", one.DecisionOccurrenceID)
			}
		}
		return &struct{ Body AffectsBody }{
			Body: AffectsBody{Added: changed.Added, Closed: changed.Closed},
		}, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "list-affected-builds", Method: http.MethodGet,
		Path:    "/v1/products/{product}/issues/{issue}/builds",
		Summary: "List the builds an issue is open at",
		Description: "Every build of this product where the issue stands open, one row per " +
			"build, in the shape setting the affected builds takes.\n\n" +
			"Answers at most as many builds as one write names, with `more` set where it is " +
			"open at more. One read answers the whole set, so the set sent back to set the " +
			"affected builds closes only the builds taken out of it.\n\n" +
			"Only builds whose findings you may read are listed.",
		Tags: []string{"Findings"},
	}, core.PerProduct, "Answers only what you may see.", core.ReadRights()...),
		func(ctx context.Context, input *struct {
			Product       string `path:"product"`
			Vulnerability string `path:"issue" doc:"The issue, by any name it is known under"`
		}) (*struct{ Body AffectedBuildsBody }, error) {
			in := core.Of(ctx, in)
			subject, err := core.Reading(ctx)
			if err != nil {
				return nil, err
			}
			product, err := core.ProductNamedVisibly(ctx, in, subject, input.Product)
			if err != nil {
				return nil, err
			}
			issue, err := core.IssueHere(ctx, in, subject, product.ID, input.Vulnerability)
			if err != nil {
				return nil, err
			}
			rows, more, err := finding.NewStore(in.DB.DB).HeldAt(ctx, subject, product.ID, issue,
				affectsMost)
			if err != nil {
				return nil, core.RefusedFinding(in, err)
			}
			out := &struct{ Body AffectedBuildsBody }{}
			out.Body.Items = make([]core.BuildNamed, 0, len(rows))
			for _, row := range rows {
				out.Body.Items = append(out.Body.Items,
					core.BuildNamed{BranchOrTag: row.BranchOrTag, Variant: row.Variant})
			}
			out.Body.More = more
			return out, nil
		})
}
