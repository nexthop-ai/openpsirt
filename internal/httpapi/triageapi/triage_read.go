// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triageapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

// DecisionDetail is one decision, whole: its argument, where it lands, its
// present reach, and its fate.
//
// Everything on it is at decision scope. A decision is one argument, and a page
// built on a representative row reports the row's state as the decision's — one
// row approved beside forty-three sent back reading as approved, which is the
// defect the decision grain exists to prevent.
type DecisionDetail struct {
	Decision DecisionBody `json:"decision" doc:"The actor, the moment, the sort of action, the narrowing behind a bulk set, and where the work is happening"`
	// Argument is the decision's own words, reasoning included. It names no
	// occurrence and carries no state: those belong to rows, and nothing here
	// acts on one.
	Argument core.DecisionOccurrenceBody `json:"argument" doc:"The decision's contents: the outcome, the reason, the dates, the version an upgrade moves to, and the justification as it currently stands"`
	// Occurrence is where a representative row sits — the earliest — and Finding is
	// its subject, so the page has somewhere to link to.
	Occurrence core.OccurrenceBody  `json:"occurrence"`
	Finding    *core.FindingRefBody `json:"finding,omitempty" doc:"A representative occurrence's subject — build, issue, component, where it sits. Absent where no open finding sits at that occurrence"`
	Source     *SourceRuleBody      `json:"source,omitempty" doc:"What a correction by source paths or by name covers. Absent for any other decision"`
	AgeDays    int                  `json:"age_days" doc:"The age of the decision. An old decision should look like one"`
	// Happened is the decision's fate, read from its rows.
	Happened     core.Happened `json:"happened" doc:"The decision's outcome. mixed is a decision whose occurrences did not all end the same way"`
	When         string        `json:"when,omitempty" doc:"The moment it became that. Absent while it is waiting: nothing has happened to it"`
	By           string        `json:"by,omitempty" doc:"The person who did it, where a person did, by sign-in identity"`
	ByName       string        `json:"by_name,omitempty" doc:"Their display name, where it differs from their identity"`
	Reaffirmable bool          `json:"reaffirmable,omitempty" doc:"Whether you may re-affirm it now: it is yours, it lapsed, nothing has replaced it, and an occurrence of it is not a code finding past its end of life"`
	// PreviouslyApproved says this was agreed to before and came back —
	// revised under the approval, or the code moved.
	PreviouslyApproved bool `json:"previously_approved,omitempty" doc:"This was agreed to before and came back"`
	// Rows is the rows the decision wrote, one per issue at each occurrence.
	Rows        int `json:"rows" doc:"The number of occurrences it covers, counted once for each issue"`
	Issues      int `json:"issues" doc:"The number of distinct issues it covers"`
	Occurrences int `json:"occurrences" doc:"The number of distinct occurrences it covers. The ceiling on one action is measured against this"`
	// Folds is its present reach. A decision reaches by matching, so this grows
	// as builds appear with nobody acting; the reach an approver agreed to is
	// on the approval.
	Folds     int      `json:"folds" doc:"The number of things to decide about"`
	Packages  int      `json:"packages" doc:"The number of binaries those fold together"`
	Consumers int      `json:"consumers" doc:"The number of things pulling them in"`
	Findings  int      `json:"findings" doc:"The number of findings underneath, which is what the disposition register expands to"`
	Builds    []string `json:"builds" doc:"Every build the decision currently covers, as branch or tag and variant"`
	// Ended is what the rows that stopped applying reached when they stopped,
	// apart from the present reach above, which counts live rows alone.
	Ended []EndedReachBody `json:"ended" doc:"The occurrences of the decision that were withdrawn or lapsed, each with what they reached when they stopped. Empty while it is live at every occurrence"`
	// Outliers is the rows of a bulk set that do not look like the rest.
	Outliers *OutliersBody `json:"outliers,omitempty" doc:"For a decision over many issues: the issues that do not look like the rest, and how many there are"`
	// Undisclosed says at least one row is about a finding nobody has
	// announced. A screen uses it to offer the right people to name: the set
	// that may be mentioned follows the visibility of what is being discussed,
	// and a decision is as careful as its most careful row.
	Undisclosed bool `json:"undisclosed,omitempty" doc:"At least one occurrence it covers is about a finding nobody has announced"`
	// SecurityTesting says at least one row is about security testing material, which
	// decides who may agree to it.
	SecurityTesting bool `json:"security_testing,omitempty" doc:"At least one occurrence it covers is about security testing material, a static analysis code finding. Agreeing to it takes the approver capability"`
}

// EndedReachBody is the rows of a decision that stopped applying one way, and
// what they reached at that moment.
type EndedReachBody struct {
	State       core.DecisionStateEnded `json:"state" doc:"How these occurrences stopped applying"`
	At          string                  `json:"at,omitempty" doc:"The latest moment one of them stopped. Absent where none of them says when"`
	Rows        int                     `json:"rows" doc:"The number of occurrences that stopped this way, counted once for each issue"`
	Occurrences int                     `json:"occurrences" doc:"The number of distinct occurrences they sat at. The findings list takes decision and decision_state to list what sits there now"`
	Builds      []string                `json:"builds" doc:"Every build holding an open finding at one of those occurrences at the moment the decision stopped there, as branch or tag and variant"`
}

// endedReach renders the parts of a decision that stopped applying.
func endedReach(parts []triage.EndedPart) []EndedReachBody {
	out := make([]EndedReachBody, 0, len(parts))
	for _, part := range parts {
		body := EndedReachBody{
			State: core.DecisionStateEnded(part.State), Rows: part.Rows, Occurrences: part.Occurrences,
			Builds: part.Builds,
		}
		body.At = core.Stamp(part.At)
		out = append(out, body)
	}
	return out
}

// RevisionBody is one statement of a justification.
type RevisionBody struct {
	ID            int64  `json:"id" doc:"The identifier an approval names when it says which words were agreed to"`
	Ordinal       int64  `json:"ordinal" doc:"The revision number, counting from one"`
	Body          string `json:"body" doc:"The justification text, in markdown"`
	WrittenBy     string `json:"written_by" doc:"The author, by sign-in identity"`
	WrittenByName string `json:"written_by_name,omitempty" doc:"Their display name, where it differs from their identity"`
	WrittenAt     string `json:"written_at"`
}

// ApprovalBody is one person agreeing to one revision of a justification.
type ApprovalBody struct {
	ID             int64  `json:"id"`
	RevisionID     int64  `json:"revision_id" doc:"The revision of the justification that was agreed to"`
	ApprovedBy     string `json:"approved_by" doc:"The person who agreed, by sign-in identity"`
	ApprovedByName string `json:"approved_by_name,omitempty" doc:"Their display name, where it differs from their identity"`
	ApprovedAt     string `json:"approved_at"`
	WithdrawnAt    string `json:"withdrawn_at,omitempty" doc:"The moment this approval was taken back, if it was"`
	Batch          string `json:"batch,omitempty" doc:"The batch it was approved under, if it was a bulk approval"`
	// Covered is how many findings the decision covered when this approval was
	// given. A decision reaches by matching, so it covers more as builds
	// appear — and against the present reach it states the growth: agreed
	// covering six, now covering sixty-one.
	Covered int `json:"covered,omitempty" doc:"Findings this covered when it was agreed to"`
	// CarriedFrom names the agreement this one was carried forward from,
	// where a re-affirmation stood on the agreement its predecessor had. The
	// approver named here read that decision's reasoning rather than this one's.
	CarriedFrom int64 `json:"carried_from,omitempty" doc:"The approval this was carried forward from, where a re-affirmation stood on an earlier agreement rather than a fresh one"`
}

func registerTriageReading(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "list-decision-occurrences", Method: http.MethodGet, Path: "/v1/decision-occurrences",
		Summary: "List triage decisions by occurrence",
		Description: "Returns triage decisions on products you may triage, newest first, with " +
			"the justification text for each.\n\n" +
			"Filter by `outcome` to list dismissals (`not-applicable`, `mismatched`, " +
			"`wont-fix`, `already-fixed`) or " +
			"postponements (`deferred`), by `state` to separate what is approved from what is " +
			"still waiting or has been withdrawn, and by `product` to limit to one product.\n\n" +
			"Set `expired=true` to list deferrals whose date has passed — the findings that have " +
			"come back and need judging again.\n\n" +
			"Set `stopped=true` for everything that has stopped standing — lapsed decisions and " +
			"expired deferrals as one list. A decision can be both, so asking the two separately " +
			"and adding the totals counts some of them twice.",
		Tags: []string{"Triage"},
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		Product string             `query:"product" doc:"Limit to one product, by name"`
		Outcome core.Outcome       `query:"outcome" doc:"Limit to one outcome"`
		State   core.DecisionState `query:"state" doc:"Limit to one state"`
		Expired bool               `query:"expired" doc:"Only deferrals whose date has passed"`
		Stopped bool               `query:"stopped" doc:"Lapsed decisions and expired deferrals as one list. A decision can be both, so the two asked separately do not add up"`
		Limit   int                `query:"limit" default:"50" minimum:"1" maximum:"200"`
		Offset  int                `query:"offset" minimum:"0"`
	}) (*DecisionOccurrencesOutput, error) {
		in := core.Of(ctx, in)
		subject, store, err := core.Triaging(ctx, in)
		if err != nil {
			return nil, err
		}

		filter := triage.Filter{Expired: input.Expired, Stopped: input.Stopped}
		if input.Outcome != "" {
			filter.Outcomes = []triage.Outcome{triage.Outcome(input.Outcome)}
		}
		if input.State != "" {
			filter.States = []triage.State{triage.State(input.State)}
		}
		if input.Product != "" {
			// Visible rather than merely declared. Resolving the
			// name first and narrowing the rows afterwards answers
			// 200 with nothing for a product somebody holds
			// nothing on and 404 for a name nobody ever declared,
			// which is a way to read the deployment's product list
			// one guess at a time.
			product, err := core.ProductNamedVisibly(ctx, in, subject, input.Product)
			if err != nil {
				return nil, err
			}
			filter.ProductIDs = []int64{product.ID}
		}

		occurrences, reasoning, total, err := store.List(ctx, subject, filter, input.Limit, input.Offset)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "what was decided could not be read", err)
		}
		details, err := core.DescribeDecisionOccurrences(ctx, in.DB.DB, store, occurrences, reasoning)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "what was decided could not be read", err)
		}
		out := &DecisionOccurrencesOutput{}
		out.Body.Items = details
		out.Body.Total = total
		return out, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "get-decision-occurrence", Method: http.MethodGet, Path: "/v1/decision-occurrences/{id}",
		Summary: "Get a triage decision at one occurrence",
		Description: "Returns one decision at one occurrence, with the justification as it currently stands, where " +
			"it applies, who proposed it and how long it has stood.\n\n" +
			"What it says — the outcome, the justification, the dates — belongs to the decision " +
			"as a whole, at `decision_id`. For the earlier justifications see " +
			"`GET /v1/decisions/{id}/revisions`, and for who agreed to which of them see " +
			"`GET /v1/decisions/{id}/approvals`.",
		Tags: []string{"Triage"},
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		ID int64 `path:"id"`
	}) (*struct{ Body core.DecisionOccurrenceDetail }, error) {
		in := core.Of(ctx, in)
		subject, store, err := core.Triaging(ctx, in)
		if err != nil {
			return nil, err
		}
		occurrence, reasoning, err := store.Read(ctx, subject, input.ID)
		if err != nil {
			return nil, core.RefusedDecision(in.Logger, err)
		}
		details, err := core.DescribeDecisionOccurrences(ctx, in.DB.DB, store, []triage.DecisionOccurrence{*occurrence},
			map[int64]string{occurrence.ID: reasoning})
		if err != nil {
			return nil, core.WentWrong(in.Logger, "that decision could not be read", err)
		}
		return &struct{ Body core.DecisionOccurrenceDetail }{Body: details[0]}, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "get-decision", Method: http.MethodGet, Path: "/v1/decisions/{id}",
		Summary: "Get a decision",
		Description: "Returns one decision whole: what it says, where it lands, what it covers " +
			"now, and what became of it.\n\n" +
			"A decision is one proposer's action however many occurrences it covers, so the " +
			"outcome, the reason, the dates and the version are the decision's rather than any " +
			"one occurrence's. `happened` reads the decision as a whole — `mixed` where its occurrences did not " +
			"all end the same way — and `argument` names no occurrence, because nothing here " +
			"acts on one.\n\n" +
			"`rows`, `issues` and `occurrences` are what it wrote. `folds`, `packages`, " +
			"`consumers` and `findings` are what it covers now, which grows as builds " +
			"appear with nobody acting; what somebody consented to is on the approval, at " +
			"`GET /v1/decisions/{id}/approvals`.\n\n" +
			"For the earlier justifications see `GET /v1/decisions/{id}/revisions` and for the " +
			"discussion `GET /v1/decisions/{id}/comments`.",
		Tags: []string{"Triage"},
	}, core.AnyPerson, "Answers only decisions you may read in full."), func(ctx context.Context, input *struct {
		ID int64 `path:"id"`
	}) (*struct{ Body DecisionDetail }, error) {
		in := core.Of(ctx, in)
		subject, store, err := core.Triaging(ctx, in)
		if err != nil {
			return nil, err
		}
		whole, err := store.Whole(ctx, subject, input.ID)
		if err != nil {
			if errors.Is(err, triage.ErrNotTheirs) {
				return nil, noSuchDecision()
			}
			return nil, core.WentWrong(in.Logger, "that decision could not be read", err)
		}
		described, err := core.DescribeDecisionOccurrences(ctx, in.DB.DB, store, []triage.DecisionOccurrence{whole.DecisionOccurrence},
			map[int64]string{whole.DecisionOccurrence.ID: whole.Reasoning})
		if err != nil {
			return nil, core.WentWrong(in.Logger, "that decision could not be read", err)
		}
		about := described[0]

		body := DecisionDetail{
			Decision:           decisionBody(whole.Decision, about.ProposedBy, about.ProposedByName),
			Argument:           core.DecisionArgument(whole.Decision, whole.Reasoning),
			Occurrence:         about.Occurrence,
			Finding:            about.Finding,
			AgeDays:            about.AgeDays,
			Happened:           core.Happened(whole.Happened),
			PreviouslyApproved: whole.PreviouslyApproved,
			Rows:               whole.Rows,
			Issues:             whole.Issues,
			Occurrences:        whole.Occurrences,
			Folds:              whole.Reach.Folds,
			Packages:           whole.Reach.Packages,
			Consumers:          whole.Reach.Consumers,
			Findings:           whole.Reach.Findings,
			Builds:             whole.Builds,
			Ended:              endedReach(whole.Ended),
			Undisclosed:        whole.Undisclosed,
			SecurityTesting:    whole.SecurityTesting,
		}
		body.When = core.StampAt(whole.When)
		if whole.By != 0 {
			who, err := core.WhoSigned(ctx, in.DB.DB, []int64{whole.By})
			if err != nil {
				return nil, core.WentWrong(in.Logger, "that decision could not be read", err)
			}
			body.By, body.ByName = who.Identity(whole.By), who.Label(whole.By)
		}
		if whole.Outliers != nil {
			body.Outliers = outliersBody(*whole.Outliers)
		}
		if body.Source, err = sourceRule(ctx, store, input.ID); err != nil {
			return nil, core.WentWrong(in.Logger, "that decision could not be read", err)
		}
		if body.Reaffirmable, err = store.Reaffirmable(ctx, subject, input.ID); err != nil {
			return nil, core.WentWrong(in.Logger, "that decision could not be read", err)
		}
		return &struct{ Body DecisionDetail }{Body: body}, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "list-decision-revisions", Method: http.MethodGet,
		Path:    "/v1/decisions/{id}/revisions",
		Summary: "List a decision's justification history",
		Description: "Returns every revision of the justification, oldest first, with who wrote " +
			"each and when.\n\n" +
			"A decision is one argument however many occurrences it covers, so its reasoning is one text " +
			"with one history. An approval names the specific revision that was agreed to, so " +
			"this is how to read what an approver actually saw rather than what the text says " +
			"now.",
		Tags: []string{"Triage"},
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		ID int64 `path:"id"`
	}) (*core.ListOutput[RevisionBody], error) {
		in := core.Of(ctx, in)
		subject, store, err := core.Triaging(ctx, in)
		if err != nil {
			return nil, err
		}
		revisions, err := store.Revisions(ctx, subject, input.ID)
		if err != nil {
			return nil, core.RefusedDecision(in.Logger, err)
		}

		authors := make([]int64, 0, len(revisions))
		for _, revision := range revisions {
			authors = append(authors, revision.WrittenBy)
		}
		who, err := core.WhoSigned(ctx, in.DB.DB, authors)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "the reasoning could not be read", err)
		}

		out := &core.ListOutput[RevisionBody]{}
		out.Body.Items = make([]RevisionBody, 0, len(revisions))
		for _, revision := range revisions {
			out.Body.Items = append(out.Body.Items, RevisionBody{
				ID: revision.ID, Ordinal: revision.Ordinal, Body: revision.Body,
				WrittenBy:     who.Identity(revision.WrittenBy),
				WrittenByName: who.Label(revision.WrittenBy),
				WrittenAt:     core.Stamp(revision.WrittenAt),
			})
		}
		return out, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "list-decision-approvals", Method: http.MethodGet,
		Path:    "/v1/decisions/{id}/approvals",
		Summary: "List who approved a decision",
		Description: "Returns every approval recorded against this decision, including ones later " +
			"withdrawn, each naming the revision of the justification it was given for.\n\n" +
			"An approval carrying `carried_from` was not given for this decision. A " +
			"re-affirmation states its own reasoning and stands on the agreement its " +
			"predecessor had, so the person named agreed to the earlier decision's words; " +
			"`carried_from` is the approval where those are.\n\n" +
			"A withdrawn approval is kept rather than deleted: who agreed to what, and when it " +
			"stopped counting, is part of the record.\n\n" +
			"`covered` is how many findings the decision covered when it was agreed to. A decision " +
			"applies to every build running the same versions, so it covers more as builds " +
			"appear — with nobody acting, and nobody having agreed to the larger number. " +
			"Comparing this against what it covers now is the point of keeping it.",
		Tags: []string{"Triage"},
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		ID int64 `path:"id"`
	}) (*core.ListOutput[ApprovalBody], error) {
		in := core.Of(ctx, in)
		subject, store, err := core.Triaging(ctx, in)
		if err != nil {
			return nil, err
		}
		approvals, err := store.Approvals(ctx, subject, input.ID)
		if err != nil {
			return nil, core.RefusedDecision(in.Logger, err)
		}

		approvers := make([]int64, 0, len(approvals))
		for _, approval := range approvals {
			approvers = append(approvers, approval.ApprovedBy)
		}
		who, err := core.WhoSigned(ctx, in.DB.DB, approvers)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "who agreed could not be read", err)
		}

		out := &core.ListOutput[ApprovalBody]{}
		out.Body.Items = make([]ApprovalBody, 0, len(approvals))
		for _, approval := range approvals {
			body := ApprovalBody{
				ID: approval.ID, RevisionID: approval.RevisionID,
				ApprovedBy:     who.Identity(approval.ApprovedBy),
				ApprovedByName: who.Label(approval.ApprovedBy),
				ApprovedAt:     core.Stamp(approval.ApprovedAt),
			}
			body.WithdrawnAt = core.StampAt(approval.WithdrawnAt)
			if approval.Batch != nil {
				body.Batch = *approval.Batch
			}
			if approval.Covered != nil {
				body.Covered = *approval.Covered
			}
			if approval.CarriedFrom != nil {
				body.CarriedFrom = *approval.CarriedFrom
			}
			out.Body.Items = append(out.Body.Items, body)
		}
		return out, nil
	})
}

// StandingBody is the decision in force at an occurrence, and the ones before it.
type StandingBody struct {
	// Standing is the decision suppressing this finding, absent where nothing
	// is. Absent is the ordinary answer for a finding nobody has judged.
	Standing *core.DecisionOccurrenceDetail `json:"standing,omitempty"`
	// Previously is the decisions made here before, newest first: decisions that
	// were withdrawn, and decisions the code moved out from under. It is what
	// makes re-deciding a re-reading rather than a blank page.
	Previously []core.DecisionOccurrenceDetail `json:"previously"`
}

func registerOccurrenceDecisions(api huma.API, in core.Deps) {
	const at = occurrenceDecisionPath

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "get-finding-decision", Method: http.MethodGet, Path: at,
		Summary: "Get what has been decided about a finding",
		Description: "Returns the decision currently suppressing this finding, if any, together " +
			"with everything decided here before — withdrawn decisions, and decisions that stopped " +
			"applying when an upstream version changed.\n\n" +
			"`standing` is absent when nothing has been decided, or when a decision is still waiting " +
			"for approval: a decision nobody has agreed to suppresses nothing.\n\n" +
			"Read `previously` before deciding again. A decision that lapsed on a version upgrade is " +
			"usually still the right answer, and re-affirming it is a different request from " +
			"making a new one.",
		Tags: []string{"Triage"},
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		OccurrencePath
	}) (*struct{ Body StandingBody }, error) {
		in := core.Of(ctx, in)
		subject, store, err := core.Triaging(ctx, in)
		if err != nil {
			return nil, err
		}
		where, _, err := decidingAbout(ctx, in, subject, input.Product, input.BranchOrTag, input.Variant,
			input.Vulnerability, input.Occurrence)
		if err != nil {
			return nil, err
		}
		occurrence := occurrenceOf(*where)

		standing, err := store.Applying(ctx, occurrence)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "what applies here could not be read", err)
		}
		previously, err := store.PreviouslyAt(ctx, subject, occurrence)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "what was decided here could not be read", err)
		}

		all := previously
		if standing != nil {
			// The standing decision is read at the occurrence too, and it is
			// answered once, as what stands.
			all = []triage.DecisionOccurrence{*standing}
			for _, d := range previously {
				if d.ID != standing.ID {
					all = append(all, d)
				}
			}
		}
		reasoning, err := store.ReasoningFor(ctx, subject, all)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "the reasoning could not be read", err)
		}
		details, err := core.DescribeDecisionOccurrences(ctx, in.DB.DB, store, all, reasoning)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "what was decided here could not be read", err)
		}

		body := StandingBody{Previously: []core.DecisionOccurrenceDetail{}}
		if standing != nil {
			body.Standing = &details[0]
			details = details[1:]
		}
		body.Previously = append(body.Previously, details...)
		return &struct{ Body StandingBody }{Body: body}, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "reaffirm-finding-decision", Method: http.MethodPost, Path: at + "/reaffirmation",
		Summary: "Re-affirm a decision after an upstream version changed",
		Description: "Re-makes a decision that stopped applying because an upstream version " +
			"moved, at the versions this finding has now. `previous` is the decision being " +
			"re-made, from `previously` in `GET .../decision`.\n\n" +
			"Only the person who made the original may do this, and it normally needs no second " +
			"approver: two people already agreed to the decision, and a version upgrade is a prompt to " +
			"re-check rather than a new decision.\n\n" +
			"It does need approval again if nothing was ever agreed to, or if the issue is " +
			"rated a band worse since the original was agreed to and the decision is one a " +
			"severity bears on. A rescoring within one band — 7.5 to 7.6 — is not. A severity bears on every decision except " +
			"`already-fixed`, and `not-applicable` because the component or the vulnerable " +
			"code is not present or not in the execute path. The response says whether a " +
			"second person is needed.\n\n" +
			"Where no second person is needed, the earlier agreement is carried onto the new " +
			"decision and recorded as carried. The approver named agreed to the previous " +
			"decision's reasoning, not to what is written here.\n\n" +
			"`reasoning` is required. \"Still true\" with nothing behind it is what a " +
			"re-affirmation becomes when it is made too easy.",
		Tags: []string{"Triage"}, DefaultStatus: http.StatusCreated,
	}, core.PerProduct, "", core.TriageRights()...), func(ctx context.Context, input *struct {
		OccurrencePath
		Body struct {
			Previous  int64  `json:"previous" doc:"The decision being re-made"`
			Reasoning string `json:"reasoning" minLength:"1" doc:"The reason it still holds, in markdown"`
		}
	}) (*struct{ Body core.DecisionOccurrenceBody }, error) {
		in := core.Of(ctx, in)
		subject, store, err := core.Triaging(ctx, in)
		if err != nil {
			return nil, err
		}
		where, _, err := decidingAbout(ctx, in, subject, input.Product, input.BranchOrTag, input.Variant,
			input.Vulnerability, input.Occurrence)
		if err != nil {
			return nil, err
		}

		made, err := store.Reaffirm(ctx, subject, triage.Reaffirmation{
			PreviousID: input.Body.Previous,
			Occurrence: occurrenceOf(*where),
			Reasoning:  input.Body.Reasoning,
			By:         subject.ID,
		})
		if err != nil {
			return nil, core.RefusedDecision(in.Logger, err)
		}

		body := core.DecisionOccurrenceBodyOf(*made)
		body.Reasoning = input.Body.Reasoning
		return &struct{ Body core.DecisionOccurrenceBody }{Body: body}, nil
	})
}
