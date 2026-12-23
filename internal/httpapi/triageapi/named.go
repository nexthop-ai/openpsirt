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

func registerNameCorrection(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "correct-by-name", Method: http.MethodPost,
		Path:    "/v1/products/{product}/name-corrections",
		Summary: "Propose a correction by name",
		Description: "Records that another name a component is matched under is a different " +
			"product: a wrong match answering every issue the component is matched for only " +
			"under that name. A client matched under the name of the server built from the same " +
			"repository is the case. A finding lists the names it was matched under as " +
			"`matched_names`.\n\n" +
			"It answers in this product only, at every version, and keeps answering issues " +
			"published later as scans report them, however many there are. It never answers an " +
			"issue also matched under the component's own name or a further one, or recorded by " +
			"hand against the component in any build of the product, an undisclosed finding, or " +
			"an issue this product records an incident through; those stay for a person.\n\n" +
			"The reason is one of the two saying something is not there, and the reasoning is " +
			"required. A second person agrees, always; until then it answers nothing, and an " +
			"issue answered after the reasoning changes waits for agreement again. It ends only " +
			"when withdrawn, and is published as not affected with its reason.\n\n" +
			"Refused where nothing open in the product is answered by it now.",
		Tags: []string{"Triage"}, DefaultStatus: http.StatusCreated,
	}, core.PerProduct, "", core.TriageRights()...), func(ctx context.Context, input *struct {
		Product string `path:"product"`
		Body    struct {
			Component     string                `json:"component" minLength:"1" maxLength:"191" doc:"The component answered, by the name a finding shows. A name holding its own version answers at every version"`
			Name          string                `json:"name" minLength:"1" maxLength:"191" doc:"The other name it is matched under, as a finding's matched_names states it, such as haxx:curl"`
			Justification core.CorrectionReason `json:"justification" doc:"Why the issues are not there"`
			Reasoning     string                `json:"reasoning" minLength:"1" doc:"The reasoning, in markdown, holding for every issue it answers"`
		}
	}) (*correctionProposed, error) {
		in := core.Of(ctx, in)
		subject, store, err := core.Triaging(ctx, in)
		if err != nil {
			return nil, err
		}
		product, err := core.TriagedProduct(ctx, in, subject, input.Product)
		if err != nil {
			return nil, err
		}
		proposed, err := store.ProposeByName(ctx, subject, triage.NameProposal{
			ProductID: product.ID, Component: input.Body.Component, Name: input.Body.Name,
			Justification: triage.Justification(input.Body.Justification),
			Reasoning:     input.Body.Reasoning, By: subject.ID,
		})
		if err != nil {
			if errors.Is(err, triage.ErrNothingMatchedUnder) {
				return nil, huma.Error422UnprocessableEntity(err.Error() +
					"; check the component and the name against a finding's matched_names, " +
					"and that no decision answers it already")
			}
			return nil, core.RefusedDecision(in.Logger, err)
		}
		out := &correctionProposed{}
		out.Body.DecisionID, out.Body.Answered = proposed.DecisionID, proposed.Answered
		return out, nil
	})
}
