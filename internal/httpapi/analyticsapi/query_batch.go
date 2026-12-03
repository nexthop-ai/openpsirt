// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync"

	"github.com/danielgtaylor/huma/v2"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/query"
	"github.com/nexthop-ai/openpsirt/internal/setting"
)

// QueriesBody is several chart queries asked together.
type QueriesBody struct {
	Queries []QueryBody `json:"queries" minItems:"1" maxItems:"100" doc:"The queries, each as POST /v1/query takes one. Those past the deployment's cap are refused one by one, each with 422"`
}

// QueriesAnswerBody is the answers to queries asked together.
type QueriesAnswerBody struct {
	Answers []QueriesItemBody `json:"answers" doc:"One per query, in the order the queries were sent"`
	Most    int               `json:"most" doc:"The most queries one request answers: the deployment's cap. A query past it is refused, to be sent in another request"`
}

// QueriesItemBody is the outcome of one query asked with others.
type QueriesItemBody struct {
	Status int              `json:"status" doc:"The status POST /v1/query answers this query with: 200 with answer, or the refusal's status with detail"`
	Answer *QueryAnswerBody `json:"answer,omitempty" doc:"The answer, as POST /v1/query sends it. Present with status 200"`
	Detail string           `json:"detail,omitempty" doc:"Why the query was refused, saying what to send instead. Present with any other status"`
}

// queriesExample is the example the API document shows: a backlog and its
// moves over one product, which share one burndown.
const queriesExample = `{"queries":[` +
	`{"text":"SELECT as_of, COUNT(*) AS open FROM backlog WHERE product = 'sonic' AND dismissed = FALSE EVERY as_of DAY LAST 30 DAYS"},` +
	`{"text":"SELECT moved_at, move, COUNT(*) FROM moves WHERE product = 'sonic' EVERY moved_at DAY LAST 30 DAYS GROUP BY move"}]}`

// registerQueries answers several queries in one request.
func registerQueries(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "run-queries", Method: http.MethodPost, Path: "/v1/queries",
		Summary: "Run chart queries in one request",
		Description: "Answers several chart queries together, each as `POST /v1/query` answers it, in the " +
			"order sent. A screen drawing several charts sends their queries in one request.\n\n" +
			"Queries over the same selection and window share their work: a backlog and its moves over " +
			"one product read one burndown, and two queries by `built_at` one trend by build date. " +
			"Nothing is kept after the request.\n\n" +
			"Each query the schema takes is answered or refused on its own. `status` is what " +
			"`POST /v1/query` would answer it with, and a refused query carries `detail` beside the " +
			"others' answers. A query the schema refuses, such as one with an unknown member, refuses " +
			"the whole request with 422. Each text is held to " + strconv.Itoa(query.TextLength) +
			" characters. Each query past the deployment's cap, which `most` states, is refused with " +
			"422, to be sent in another request. A request with no query, or more than " +
			strconv.Itoa(setting.MostQueryBatch) + ", is refused with 422.\n\n" +
			"Read with your own visibility, so two people asking may get different answers.",
		Tags:        []string{"Analytics"},
		RequestBody: exampleBody(queriesExample),
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		Body QueriesBody
	}) (*struct{ Body QueriesAnswerBody }, error) {
		in := core.Of(ctx, in)
		if len(input.Body.Queries) == 0 {
			return nil, huma.Error422UnprocessableEntity("the request holds no query: send at least one in queries")
		}
		subject, err := core.Reading(ctx)
		if err != nil {
			return nil, err
		}
		lim, err := queryLimits(ctx, in)
		if err != nil {
			return nil, err
		}
		most, err := setting.NewStore(in.DB.DB).Count(ctx, setting.QueryBatch, setting.DefaultQueryBatch)
		if err != nil {
			return nil, core.WentWrong(in.Log(), "the bound on queries per request could not be read", err)
		}
		past := QueriesItemBody{Status: http.StatusUnprocessableEntity, Detail: "the request holds more than " +
			strconv.Itoa(most) + " queries, the most one request answers: send this one in another request"}
		out := QueriesAnswerBody{Answers: make([]QueriesItemBody, len(input.Body.Queries)), Most: most}
		asked := make([]*queryAsked, len(input.Body.Queries))
		var checked []query.Checked
		for i, body := range input.Body.Queries {
			if i >= most {
				out.Answers[i] = past
				continue
			}
			a, err := body.readAs(subject, lim)
			if err != nil {
				out.Answers[i] = refusedItem(in, err)
				continue
			}
			asked[i] = a
			checked = append(checked, a.checked)
		}
		shared := query.NewShared(checked)
		var wg sync.WaitGroup
		for i, a := range asked {
			if a == nil {
				continue
			}
			a.shared = shared
			wg.Go(func() {
				table, err := a.answer(ctx, in)
				if err != nil {
					out.Answers[i] = refusedItem(in, err)
					return
				}
				body := a.body(table)
				out.Answers[i] = QueriesItemBody{Status: http.StatusOK, Answer: &body}
			})
		}
		wg.Wait()
		return &struct{ Body QueriesAnswerBody }{Body: out}, nil
	})
}

// refusedItem is a query's refusal as its place in the answers states it:
// the status and the words POST /v1/query answers with.
func refusedItem(in core.Deps, err error) QueriesItemBody {
	var status huma.StatusError
	if !errors.As(err, &status) {
		_ = errors.As(core.WentWrong(in.Log(), "the query could not be answered", err), &status)
	}
	detail := status.Error()
	var model *huma.ErrorModel
	if errors.As(status, &model) {
		detail = model.Detail
	}
	return QueriesItemBody{Status: status.GetStatus(), Detail: detail}
}
