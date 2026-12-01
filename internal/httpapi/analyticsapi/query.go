// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/query"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
	"github.com/nexthop-ai/openpsirt/internal/setting"
)

// QueryCondition is one filter of a query.
type QueryCondition struct {
	Field  string `json:"field" doc:"The field filtered on, by its catalog name. A filter on branch_or_tag or variant needs a filter on product naming exactly one"`
	Values []any  `json:"values" doc:"The values kept: text for a text field, true or false for a boolean one. A finding holding any of them is kept"`
}

// QuerySort is the order of a query's groups.
type QuerySort struct {
	By         string `json:"by" doc:"A breakdown or a measure of this query, by its catalog name. A breakdown with a fixed set of values sorts in the catalog's order of them"`
	Descending bool   `json:"descending,omitempty" doc:"Whether the order runs from the most to the least"`
}

// QueryBody is a query a chart is drawn from.
type QueryBody struct {
	Measures []string         `json:"measures,omitempty" doc:"The measures asked for, by catalog name, at least one. Each becomes a column after the breakdowns"`
	By       []string         `json:"by,omitempty" doc:"The breakdowns, by catalog name, in the order the columns take. None answers one row of totals"`
	Where    []QueryCondition `json:"where,omitempty" doc:"The filters, each on a different field. Every one must hold. A product you cannot read holds nothing, as one never declared"`
	Sort     *QuerySort       `json:"sort,omitempty" doc:"The order of the groups. Absent, the first measure, most first"`
	Limit    *int             `json:"limit,omitempty" doc:"The most groups answered, from 1 to the deployment's cap. Absent, the cap"`
	Text     *string          `json:"text,omitempty" doc:"The query written as text, a subset of SQL over the one table open_findings, up to 4096 characters. Sent alone, in place of measures, by, where, sort and limit. Without a LIMIT, a query matching more groups than the deployment's cap is refused: add a LIMIT, or narrow it with WHERE"`

	// Product, BranchOrTag and Variant are keys a query no longer takes,
	// read only to refuse them by name with the condition to send instead.
	Product     json.RawMessage `json:"product,omitempty" hidden:"true"`
	BranchOrTag json.RawMessage `json:"branch_or_tag,omitempty" hidden:"true"`
	Variant     json.RawMessage `json:"variant,omitempty" hidden:"true"`
}

// filterKeys refuses a key that names a filter, saying to send it in where.
func (b QueryBody) filterKeys() error {
	for _, key := range []struct {
		name string
		sent json.RawMessage
	}{{"product", b.Product}, {"branch_or_tag", b.BranchOrTag}, {"variant", b.Variant}} {
		if key.sent != nil {
			return huma.Error422UnprocessableEntity(fmt.Sprintf(
				`%s is a filter: send {"field":"%s","values":[…]} in where`, key.name, key.name))
		}
	}
	return nil
}

// QueryColumnBody is one column of a query's answer.
type QueryColumnBody struct {
	Name string          `json:"name" doc:"The breakdown or measure, by its catalog name"`
	Kind core.QueryValue `json:"kind" doc:"What the column's values are: text, true or false, or a count"`
}

// QueryNotesBody is what an answer says about itself beside its rows.
type QueryNotesBody struct {
	Limit int `json:"limit" doc:"The most groups this answer could hold: the limit asked for, or the deployment's cap"`
}

// QueryAnswerBody is a query's answer as a table.
type QueryAnswerBody struct {
	Columns   []QueryColumnBody `json:"columns" doc:"The breakdowns, then the measures, in the order each row holds them"`
	Rows      [][]any           `json:"rows" doc:"One row per group, each value in its column's kind"`
	Truncated bool              `json:"truncated" doc:"Whether more groups matched than the limit let through"`
	Notes     QueryNotesBody    `json:"notes" doc:"What the answer says about itself"`
}

// QueryMeasureBody is one measure of the catalog.
type QueryMeasureBody struct {
	Name        string   `json:"name" doc:"The name a query uses"`
	Label       string   `json:"label" doc:"The name a screen shows"`
	Description string   `json:"description" doc:"What it counts"`
	Breakdowns  []string `json:"breakdowns" doc:"The breakdowns it may be grouped by"`
}

// QueryFieldBody is one field of the catalog.
type QueryFieldBody struct {
	Name         string          `json:"name" doc:"The name a query uses"`
	Label        string          `json:"label" doc:"The name a screen shows"`
	Description  string          `json:"description" doc:"What it holds"`
	Kind         core.QueryValue `json:"kind" doc:"What its values are"`
	Values       []string        `json:"values,omitempty" doc:"Every value it takes, in the order a chart draws them. Absent where the values are open, such as names"`
	Breakdown    bool            `json:"breakdown" doc:"Whether a query may break down by it"`
	Filter       bool            `json:"filter" doc:"Whether a query may filter on it"`
	NeedsProduct bool            `json:"needs_product,omitempty" doc:"Whether breaking down by it or filtering on it needs a filter on product naming exactly one, since two products may use one name"`
}

// QueryLimitsBody is how large a query may be.
type QueryLimitsBody struct {
	Groups       int `json:"groups" doc:"The most groups one answer holds"`
	FilterValues int `json:"filter_values" doc:"The most values one filter names"`
	Breakdowns   int `json:"breakdowns" doc:"The most breakdowns one query asks for"`
}

// QueryCatalogBody is every name a query may use.
type QueryCatalogBody struct {
	Measures []QueryMeasureBody `json:"measures" doc:"Every measure"`
	Fields   []QueryFieldBody   `json:"fields" doc:"Every field a query breaks down by or filters on"`
	Limits   QueryLimitsBody    `json:"limits" doc:"How large a query may be"`
}

// queryLimits is the deployment's bounds on one query.
func queryLimits(ctx context.Context, in core.Deps) (query.Limits, error) {
	settings := setting.NewStore(in.DB.DB)
	var lim query.Limits
	for _, each := range []struct {
		name     string
		fallback int
		into     *int
	}{
		{setting.QueryGroups, setting.DefaultQueryGroups, &lim.Groups},
		{setting.QueryFilterValues, setting.DefaultQueryFilterValues, &lim.FilterValues},
		{setting.QueryBreakdowns, setting.DefaultQueryBreakdowns, &lim.Breakdowns},
	} {
		n, err := settings.Count(ctx, each.name, each.fallback)
		if err != nil {
			return query.Limits{}, core.WentWrong(in.Log(), "the bounds on a query could not be read", err)
		}
		*each.into = n
	}
	return lim, nil
}

// queryLinkLength is the most characters a query carried in a link holds.
// Percent-encoding can triple JSON, and a load balancer commonly refuses a
// request line past 16 KiB.
const queryLinkLength = 4096

// linkedQuery reads the query a file link carries, refusing what is too long
// or is not the JSON a query takes, with the same strictness as a body.
func linkedQuery(raw string) (QueryBody, error) {
	if n := utf8.RuneCountInString(raw); n > queryLinkLength {
		return QueryBody{}, huma.Error422UnprocessableEntity(fmt.Sprintf(
			"the query is %d characters, past the %d a link carries: send fewer filter values, "+
				"or run it with POST /v1/query", n, queryLinkLength))
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var body QueryBody
	if err := dec.Decode(&body); err != nil {
		return QueryBody{}, huma.Error422UnprocessableEntity(
			"the query parameter is not a query: " + err.Error() + ". Send the JSON a query takes")
	}
	if dec.More() {
		return QueryBody{}, huma.Error422UnprocessableEntity(
			"the query parameter holds more than one value: send one JSON object")
	}
	return body, nil
}

// linked is the query a file link carries: its JSON in one parameter, or its
// text in another, never both and never neither. Text is read with the rest
// of the query, once the asker is authorized.
func linked(raw, text string) (QueryBody, error) {
	switch {
	case raw != "" && text != "":
		return QueryBody{}, huma.Error422UnprocessableEntity(
			"the link carries the query both as query and as text: send one of them")
	case text != "":
		return QueryBody{Text: &text}, nil
	case raw != "":
		return linkedQuery(raw)
	}
	return QueryBody{}, huma.Error422UnprocessableEntity(
		"the link carries no query: send its JSON in query, or its text in text")
}

// queryAsked is a query read: who asks, the query checked, the tree it was
// checked as, and the text it was written as, if it was.
type queryAsked struct {
	subject access.Subject
	checked query.Checked
	tree    QueryBody
	text    *string
}

// tree is the query a body sends: its members, or the tree its text writes.
// Text is read only once the asker is authorized, and before any name in it
// is looked up.
func (b QueryBody) tree() (query.Tree, error) {
	if b.Text != nil {
		if b.Measures != nil || b.By != nil || b.Where != nil || b.Sort != nil || b.Limit != nil {
			return query.Tree{}, huma.Error422UnprocessableEntity(
				"the query is sent both as text and as members: send text alone, or measures and the rest without it")
		}
		tree, err := query.Parse(*b.Text)
		if err != nil {
			var syntax *query.SyntaxError
			switch {
			case errors.As(err, &syntax):
				return query.Tree{}, huma.Error422UnprocessableEntity("the query text is refused " + err.Error())
			case refusal.In(err):
				return query.Tree{}, huma.Error422UnprocessableEntity("the query text is refused: " + err.Error())
			}
			return query.Tree{}, err
		}
		return tree, nil
	}
	tree := query.Tree{Measures: b.Measures, By: b.By, Limit: b.Limit}
	for _, c := range b.Where {
		tree.Where = append(tree.Where, query.Condition{Field: c.Field, Values: c.Values})
	}
	if b.Sort != nil {
		tree.Sort = &query.Sort{By: b.Sort.By, Descending: b.Sort.Descending}
	}
	return tree, nil
}

// membersOf is a tree as the members of a body send it.
func membersOf(tree query.Tree) QueryBody {
	out := QueryBody{Measures: tree.Measures, By: tree.By, Limit: tree.Limit}
	for _, c := range tree.Where {
		out.Where = append(out.Where, QueryCondition{Field: c.Field, Values: c.Values})
	}
	if tree.Sort != nil {
		out.Sort = &QuerySort{By: tree.Sort.By, Descending: tree.Sort.Descending}
	}
	return out
}

// read authorizes the request, then checks the query against the catalog. No
// name in a query is resolved on its own: a product, branch or tag and
// variant are filters inside the statement that carries visibility, so one
// the asker cannot read and one never declared answer alike.
func (b QueryBody) read(ctx context.Context, in core.Deps) (*queryAsked, error) {
	subject, err := core.Reading(ctx)
	if err != nil {
		return nil, err
	}
	if err := b.filterKeys(); err != nil {
		return nil, err
	}
	lim, err := queryLimits(ctx, in)
	if err != nil {
		return nil, err
	}
	tree, err := b.tree()
	if err != nil {
		return nil, err
	}
	checked, err := query.Check(query.Current(), tree, lim)
	if err != nil {
		if refusal.In(err) {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		return nil, err
	}
	return &queryAsked{subject: subject, checked: checked, tree: membersOf(tree), text: b.Text}, nil
}

// answer runs a query read. Text without a LIMIT asks for every group, as
// SQL answers, so one matching more groups than an answer holds is refused
// rather than answered cut.
func (a *queryAsked) answer(ctx context.Context, in core.Deps) (query.Table, error) {
	table, err := query.NewStore(in.DB.DB).Run(ctx, a.subject, a.checked)
	if err != nil {
		return query.Table{}, core.WentWrong(in.Log(), "the query could not be answered", err)
	}
	if table.Truncated && a.text != nil && a.tree.Limit == nil {
		return query.Table{}, huma.Error422UnprocessableEntity(fmt.Sprintf(
			"the query matches more than %d groups, the most an answer holds: add LIMIT %d or fewer, "+
				"or narrow it with WHERE", a.checked.Limit(), a.checked.Limit()))
	}
	return table, nil
}

// queryExample is the query the API document shows on a query's body:
// distinct issues by ecosystem and fix state in one branch,
// critical and high only, most first.
const queryExample = `{"measures":["issues"],"by":["ecosystem","fix_state"],` +
	`"where":[{"field":"severity","values":["critical","high"]},` +
	`{"field":"product","values":["sonic"]},{"field":"branch_or_tag","values":["main"]}],` +
	`"sort":{"by":"issues","descending":true},"limit":10}`

// exampleBody is the example a request body states in the API document.
func exampleBody(example string) *huma.RequestBody {
	var value any
	if err := json.Unmarshal([]byte(example), &value); err != nil {
		panic(err)
	}
	return &huma.RequestBody{Content: map[string]*huma.MediaType{"application/json": {Example: value}}}
}

// registerQuery answers a query, offers its answer as a file, and lists the
// catalog its names come from.
func registerQuery(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "run-query", Method: http.MethodPost, Path: "/v1/query",
		Summary: "Run a chart query",
		Description: "Counts what is open now among the findings you may read, grouped by the " +
			"breakdowns asked for and narrowed by the filters, and answers a table: " +
			"the breakdown columns, then the measure columns, then a row per group.\n\n" +
			"Every name is one the catalog lists; an unknown name, a value of the wrong type or " +
			"outside a field's values, and a query past the deployment's bounds are refused with 422, " +
			"saying what to send instead. A breakdown or filter on branch or tag, or on variant, " +
			"needs a filter on product naming exactly one.\n\n" +
			"A product is a filter, one or several by name. A product you may not read holds " +
			"nothing, the same as one never declared, so naming it answers zero, or no groups, " +
			"rather than a refusal.\n\n" +
			"An answer holds at most the limit's groups; `truncated` says more matched. Findings " +
			"you may not read are in no count, so two people asking may get different answers.\n\n" +
			"A query may be sent as text instead, alone in `text`: " +
			"`SELECT severity, COUNT(*) FROM open_findings GROUP BY severity`. The text is a subset " +
			"of SQL over the one table `open_findings`, and every keyword in it does what it does in SQL. " +
			"Any other SQL, such as `OR`, `JOIN` or a subquery, is refused with 422 naming the character " +
			"it starts at and what to write there instead. Text past " + strconv.Itoa(query.TextLength) +
			" characters is refused: send fewer filter values. Text without `LIMIT` asks for every group, " +
			"and is refused where more groups match than the deployment's cap: add a `LIMIT`, or narrow " +
			"it with `WHERE`.",
		Tags:        []string{"Analytics"},
		RequestBody: exampleBody(queryExample),
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *struct {
		Body QueryBody
	}) (*struct{ Body QueryAnswerBody }, error) {
		in := core.Of(ctx, in)
		asked, err := input.Body.read(ctx, in)
		if err != nil {
			return nil, err
		}
		table, err := asked.answer(ctx, in)
		if err != nil {
			return nil, err
		}
		out := QueryAnswerBody{
			Columns: make([]QueryColumnBody, 0, len(table.Columns)), Rows: table.Rows,
			Truncated: table.Truncated, Notes: QueryNotesBody{Limit: asked.checked.Limit()},
		}
		if out.Rows == nil {
			out.Rows = [][]any{}
		}
		for _, c := range table.Columns {
			out.Columns = append(out.Columns, QueryColumnBody{Name: c.Name, Kind: core.QueryValue(c.Kind)})
		}
		return &struct{ Body QueryAnswerBody }{Body: out}, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "export-query", Method: http.MethodGet, Path: "/v1/query.{format}",
		Summary: "Export a chart query's answer",
		Description: "The answer a query runs to, as a file: one row per group, the breakdown " +
			"columns then the measure columns. A plain link fetches it.\n\n" +
			"The `query` parameter carries the JSON a query takes, URL-encoded, and is refused " +
			"as that JSON is. The `text` parameter carries the query written as text instead, as " +
			"`POST /v1/query` takes it. A link sends one of the two. A query longer than " +
			strconv.Itoa(queryLinkLength) + " characters is refused: send fewer filter values, or run " +
			"its JSON with `POST /v1/query`. Text is held to " + strconv.Itoa(query.TextLength) +
			" characters wherever it is sent. The file states the query it answers, as JSON and as the text sent, and " +
			"whether the limit cut it.\n\n" +
			"Read with your own visibility, so two people asking may get different files.",
		Tags: []string{"Analytics"},
	}, core.AnyPerson, "Exports only what you may see."), func(ctx context.Context, input *struct {
		Format string `path:"format" enum:"csv,json"`
		Query  string `query:"query" example:"{\"measures\":[\"findings\"],\"by\":[\"severity\"]}" doc:"The query, as the JSON a query takes, URL-encoded. Send this or text"`
		Text   string `query:"text" example:"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity" doc:"The query written as text, URL-encoded. Send this or query"`
	}) (*huma.StreamResponse, error) {
		in := core.Of(ctx, in)
		body, err := linked(input.Query, input.Text)
		if err != nil {
			return nil, err
		}
		asked, err := body.read(ctx, in)
		if err != nil {
			return nil, err
		}
		table, err := asked.answer(ctx, in)
		if err != nil {
			return nil, err
		}
		header := make([]string, 0, len(table.Columns))
		for _, c := range table.Columns {
			header = append(header, c.Name)
		}
		rows := make([][]string, 0, len(table.Rows))
		for _, row := range table.Rows {
			cells := make([]string, 0, len(row))
			for _, value := range row {
				cells = append(cells, queryCell(value))
			}
			rows = append(rows, cells)
		}
		said, err := json.Marshal(asked.tree)
		if err != nil {
			return nil, core.WentWrong(in.Log(), "the query could not be stated", err)
		}
		about := []core.Stated{{Label: "query", Value: string(said)}}
		if asked.text != nil {
			about = append(about, core.Stated{Label: "text", Value: *asked.text})
		}
		cut := "no"
		if table.Truncated {
			cut = "yes, at " + strconv.Itoa(asked.checked.Limit()) + " groups"
		}
		return core.Export(in, input.Format, "query", core.Exporting{
			What:   "a chart query's answer",
			About:  append(about, core.Stated{Label: "truncated", Value: cut}),
			Header: header,
			Held:   rows,
		})
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "get-query-catalog", Method: http.MethodGet, Path: "/v1/query/catalog",
		Summary: "List the query catalog",
		Description: "Every measure, breakdown and filter a chart query may name, with the values a " +
			"closed field takes, and the deployment's bounds on one query.",
		Tags: []string{"Analytics"},
	}, core.AnyPerson, ""), func(ctx context.Context, _ *struct{}) (*struct{ Body QueryCatalogBody }, error) {
		in := core.Of(ctx, in)
		if _, err := core.Reading(ctx); err != nil {
			return nil, err
		}
		lim, err := queryLimits(ctx, in)
		if err != nil {
			return nil, err
		}
		cat := query.Current()
		out := QueryCatalogBody{
			Measures: make([]QueryMeasureBody, 0, len(cat.Measures)),
			Fields:   make([]QueryFieldBody, 0, len(cat.Fields)),
			Limits:   QueryLimitsBody{Groups: lim.Groups, FilterValues: lim.FilterValues, Breakdowns: lim.Breakdowns},
		}
		for _, m := range cat.Measures {
			out.Measures = append(out.Measures, QueryMeasureBody{
				Name: m.Name, Label: m.Label, Description: m.Description, Breakdowns: m.Supports,
			})
		}
		for _, f := range cat.Fields {
			out.Fields = append(out.Fields, QueryFieldBody{
				Name: f.Name, Label: f.Label, Description: f.Description, Kind: core.QueryValue(f.Kind),
				Values: f.Values, Breakdown: f.Breakdown, Filter: f.Filter, NeedsProduct: f.NeedsProduct,
			})
		}
		return &struct{ Body QueryCatalogBody }{Body: out}, nil
	})
}

// queryCell is one value of an answer as a file writes it.
func queryCell(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case int64:
		return strconv.FormatInt(v, 10)
	}
	return ""
}
