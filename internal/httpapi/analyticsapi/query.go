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
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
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

// QueryEvery divides a time column into periods, as EVERY does in text.
type QueryEvery struct {
	Column string `json:"column" doc:"The time column divided, one of the table's: as_of or built_at on backlog, moved_at or built_at on moves, as_of on code_findings, moved_at on code_moves, opened_at on open_findings"`
	Unit   string `json:"unit" doc:"The period: day, week or month. A week is the seven days ending on the day it is dated by, the last one today. A month is a calendar month in UTC, dated by its last day; the current month runs to today and is dated today"`
	Since  string `json:"since,omitempty" doc:"The day the first period starts, as a date such as 2026-03-31, today or earlier. A day more than 729 days back is moved to 729 days back. Absent with last absent, the day the earliest finding in the selection opened, or by built_at the day of the earliest build"`
	Last   *int   `json:"last,omitempty" doc:"How many periods, the last ending today: up to 730 days, 104 weeks or 24 months. Months start on the first of the earliest, except where 24 months reach 731 days, when the first starts a day late. Sent instead of since"`
}

// QueryBody is a query a chart is drawn from.
type QueryBody struct {
	From     string           `json:"from,omitempty" doc:"The table read: open_findings, what is open now; backlog, what was open at each snapshot; moves, each move into or out of the backlog; code_findings, the code findings not fixed at each snapshot; or code_moves, each code finding opened or fixed. Absent, open_findings"`
	Every    *QueryEvery      `json:"every,omitempty" doc:"The periods a time column of the table is divided into, each answered as a value of that column. Required on backlog, moves, code_findings and code_moves; on open_findings, it divides opened_at alone"`
	Measures []string         `json:"measures,omitempty" doc:"The measures asked for, by catalog name, at least one. Each becomes a column after the breakdowns"`
	By       []string         `json:"by,omitempty" doc:"The breakdowns, by catalog name, in the order the columns take. None answers one row of totals"`
	Where    []QueryCondition `json:"where,omitempty" doc:"The filters, each on a different field. Every one must hold. A product you cannot read holds nothing, as one never declared"`
	Sort     *QuerySort       `json:"sort,omitempty" doc:"The order of the groups. Absent, the order of a breakdown that has one, such as release, and otherwise the first measure, most first"`
	Limit    *int             `json:"limit,omitempty" doc:"The most groups answered, from 1 to the deployment's cap. Absent, the cap"`
	Text     *string          `json:"text,omitempty" doc:"The query written as text, a subset of SQL over one table with an EVERY clause of its own, up to 4096 characters. Sent alone, in place of from, every, measures, by, where, sort and limit. Without a LIMIT, a query matching more groups than the deployment's cap is refused: add a LIMIT, or narrow it with WHERE"`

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
	Name string          `json:"name" doc:"The time column, breakdown or measure, by its catalog name"`
	Kind core.QueryValue `json:"kind" doc:"What the column's values are: text, true or false, a count, or a date"`
}

// QueryNotesBody is what an answer says about itself beside its rows.
type QueryNotesBody struct {
	Limit      *int              `json:"limit,omitempty" doc:"The most groups this answer could hold: the limit asked for, or the deployment's cap. Absent on an answer over time, which holds every period"`
	DayZero    string            `json:"day_0,omitempty" format:"date" doc:"Over time, the day the first period starts, as used"`
	Start      *int              `json:"start,omitempty" doc:"On a daily count of the backlog kept to dismissed false, the issues at components in the backlog at the start of day 0"`
	StartNoFix *int              `json:"start_no_fix,omitempty" doc:"On the same count, how many of those had no fix released"`
	Rate       *QueryRateBody    `json:"rate,omitempty" doc:"On the same count, the latest pace of moves out against moves in"`
	Toward     []QueryTowardBody `json:"toward,omitempty" doc:"On the same count, where that pace takes the backlog: the no-fix floor, then zero"`
	Chosen     []QueryChosenBody `json:"chosen,omitempty" doc:"The packages a component name or a purl prefix chose, with the ecosystem each is in, at most 20"`
	MoreChosen bool              `json:"more_chosen,omitempty" doc:"Whether the name or prefix chose more packages than chosen lists"`
	// AnalyzerChanges and NoLongerDetected are a code finding table's alone.
	AnalyzerChanges  []QueryAnalyzerChangeBody `json:"analyzer_changes,omitempty" doc:"On code_findings and code_moves, the runs applied in the periods that changed what the table compares, oldest first, one per day, product, series and change"`
	NoLongerDetected *int                      `json:"no_longer_detected,omitempty" doc:"On code_findings and code_moves, how many code findings in the selection a comparable run did not see, now. Absence closes nothing, so these are counted as not fixed; a return clears an absence, so the count has no history"`
}

// QueryRateBody is the latest pace of a daily backlog.
type QueryRateBody struct {
	Days       int     `json:"days" doc:"The latest days the pace is read over: 14, or every day where fewer are answered"`
	Done       int     `json:"done" doc:"Fixed and dismissed moves over those days"`
	Added      int     `json:"added" doc:"New and returned moves over those days"`
	PerDay     float64 `json:"per_day" doc:"Done less added, a day. Zero or below is a backlog not converging"`
	Converging bool    `json:"converging" doc:"Whether done outran added over those days"`
}

// QueryTowardBody is one target a backlog's pace is projected to.
type QueryTowardBody struct {
	Target    string `json:"target" doc:"What the projection aims at: no_fix_floor, today's issues at components with no fix released, or zero"`
	Count     int    `json:"count" doc:"The count the target stands for today"`
	ReachedOn string `json:"reached_on,omitempty" format:"date" doc:"The day the backlog reaches the target at that pace. Absent where it does not converge, where it is at the target already, or where it would take more than ten years"`
}

// QueryChosenBody is one package a name or a prefix chose.
type QueryChosenBody struct {
	Package   string `json:"package" doc:"The package identifier with version and qualifiers cut, or the name where the component has none"`
	Ecosystem string `json:"ecosystem,omitempty" doc:"The package identifier's type"`
	Name      string `json:"name" doc:"The component's name, folded for capitals"`
}

// QueryAnswerBody is a query's answer as a table.
type QueryAnswerBody struct {
	Query     QueryBody         `json:"query" doc:"The query answered, as members: what its text wrote where it was sent as text"`
	Columns   []QueryColumnBody `json:"columns" doc:"Over time, the time column first; then the breakdowns, then the measures, in the order each row holds them"`
	Rows      [][]any           `json:"rows" doc:"One row per group, or over time one per period and value of each breakdown, zeros included, each value in its column's kind"`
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
	One          bool            `json:"one,omitempty" doc:"Whether a filter on it names exactly one value"`
	Needs        string          `json:"needs,omitempty" doc:"The field a filter on it refines, which the query also filters on"`
	AndWorse     bool            `json:"and_worse,omitempty" doc:"Whether a filter on it keeps a band and every worse one, its values the bands from critical down to the least kept"`
}

// QueryTimeBody is one time column of a table.
type QueryTimeBody struct {
	Name        string         `json:"name" doc:"The name EVERY divides"`
	Label       string         `json:"label" doc:"The name a screen shows"`
	Description string         `json:"description" doc:"What moment it holds"`
	Kind        core.QueryTime `json:"kind" doc:"event: a period holds every row whose moment falls in it. snapshot: a period holds its last snapshot, so a week is not counted seven times"`
	Units       []string       `json:"units" doc:"The units it is divided by"`
	Lacks       []string       `json:"lacks" doc:"The fields of its table a query over it may neither break down by nor filter on"`
}

// QueryTableBody is one table of the catalog read over time.
type QueryTableBody struct {
	Name         string             `json:"name" doc:"The name a query reads FROM"`
	Label        string             `json:"label" doc:"The name a screen shows"`
	Summary      string             `json:"summary" doc:"One line saying what the table answers, as a screen shows it beside the label"`
	Description  string             `json:"description" doc:"What one row is"`
	Time         []QueryTimeBody    `json:"time" doc:"Its time columns, one of which EVERY divides"`
	Measures     []QueryMeasureBody `json:"measures" doc:"Its measures: COUNT(*) of its rows"`
	Fields       []QueryFieldBody   `json:"fields" doc:"Every column it breaks down by or filters on"`
	OneBreakdown bool               `json:"one_breakdown" doc:"Whether a query of it breaks down one way at most"`
	Windowed     bool               `json:"windowed" doc:"Whether EVERY over it names SINCE or LAST"`
}

// QueryLimitsBody is how large a query may be.
type QueryLimitsBody struct {
	Groups       int `json:"groups" doc:"The most groups one answer holds"`
	FilterValues int `json:"filter_values" doc:"The most values one filter names"`
	Breakdowns   int `json:"breakdowns" doc:"The most breakdowns one query asks for"`
}

// QueryUnitBody is one unit EVERY divides a time column into.
type QueryUnitBody struct {
	Name    string `json:"name" doc:"The unit EVERY names"`
	Label   string `json:"label" doc:"The name a screen shows a series by the unit by"`
	Periods string `json:"periods" doc:"The name a screen shows a count of the unit by"`
	Most    int    `json:"most" doc:"The most periods of the unit LAST takes"`
	Window  int    `json:"window" doc:"The periods of the unit a screen starts a chart on, as LAST names them"`
}

// QueryCatalogBody is every name a query may use.
type QueryCatalogBody struct {
	Label    string             `json:"label" doc:"The name a screen shows open_findings by"`
	Summary  string             `json:"summary" doc:"One line saying what open_findings answers, as a screen shows it beside the label"`
	OverTime string             `json:"over_time" doc:"The table read over time that counts what open_findings counts now, as each day or build date left it"`
	Measures []QueryMeasureBody `json:"measures" doc:"Every measure of open_findings, what is open now"`
	Fields   []QueryFieldBody   `json:"fields" doc:"Every field a query of open_findings breaks down by or filters on"`
	Time     []QueryTimeBody    `json:"time" doc:"The time columns of open_findings, one of which EVERY may divide"`
	Tables   []QueryTableBody   `json:"tables" doc:"Every table read over time, each with its own time columns, measures and fields"`
	Units    []QueryUnitBody    `json:"units" doc:"Every unit EVERY divides a time column into"`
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
		if b.From != "" || b.Every != nil || b.Measures != nil || b.By != nil || b.Where != nil || b.Sort != nil ||
			b.Limit != nil {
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
	tree := query.Tree{From: b.From, Measures: b.Measures, By: b.By, Limit: b.Limit}
	if b.Every != nil {
		tree.Every = &query.Every{Column: b.Every.Column, Unit: b.Every.Unit, Since: b.Every.Since, Last: b.Every.Last}
	}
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
	out := QueryBody{From: tree.From, Measures: tree.Measures, By: tree.By, Limit: tree.Limit}
	if e := tree.Every; e != nil {
		out.Every = &QueryEvery{Column: e.Column, Unit: e.Unit, Since: e.Since, Last: e.Last}
	}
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
	checked, err := query.Check(query.Shipped(), tree, lim)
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
// rather than answered cut. A query over time names a selection, resolved
// here after the asker was authorized: a product, branch or tag or variant
// nothing matches, and one in a product the asker cannot read, answer no rows
// alike, so a query is no directory.
func (a *queryAsked) answer(ctx context.Context, in core.Deps) (query.Table, error) {
	store := query.NewStore(in.DB.DB)
	narrowing, every := a.checked.Every()
	if !every {
		table, err := store.Run(ctx, a.subject, a.checked)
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
	if series, method, ok := a.checked.CodeFindingsAsked(); ok {
		return a.codeFindings(ctx, in, narrowing, series, method)
	}
	scope, err := core.Scoped(ctx, in, a.subject, core.ScopeQuery{
		Product: narrowing.Product, BranchOrTag: narrowing.BranchOrTag, Variant: narrowing.Variant,
	})
	if err != nil {
		var status huma.StatusError
		if errors.As(err, &status) && status.GetStatus() == http.StatusNotFound {
			return query.Nothing(a.checked), nil
		}
		return query.Table{}, err
	}
	beneath, err := core.Subtree{
		Beneath: narrowing.Beneath, BeneathVersion: narrowing.BeneathVersion,
		BeneathEcosystem: narrowing.BeneathEcosystem, BeneathNamespace: narrowing.BeneathNamespace,
		BeneathPurl: narrowing.BeneathPurl,
	}.Starts(ctx, in, scope)
	if err != nil {
		return query.Table{}, err
	}
	table, err := store.RunEvery(ctx, a.subject, a.checked, scope,
		finding.Within{Component: narrowing.Component, Purl: narrowing.Purl, Beneath: beneath})
	if err != nil {
		return query.Table{}, core.Refused(in.Log(), err, "the query could not be answered")
	}
	return table, nil
}

// notesBody is what an answer says about itself, as the API sends it.
func notesBody(q query.Checked, notes query.Notes) QueryNotesBody {
	var out QueryNotesBody
	if !q.OverTime() {
		limit := q.Limit()
		out.Limit = &limit
	}
	if notes.DayZero != nil {
		out.DayZero = notes.DayZero.UTC().Format(time.DateOnly)
	}
	out.Start, out.StartNoFix = notes.Start, notes.StartNoFix
	if r := notes.Rate; r != nil {
		out.Rate = &QueryRateBody{Days: r.Days, Done: r.Done, Added: r.Added, PerDay: r.PerDay, Converging: r.Converging}
	}
	for _, t := range notes.Toward {
		each := QueryTowardBody{Target: t.Target, Count: t.Count}
		if t.ReachedOn != nil {
			each.ReachedOn = t.ReachedOn.UTC().Format(time.DateOnly)
		}
		out.Toward = append(out.Toward, each)
	}
	for _, c := range notes.Chosen {
		out.Chosen = append(out.Chosen, QueryChosenBody{Package: c.Package, Ecosystem: c.Ecosystem, Name: c.Name})
	}
	out.MoreChosen = notes.MoreChosen
	if notes.NoLongerDetected != nil {
		out.NoLongerDetected = notes.NoLongerDetected
		out.AnalyzerChanges = analyzerChangesBody(notes.AnalyzerChanges)
	}
	return out
}

// notesStated is what a file of an answer over time states beside its
// query: the day 0 used and how it was chosen, what was in the backlog then,
// and where the pace takes it.
func notesStated(body QueryBody, notes query.Notes) []core.Stated {
	var out []core.Stated
	if notes.DayZero != nil {
		used := notes.DayZero.UTC().Format(time.DateOnly)
		day0 := used
		asked, last := "", false
		if body.Every != nil {
			asked, last = body.Every.Since, body.Every.Last != nil
		}
		switch {
		case last:
		case asked == "":
			day0 = used + ", the day the earliest finding opened"
		case asked != used:
			day0 = used + ", moved from " + asked
		}
		out = append(out, core.Stated{Label: "day 0", Value: day0})
	}
	if notes.Start != nil {
		out = append(out, core.Stated{Label: "in the backlog at day 0's start", Value: strconv.Itoa(*notes.Start)})
	}
	if notes.StartNoFix != nil {
		out = append(out, core.Stated{Label: "no fix released at day 0's start", Value: strconv.Itoa(*notes.StartNoFix)})
	}
	if notes.Rate != nil {
		for _, t := range notes.Toward {
			out = append(out, projectionToward(t, notes.Rate.Converging, notes.LeftNow))
		}
	}
	if len(notes.Chosen) > 0 {
		packages := make([]string, 0, len(notes.Chosen))
		for _, c := range notes.Chosen {
			packages = append(packages, c.Package)
		}
		chosen := strings.Join(packages, " ")
		if notes.MoreChosen {
			chosen += " and more"
		}
		out = append(out, core.Stated{Label: "packages chosen", Value: chosen})
	}
	return append(out, codeNotesStated(notes)...)
}

// projectionToward is one target's line in a file: what it stands for, and
// where the pace takes the backlog from what is in it today.
func projectionToward(t query.Toward, converging bool, left int) core.Stated {
	label := "projection to zero"
	if t.Target == query.TargetNoFixFloor {
		label = "projection to the no-fix floor"
	}
	value := strconv.Itoa(t.Count)
	switch {
	case left <= t.Count:
		value += ", reached"
	case t.ReachedOn != nil:
		value += ", reached on " + t.ReachedOn.UTC().Format(time.DateOnly)
	case converging:
		value += ", more than ten years away"
	default:
		value += ", not converging"
	}
	return core.Stated{Label: label, Value: value}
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
			"`from` names the table read: `open_findings`, what is open now, where absent; `backlog`, " +
			"each issue at a component in the backlog at a snapshot, a dismissed one included and marked " +
			"`dismissed`; `moves`, each move into or out of the backlog; `code_findings`, each code " +
			"finding not fixed at a snapshot; or `code_moves`, each code finding opened or fixed. These four are read only with `every`, which divides a time " +
			"column into days, weeks or calendar months and answers a row for each period, and each value of a breakdown " +
			"in it, zeros included: the time column first, then the breakdowns, then the measure. A period " +
			"of a snapshot column is its last snapshot: by `as_of`, the backlog at midnight UTC; by " +
			"`built_at`, the backlog of the newest build by build date in it. A period of `moves` is every " +
			"move in it. On `open_findings`, `every` divides `opened_at`: an issue at a component, by its " +
			"identifying name, is in the period its earliest open finding opened in, with every later " +
			"finding of it, and in none where that is before the first period.\n\n" +
			"`code_findings` and `code_moves` are read by a reader of security testing material, with " +
			"`since` or `last`: in the product named, where anybody else reading that product is refused " +
			"with 403, or with no product named, in every product whose security testing material you read. " +
			"Their `notes` carry the analyzer changes in the periods and how many code findings are no " +
			"longer detected now. A breakdown by `release` counts each " +
			"tag of one product, in the order the tags went out. Each filter " +
			"names one product, branch or tag, variant or component, and one you may not read contributes " +
			"no rows. `notes` carries what is not a row: the day the first period starts, and on a daily " +
			"count of the backlog kept to `dismissed` false, what was in it then, the latest pace and the " +
			"day it reaches the no-fix floor and zero.\n\n" +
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
			"of SQL over one table, and every SQL keyword in it does what it does in SQL. `EVERY` is this " +
			"product's own: `SELECT as_of, COUNT(*) FROM backlog EVERY as_of DAY LAST 30 DAYS`. " +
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
			Query:   asked.tree,
			Columns: make([]QueryColumnBody, 0, len(table.Columns)), Rows: table.Rows,
			Truncated: table.Truncated, Notes: notesBody(asked.checked, table.Notes),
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
			What: "a chart query's answer",
			About: append(append(about, core.Stated{Label: "truncated", Value: cut}),
				notesStated(asked.tree, table.Notes)...),
			Header: header,
			Held:   rows,
		})
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "get-query-catalog", Method: http.MethodGet, Path: "/v1/query/catalog",
		Summary: "List the query catalog",
		Description: "Every measure, breakdown and filter a chart query may name, with the values a " +
			"closed field takes, every table read over time with its own time columns, measures and fields, " +
			"and the deployment's bounds on one query.",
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
		cat := query.Shipped()
		out := QueryCatalogBody{
			Label: cat.Label, Summary: cat.Summary, OverTime: cat.OverTime, Measures: measuresBody(cat.Measures), Fields: fieldsBody(cat.Fields),
			Time: timesBody(cat.Time), Tables: make([]QueryTableBody, 0, len(cat.Tables)),
			Limits: QueryLimitsBody{Groups: lim.Groups, FilterValues: lim.FilterValues, Breakdowns: lim.Breakdowns},
		}
		for _, unit := range query.Units() {
			out.Units = append(out.Units, QueryUnitBody{
				Name: unit.Name, Label: unit.Label, Periods: unit.Periods, Most: unit.Most, Window: unit.Window,
			})
		}
		for i := range cat.Tables {
			table := &cat.Tables[i]
			out.Tables = append(out.Tables, QueryTableBody{
				Name: table.Name, Label: table.Label, Summary: table.Summary, Description: table.Description,
				Measures: measuresBody(table.Measures), Fields: fieldsBody(table.Fields), Time: timesBody(table.Time),
				OneBreakdown: table.OneBreakdown(), Windowed: table.Windowed(),
			})
		}
		return &struct{ Body QueryCatalogBody }{Body: out}, nil
	})
}

// timesBody is time columns as the catalog lists them.
func timesBody(columns []query.TimeColumn) []QueryTimeBody {
	out := make([]QueryTimeBody, 0, len(columns))
	for _, c := range columns {
		out = append(out, QueryTimeBody{
			Name: c.Name, Label: c.Label, Description: c.Description, Kind: core.QueryTime(c.Kind), Units: c.Units,
			Lacks: c.Lacks(),
		})
	}
	return out
}

// measuresBody is measures as the catalog lists them.
func measuresBody(measures []query.Measure) []QueryMeasureBody {
	out := make([]QueryMeasureBody, 0, len(measures))
	for _, m := range measures {
		supports := m.Supports
		if supports == nil {
			supports = []string{}
		}
		out = append(out, QueryMeasureBody{Name: m.Name, Label: m.Label, Description: m.Description, Breakdowns: supports})
	}
	return out
}

// fieldsBody is fields as the catalog lists them.
func fieldsBody(fields []query.Field) []QueryFieldBody {
	out := make([]QueryFieldBody, 0, len(fields))
	for _, f := range fields {
		out = append(out, QueryFieldBody{
			Name: f.Name, Label: f.Label, Description: f.Description, Kind: core.QueryValue(f.Kind),
			Values: f.Values, Breakdown: f.Breakdown, Filter: f.Filter, NeedsProduct: f.NeedsProduct,
			One: f.One, Needs: f.Needs, AndWorse: f.AndWorse,
		})
	}
	return out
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
