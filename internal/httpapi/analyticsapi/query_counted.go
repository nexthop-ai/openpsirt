// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/nexthop-ai/openpsirt/internal/analysis"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/query"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// CountedQuery is a count of a chart query's answer, named in a link: the
// query, the count's column, its period or range of periods, and the values
// of the breakdowns its series names.
type CountedQuery struct {
	Query   string   `query:"query" example:"{\"from\":\"moves\",\"measures\":[\"moves\"],\"by\":[\"move\"],\"every\":{\"column\":\"moved_at\",\"unit\":\"day\",\"last\":30}}" doc:"The query, as the JSON a query takes, URL-encoded. Send this or text"`
	Text    string   `query:"text" example:"SELECT moved_at, move, COUNT(*) FROM moves EVERY moved_at DAY LAST 30 DAYS GROUP BY move" doc:"The query written as text, URL-encoded. Send this or query"`
	Count   string   `query:"count" maxLength:"64" doc:"The count's column, by its name: its as, or its measure's name. Absent, the first count"`
	From    string   `query:"from" format:"date" doc:"Over time, the period the count sits in, by the date the answer writes it, as 2026-03-31. Required over time, refused otherwise"`
	Through string   `query:"through" format:"date" doc:"Over time, the last period of a range starting at from, both included, by the date the answer writes it. On moves, code_moves and open_findings by opened_at alone; absent, from alone"`
	Value   []string `query:"value,explode" maxItems:"8" maxLength:"512" doc:"A breakdown's value the count sits at, as field:value, such as move:fixed or fix_released:false, the value as a row of the answer writes it. One a breakdown at most. A breakdown named in none is every value, as a series summed over it"`
	Change  bool     `query:"change" doc:"List what changed from from through through rather than one count: on moves and code_moves every move of those periods in both directions, count left out; on backlog the issues at components that joined or left the count between from's snapshot and through's"`
}

// CountedListing is how the rows behind a count are narrowed and grouped.
type CountedListing struct {
	Narrow  []string `query:"narrow,explode" maxItems:"6" maxLength:"512" doc:"On moves and backlog, keep only the rows at one value of a summary's field, as field:key, such as component:linux-image or run:12: move, day, severity, component, build or run, with the key the summary gives. One a field at most"`
	Grouped bool     `query:"grouped" doc:"On moves and backlog, also answer the rows grouped by component: the components holding most, each with its first rows"`
}

// narrowed is the narrowing a listing names, read as field:key.
func (l CountedListing) narrowed() (map[string]string, error) {
	out := map[string]string{}
	for _, each := range l.Narrow {
		field, key, ok := strings.Cut(each, ":")
		if !ok || field == "" {
			return nil, huma.Error422UnprocessableEntity("narrow is field:key, such as component:linux-image")
		}
		if _, twice := out[field]; twice {
			return nil, huma.Error422UnprocessableEntity("narrow names " + field + " twice: send one key of it")
		}
		out[field] = key
	}
	return out, nil
}

// cell is the count a link names, its values read as field:value.
func (c CountedQuery) cell() (query.Cell, error) {
	out := query.Cell{Measure: c.Count, From: c.From, Through: c.Through, Values: map[string]string{},
		Change: c.Change}
	for _, each := range c.Value {
		field, value, ok := strings.Cut(each, ":")
		if !ok || field == "" {
			return out, huma.Error422UnprocessableEntity("value is field:value, such as move:fixed")
		}
		if _, twice := out.Values[field]; twice {
			return out, huma.Error422UnprocessableEntity("value names " + field + " twice: send one value of it")
		}
		out.Values[field] = value
	}
	return out, nil
}

// CountedRowBody is one row behind a count.
type CountedRowBody struct {
	Day           string               `json:"day,omitempty" format:"date" doc:"On moves the day it moved, on backlog the snapshot's day, and on open_findings by opened_at the day its earliest open finding opened"`
	Move          string               `json:"move,omitempty" doc:"On moves, the move, as the catalog's move field names it"`
	Severity      string               `json:"severity,omitempty" doc:"The severity band it was counted at. Absent on a code finding table"`
	FixReleased   *bool                `json:"fix_released,omitempty" doc:"On backlog, whether an open finding of it held a fixed version at the snapshot"`
	Dismissed     *bool                `json:"dismissed,omitempty" doc:"On backlog, whether a dismissal in force answered every open finding of it at the snapshot"`
	Issue         string               `json:"issue" doc:"The issue's identifier; on a code finding table, the rule's"`
	Component     string               `json:"component" doc:"The component's name, or on open_findings by release or opened_at its identifying name"`
	Version       string               `json:"version,omitempty" doc:"The component's version"`
	Purl          string               `json:"purl,omitempty" doc:"The component's package identifier"`
	Product       string               `json:"product,omitempty" doc:"The product of the finding the row names. Absent where none is read"`
	BranchOrTag   string               `json:"branch_or_tag,omitempty" doc:"The branch or tag of that finding"`
	Variant       string               `json:"variant,omitempty" doc:"The variant of that finding"`
	Finding       *int64               `json:"finding,omitempty" doc:"One finding of the row, by its identifier: on moves, one the move was read from"`
	OpenedRun     *int64               `json:"opened_run,omitempty" doc:"The run that opened that finding, absent for one a person recorded"`
	OpenedUpload  *int64               `json:"opened_upload,omitempty" doc:"The upload the opening run was the first run of its build to read"`
	OpenedRescan  bool                 `json:"opened_rescan,omitempty" doc:"Whether the opening run read an upload an earlier run of its build had read. Neither this nor opened_upload is present for a run that recorded nothing of what it read"`
	ClosedRun     *int64               `json:"closed_run,omitempty" doc:"The run that closed that finding, absent while it is open or where a person closed it"`
	ClosedUpload  *int64               `json:"closed_upload,omitempty" doc:"The upload the closing run was the first run of its build to read"`
	ClosedRescan  bool                 `json:"closed_rescan,omitempty" doc:"Whether the closing run read an upload an earlier run of its build had read"`
	ClosedBecause string               `json:"closed_because,omitempty" doc:"Why that finding closed, as the findings list's closure reasons name it"`
	Decision      *CountedDecisionBody `json:"decision,omitempty" doc:"On moves, the dismissal that started or stopped answering it that day"`
	Occurrences   int64                `json:"occurrences,omitempty" doc:"On open_findings, how many open findings it holds"`
	Occurrence    string               `json:"occurrence,omitempty" doc:"On a code finding table, the code finding's occurrence, which addresses its evidence on a build"`
	Path          string               `json:"path,omitempty" doc:"On a code finding table, the file the code finding is in"`
	Line          *int                 `json:"line,omitempty" doc:"On a code finding table, the line it starts at, where the analyzer said"`
	Tier          string               `json:"tier,omitempty" doc:"On a code finding table, the tier of the rule's weaknesses as rated now"`
	Series        string               `json:"series,omitempty" doc:"On code_findings and code_moves, the analyzer series that reported it"`
	Method        string               `json:"method,omitempty" doc:"On code_findings and code_moves, the testing method that reported it"`
	Release       string               `json:"release,omitempty" doc:"On code_releases, the release counting it"`
	States        []string             `json:"states,omitempty" doc:"On code_releases, every state it stands in on a build of the release"`
}

// CountedDecisionBody is a dismissal a row names.
type CountedDecisionBody struct {
	ID      int64  `json:"id" doc:"The decision's identifier"`
	Outcome string `json:"outcome" doc:"Its outcome"`
}

// CountedMovedBody is how many rows of a change moved one way.
type CountedMovedBody struct {
	Move  string `json:"move" doc:"The move, as the catalog's move field names it; on a change of backlog, joined or left"`
	Out   bool   `json:"out" doc:"Whether it takes an issue at a component off the count: fixed, dismissed, left_not_done or left"`
	Mark  bool   `json:"mark" doc:"Whether the burndown marks it rather than counting it as work: baseline, returned_after_gap and left_not_done"`
	Count int    `json:"count" doc:"How many rows moved so"`
}

// CountedSummaryBody is how the rows spread over one field.
type CountedSummaryBody struct {
	Field   string                    `json:"field" doc:"The field: move, day, severity, component, build or run"`
	Entries []CountedSummaryEntryBody `json:"entries" doc:"The values holding the most rows, most first, fifty at most"`
	Values  int                       `json:"values" doc:"How many values the rows hold"`
}

// CountedSummaryEntryBody is one value of a summary's field.
type CountedSummaryEntryBody struct {
	Key   string `json:"key" doc:"The value as narrow takes it: a component's identifying name, a build's or run's identifier, none for no run"`
	Label string `json:"label" doc:"The value in words: a component's name, a build as product, branch or tag and variant, a run as the upload it read"`
	Rows  int    `json:"rows" doc:"How many rows hold it"`
}

// CountedGroupBody is the rows of one component.
type CountedGroupBody struct {
	Key   string           `json:"key" doc:"The component's identifying name, as narrow takes it"`
	Label string           `json:"label" doc:"The component's name"`
	Rows  int              `json:"rows" doc:"How many rows it holds"`
	First []CountedRowBody `json:"first" doc:"Its first rows, in the list's order; narrow to the component for the rest"`
}

// CountedBody is the rows behind a count.
type CountedBody struct {
	Query     QueryBody            `json:"query" doc:"The query whose count was opened, as members: what its text wrote where it was sent as text"`
	Table     string               `json:"table" doc:"The table the count was read from: open_findings, backlog, moves, code_findings, code_moves or code_releases"`
	Count     int64                `json:"count" doc:"The count, worked out from the rows: the number the chart draws for this cell"`
	Total     int                  `json:"total" doc:"How many rows the list holds: the count, but for a count of distinct issues or components, whose rows are issues at components"`
	Limit     int                  `json:"limit" doc:"The page size asked"`
	Offset    int                  `json:"offset" doc:"The rows skipped"`
	Rows      []CountedRowBody     `json:"rows" doc:"A page of the rows: on moves and backlog by day, move, severity worst first, then issue; on a code finding table by day or release, move, tier, then occurrence; on open_findings by issue, product, component, then where it sits"`
	Moved     []CountedMovedBody   `json:"moved,omitempty" doc:"On a change, how many rows each move holds; the line the moves explain moved by those in less those out"`
	Between   []string             `json:"between,omitempty" doc:"On a change of backlog, the two snapshots compared, by the dates the answer writes them"`
	Summaries []CountedSummaryBody `json:"summaries,omitempty" doc:"On moves and backlog, how the rows narrowed spread over each field"`
	Groups    []CountedGroupBody   `json:"groups,omitempty" doc:"On moves and backlog with grouped, the rows narrowed by component: thirty components at most, each with its first five rows"`
}

// countedRead is a count opened: the query read, and the rows behind it. A
// count of a code finding table keeps its resolved scope in the query read,
// for the rows to be named in.
func countedRead(ctx context.Context, in core.Deps, link CountedQuery, listing query.Listing) (*queryAsked,
	query.Counted, error) {
	body, err := linked(link.Query, link.Text)
	if err != nil {
		return nil, query.Counted{}, err
	}
	cell, err := link.cell()
	if err != nil {
		return nil, query.Counted{}, err
	}
	asked, err := body.read(ctx, in)
	if err != nil {
		return nil, query.Counted{}, err
	}
	_, _, codeTrend := asked.checked.CodeFindingsAsked()
	_, _, _, codeReleases := asked.checked.Releases()
	if (codeTrend || codeReleases) && len(listing.Narrow) > 0 {
		return nil, query.Counted{}, huma.Error422UnprocessableEntity(
			"a list of code findings is not narrowed: leave narrow out")
	}
	if n, series, method, ok := asked.checked.Releases(); ok {
		return countedCode(ctx, in, asked, cell, n, series, method, listing.Limit, listing.Offset)
	}
	var scope finding.Scope
	var within finding.Within
	narrowing, every := asked.checked.Every()
	if series, method, code := asked.checked.CodeFindingsAsked(); code {
		return countedCode(ctx, in, asked, cell, narrowing, series, method, listing.Limit, listing.Offset)
	}
	if every {
		var found bool
		if scope, within, found, err = selected(ctx, in, asked.subject, narrowing); err != nil {
			return nil, query.Counted{}, err
		}
		if !found {
			counted, err := query.NothingCounted(asked.checked, cell)
			if err != nil {
				return nil, query.Counted{}, countRefused(in, err)
			}
			return asked, counted, nil
		}
	}
	counted, err := query.NewStore(in.DB.DB).RunCounted(ctx, asked.subject, asked.checked, scope, within, cell,
		listing)
	if err != nil {
		return nil, query.Counted{}, countRefused(in, err)
	}
	return asked, counted, nil
}

// countedCode is a count of a code finding table opened: its selection
// resolved and its security testing material checked as the answer's is, so
// a product named whose material the asker does not read is refused with 403.
func countedCode(ctx context.Context, in core.Deps, asked *queryAsked, cell query.Cell, n query.Narrowing,
	series, method string, limit, offset int) (*queryAsked, query.Counted, error) {
	scope, found, err := asked.codeScope(ctx, in, n, series, method)
	if err != nil {
		return nil, query.Counted{}, err
	}
	if !found {
		counted, err := query.NothingCounted(asked.checked, cell)
		if err != nil {
			return nil, query.Counted{}, countRefused(in, err)
		}
		return asked, counted, nil
	}
	asked.counting = &scope
	counted, err := query.NewStore(in.DB.DB).RunCountedCode(ctx, asked.subject, asked.checked, scope, cell,
		limit, offset)
	if err != nil {
		return nil, query.Counted{}, countRefused(in, err)
	}
	return asked, counted, nil
}

// countRefused is a count that could not be opened as the API answers it: a
// refusal saying what to send instead with 422, anything else as Refused.
func countRefused(in core.Deps, err error) error {
	if refusal.In(err) {
		return huma.Error422UnprocessableEntity(err.Error())
	}
	return core.Refused(in.Log(), err, "the count could not be opened")
}

// countedRows names the rows read, as the API sends them. Each is named
// through what the asker may read.
func countedRows(ctx context.Context, in core.Deps, asked *queryAsked, rows []query.CountedRow) ([]CountedRowBody,
	error) {
	if asked.counting != nil {
		return countedCodeRows(ctx, in, asked, rows)
	}
	moments := make([]finding.BurnMoment, len(rows))
	decisions := make([]int64, len(rows))
	for i, r := range rows {
		moments[i], decisions[i] = r.Moment, r.Decision
	}
	named, err := finding.NewStore(in.DB.DB).NameMoments(ctx, asked.subject, moments, decisions)
	if err != nil {
		return nil, core.WentWrong(in.Log(), "the rows behind the count could not be named", err)
	}
	out := make([]CountedRowBody, 0, len(rows))
	for i, r := range rows {
		n := named[i]
		each := CountedRowBody{
			Day: r.Day, Move: r.Move, Severity: r.Band, FixReleased: r.FixReleased, Dismissed: r.Dismissed,
			Issue: n.Issue, Component: n.Component, Version: n.Version, Purl: n.Purl,
			Product: n.Product, BranchOrTag: n.BranchOrTag, Variant: n.Variant,
			OpenedRun: n.OpenedRun, OpenedUpload: n.OpenedRead.Upload, OpenedRescan: n.OpenedRead.Rescan,
			Occurrences: r.Occurrences,
		}
		// A move out names how it left; a move in, and an issue still open,
		// left by nothing yet.
		if query.MovedOut(r.Move) {
			each.ClosedRun, each.ClosedBecause = n.ClosedRun, r.Moment.ClosedBecause
			each.ClosedUpload, each.ClosedRescan = n.ClosedRead.Upload, n.ClosedRead.Rescan
		}
		if n.FindingID != 0 {
			id := n.FindingID
			each.Finding = &id
		}
		if r.Decision != 0 && n.Decision != "" {
			each.Decision = &CountedDecisionBody{ID: r.Decision, Outcome: n.Decision}
		}
		out = append(out, each)
	}
	return out, nil
}

// countedCodeRows names the rows behind a count of a code finding table, each
// by the finding it was read by, through what the asker reads.
func countedCodeRows(ctx context.Context, in core.Deps, asked *queryAsked, rows []query.CountedRow) (
	[]CountedRowBody, error) {
	ids := make([]int64, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.Code.Finding)
	}
	named, err := analysis.NameCodeFindings(ctx, in.DB.DB, asked.subject, *asked.counting, ids)
	if err != nil {
		return nil, core.Refused(in.Log(), err, "the rows behind the count could not be named")
	}
	out := make([]CountedRowBody, 0, len(rows))
	for _, r := range rows {
		n := named[r.Code.Finding]
		each := CountedRowBody{
			Day: r.Day, Move: r.Move, Issue: n.Rule, Component: n.Component, Version: n.Version,
			Product: n.Product, BranchOrTag: n.BranchOrTag, Variant: n.Variant,
			Occurrence: r.Code.Occurrence, Path: n.Path, Line: n.Line, Tier: r.Code.Tier, Series: r.Code.Series,
			Method: r.Code.Method, Release: r.Code.Release, States: r.Code.States,
		}
		if n.ID != 0 {
			id := n.ID
			each.Finding = &id
		}
		out = append(out, each)
	}
	return out, nil
}

// countedExplained puts on a list's body what it changed, its summaries and
// its groups, each group's rows named as the page's are.
func countedExplained(ctx context.Context, in core.Deps, asked *queryAsked, counted query.Counted,
	body *CountedBody) error {
	for _, m := range counted.Moved {
		body.Moved = append(body.Moved, CountedMovedBody{Move: m.Move, Out: m.Out, Mark: m.Mark, Count: m.Count})
	}
	if counted.Between[0] != "" {
		body.Between = counted.Between[:]
	}
	for _, summary := range counted.Summaries {
		one := CountedSummaryBody{Field: summary.Field, Values: summary.Values,
			Entries: make([]CountedSummaryEntryBody, 0, len(summary.Entries))}
		for _, e := range summary.Entries {
			one.Entries = append(one.Entries, CountedSummaryEntryBody{Key: e.Key, Label: e.Label, Rows: e.Rows})
		}
		body.Summaries = append(body.Summaries, one)
	}
	// The groups' rows are named in one read, as a page's are.
	var first []query.CountedRow
	for _, g := range counted.Groups {
		first = append(first, g.First...)
	}
	named, err := countedRows(ctx, in, asked, first)
	if err != nil {
		return err
	}
	for _, g := range counted.Groups {
		body.Groups = append(body.Groups, CountedGroupBody{Key: g.Key, Label: g.Label, Rows: g.Rows,
			First: named[:len(g.First)]})
		named = named[len(g.First):]
	}
	return nil
}

// countedPage is how many rows a file names in one read.
const countedPage = 500

// registerCounted opens a count of a chart query as the list of what it
// counted, and as a file.
func registerCounted(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "list-query-counted", Method: http.MethodGet, Path: "/v1/query/counted",
		Summary: "List what a chart query's count counted",
		Description: "The rows behind one count of a chart query's answer, so the count a chart draws can be " +
			"opened as the list of what it counted. The link names the query as `GET /v1/query.{format}` takes " +
			"it, the count's column in `count`, its period in `from` over time, and the value of each breakdown its " +
			"series sits at in `value`.\n\n" +
			"On `moves`, a row a move: the issue at a component, the day it moved, the finding it was read from, " +
			"the runs that opened and closed that finding with the upload each read, why it closed, and the dismissal that " +
			"answered it. `through` opens the moves of every period from `from` through it, as a dragged range. " +
			"On `backlog`, a row an issue at a component at the period's snapshot, once however many builds hold " +
			"it. On `open_findings`, a row an issue at a component in a product, with its open findings counted.\n\n" +
			"The list is read the way the answer is, under the same filters, exclusions and count conditions, so " +
			"`count` is the number the chart draws for the cell. On `backlog` and `moves` the rows are the " +
			"burndown's own, told by the walk that counts. `total` is the rows: the count, but for a count of " +
			"distinct issues or components on `open_findings`.\n\n" +
			"By `built_at`, a move is the difference between a period's snapshot and the one before, read by " +
			"the trend by build date's own pass. On `code_findings`, a row a code finding not fixed at the " +
			"period's snapshot; on `code_moves`, one opened or fixed in the period; on `code_releases`, one a " +
			"release counts, with every state it stands in there. A code finding table is read only by a reader " +
			"of security testing material, and a product named whose material you do not read is refused with " +
			"403.\n\n" +
			"`change` lists what moved a line over a dragged range rather than one count. On `moves` it is every " +
			"move of the periods from `from` through `through`, in both directions, so the moves in less the moves " +
			"out, marks included, are what the backlog line drawn beside them moved by from the period before " +
			"`from` to `through`. `moved` holds each move's count. On `backlog` it is the issues at components " +
			"held by one of the two snapshots and not the other, as `joined` and `left`, and `between` names the " +
			"two. `count` is left out of a change on `moves`.\n\n" +
			"On `moves` and `backlog`, `summaries` spread every row of the list over its move, day, severity, " +
			"component, build and run, most first, before any page is cut. `narrow` keeps the rows at one key of " +
			"a summary; `count` and `moved` stay the whole list's, and `total`, `summaries` and `groups` are the " +
			"narrowed rows'. " +
			"`grouped` adds the rows grouped by component, each with its first rows.\n\n" +
			"A range on `backlog` or `code_findings` without `change`, whose counts are snapshots, a value of a " +
			"field the query does not break down by, a period on a count of what is open now, `change` on " +
			"a table other than `backlog`, `moves` and `code_moves`, `change` on `backlog` without a later " +
			"`through`, and `narrow` on a table without summaries, are refused " +
			"with 422.\n\n" +
			"Read with your own visibility, so two people opening one count may get different lists.",
		Tags: []string{"Analytics"},
	}, core.AnyPerson, "Lists only what you may see."), func(ctx context.Context, input *struct {
		CountedQuery
		CountedListing
		core.Paging
	}) (*struct{ Body CountedBody }, error) {
		in := core.Of(ctx, in)
		narrow, err := input.narrowed()
		if err != nil {
			return nil, err
		}
		asked, counted, err := countedRead(ctx, in, input.CountedQuery, query.Listing{
			Limit: input.Limit, Offset: input.Offset, Narrow: narrow, Summarize: true,
			Grouped: input.Grouped,
		})
		if err != nil {
			return nil, err
		}
		rows, err := countedRows(ctx, in, asked, counted.Rows)
		if err != nil {
			return nil, err
		}
		body := CountedBody{
			Query: asked.tree, Table: counted.Table, Count: counted.Count, Total: counted.Total,
			Limit: input.Limit, Offset: input.Offset, Rows: rows,
		}
		if err := countedExplained(ctx, in, asked, counted, &body); err != nil {
			return nil, err
		}
		return &struct{ Body CountedBody }{Body: body}, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "export-query-counted", Method: http.MethodGet, Path: "/v1/query/counted.{format}",
		Summary: "Export what a chart query's count counted",
		Description: "Every row behind one count of a chart query's answer, as a file: the list " +
			"`GET /v1/query/counted` pages, read the same way, `change` included. A plain link fetches it. The file states " +
			"the query, the count, its period and values, and how many rows it holds.\n\n" +
			"Read with your own visibility, so two people opening one count may get different files.",
		Tags: []string{"Analytics"},
	}, core.AnyPerson, "Exports only what you may see."), func(ctx context.Context, input *struct {
		Format string `path:"format" enum:"csv,json"`
		CountedQuery
	}) (*huma.StreamResponse, error) {
		in := core.Of(ctx, in)
		asked, counted, err := countedRead(ctx, in, input.CountedQuery, query.Listing{})
		if err != nil {
			return nil, err
		}
		header := []string{"day", "move", "severity", "fix_released", "dismissed", "issue", "component", "version",
			"purl", "product", core.BranchOrTagColumn, "variant", "finding", "opened_run",
			"opened_upload", "closed_run", "closed_upload", "closed_because", "decision", "decision_outcome", "occurrences",
			"occurrence", "path", "line", "tier", "series", "method", "release", "states"}
		held := make([][]string, 0, len(counted.Rows))
		for start := 0; start < len(counted.Rows); start += countedPage {
			rows, err := countedRows(ctx, in, asked, counted.Rows[start:min(start+countedPage, len(counted.Rows))])
			if err != nil {
				return nil, err
			}
			for _, r := range rows {
				decision, outcome := "", ""
				if r.Decision != nil {
					decision, outcome = strconv.FormatInt(r.Decision.ID, 10), r.Decision.Outcome
				}
				occurrences := ""
				if counted.Table == query.OpenFindings {
					occurrences = strconv.FormatInt(r.Occurrences, 10)
				}
				held = append(held, []string{r.Day, r.Move, r.Severity, said(r.FixReleased), said(r.Dismissed),
					r.Issue, r.Component, r.Version, r.Purl, r.Product, r.BranchOrTag, r.Variant, number(r.Finding),
					number(r.OpenedRun), read(r.OpenedUpload, r.OpenedRescan), number(r.ClosedRun),
					read(r.ClosedUpload, r.ClosedRescan),
					r.ClosedBecause, decision, outcome, occurrences, r.Occurrence, r.Path, line(r.Line), r.Tier,
					r.Series, r.Method, r.Release, strings.Join(r.States, " ")})
			}
		}
		stated, err := json.Marshal(asked.tree)
		if err != nil {
			return nil, core.WentWrong(in.Log(), "the query could not be stated", err)
		}
		about := []core.Stated{{Label: "query", Value: string(stated)}}
		if asked.text != nil {
			about = append(about, core.Stated{Label: "text", Value: *asked.text})
		}
		if input.Count != "" {
			about = append(about, core.Stated{Label: "count", Value: input.Count})
		}
		if input.From != "" {
			period := input.From
			if input.Through != "" && input.Through != input.From {
				period += " through " + input.Through
			}
			about = append(about, core.Stated{Label: "period", Value: period})
		}
		if len(input.Value) > 0 {
			about = append(about, core.Stated{Label: "values", Value: strings.Join(input.Value, " ")})
		}
		// A change lists every move both ways, and counts them, where the same
		// range without it lists the count's rows.
		if input.Change {
			about = append(about, core.Stated{Label: "change", Value: "true"})
		}
		about = append(about, core.Stated{Label: "counted", Value: strconv.FormatInt(counted.Count, 10)})
		return core.Export(in, input.Format, "counted", core.Exporting{
			What: "what a chart query's count counted", About: about, Header: header, Held: held,
		})
	})
}

// said is a true or false a row may hold, empty where it holds none.
func said(b *bool) string {
	if b == nil {
		return ""
	}
	return strconv.FormatBool(*b)
}

// line is a line number a row may hold, empty where it holds none.
func line(n *int) string {
	if n == nil {
		return ""
	}
	return strconv.Itoa(*n)
}

// number is an identifier a row may hold, empty where it holds none.
func number(n *int64) string {
	if n == nil {
		return ""
	}
	return strconv.FormatInt(*n, 10)
}

// read is what a run read, as a file cell: the upload, rescan, or nothing
// where the run recorded nothing of it.
func read(upload *int64, rescan bool) string {
	if rescan {
		return "rescan"
	}
	return number(upload)
}
