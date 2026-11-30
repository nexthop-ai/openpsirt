// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
)

// BurndownQuery is what a burndown and its file are asked with: the scope, day
// 0, a severity, and the subtree trend's narrowings with a package identifier
// prefix beside the name.
type BurndownQuery struct {
	core.ScopeQuery
	Since      string      `query:"since" format:"date" doc:"Day 0, as a date. Absent, the day the earliest finding in the selection opened. A day 0 more than 729 days back is moved to 729 days back, so at most 730 days are drawn, today included. A day after today is refused"`
	Severity   core.Rating `query:"severity" doc:"The least severe band kept: high keeps critical and high. An unrated issue reads as medium"`
	Component  string      `query:"component" doc:"Keep only what is open against components of this name, whatever version"`
	Purl       string      `query:"purl" doc:"Keep only what is open against components whose package identifier this prefix chooses, whatever version and qualifiers: a package such as pkg:github/sonic-net/sonic-swss, or everything under a path ending in a slash such as pkg:github/sonic-net/. Without the slash it is that package alone. Matched without regard to capitals. A prefix that does not start with pkg: and a type is refused"`
	NoFixFloor bool        `query:"no_fix_floor" default:"true" doc:"Whether the projection aims at today's no-fix floor, what is left with no fixed version. False aims it at zero"`
	core.Subtree
}

// burndownAsked is a burndown query read: day 0, the narrowing and the scope,
// each refused before anything is counted.
type burndownAsked struct {
	subject access.Subject
	since   time.Time
	scope   finding.Scope
	within  finding.Within
}

// read authorizes the request and resolves what it names, in that order: the
// scope first, so a component is looked up only in a build the caller may
// read.
func (q BurndownQuery) read(ctx context.Context, in core.Deps) (*burndownAsked, error) {
	subject, err := core.Reading(ctx)
	if err != nil {
		return nil, err
	}
	out := &burndownAsked{subject: subject}
	if q.Since != "" {
		day, err := time.Parse(time.DateOnly, q.Since)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity("since is a date, written as 2026-03-31")
		}
		if day.After(time.Now().UTC()) {
			return nil, huma.Error422UnprocessableEntity("since is day 0, which is today or earlier")
		}
		out.since = day
	}
	var prefix graph.PurlPrefix
	if strings.TrimSpace(q.Purl) != "" {
		if prefix = graph.ParsePurlPrefix(q.Purl); prefix.Empty() {
			return nil, huma.Error422UnprocessableEntity(
				"purl is a package identifier prefix, such as pkg:github/sonic-net/ or pkg:deb/debian/curl")
		}
	}
	if out.scope, err = core.Scoped(ctx, in, subject, q.ScopeQuery); err != nil {
		return nil, err
	}
	beneath, err := q.Starts(ctx, in, out.scope)
	if err != nil {
		return nil, err
	}
	out.within = finding.Within{Component: q.Component, Purl: prefix, Beneath: beneath}
	return out, nil
}

// BurnPointBody is one day of a burndown.
type BurnPointBody struct {
	At         string         `json:"at" format:"date" doc:"The day, which ends at midnight UTC after it"`
	Left       int            `json:"left" doc:"Issues at components open at the end of the day and not answered by a dismissal in force"`
	BySeverity map[string]int `json:"left_by_severity" doc:"Left, split by the severity each held"`
	NoFix      int            `json:"no_fix" doc:"The no-fix floor: issues at components left at the end of the day where no open finding of the issue at the component had a fixed version then. A finding with a fixed version and no date it became available counts as fixed throughout, as does one whose fix state the scanner did not give"`
	NoFixBy    map[string]int `json:"no_fix_by_severity" doc:"The no-fix floor, split by the severity each held"`
	New        int            `json:"new" doc:"Issues at components left for the first time, other than through a build's first scan"`
	Returned   int            `json:"returned" doc:"Issues at components back after having been in the selection before, a dismissal that lapsed or was withdrawn included"`
	Fixed      int            `json:"fixed" doc:"Issues at components that left by a fix and have not been left since"`
	Dismissed  int            `json:"dismissed" doc:"Issues at components a dismissal in force answered, or a publisher stated are not affected, and that have not been left since"`
	Restored   int            `json:"restored" doc:"Issues at components back after an upload removed them that moved a sharp share of its build's inventory. A mark, in no other count"`
	Baseline   int            `json:"baseline" doc:"Issues at components a build's first scan brought. A mark, in no other count"`
	FirstScans int            `json:"first_scans" doc:"Builds whose first scan was on the day"`
}

// ProjectionBody is where the recent pace takes what is left.
type ProjectionBody struct {
	ToFloor    bool    `json:"to_floor" doc:"Whether the projection aims at today's no-fix floor; false is aimed at zero"`
	Target     int     `json:"target" doc:"What the projection aims at: today's no-fix floor, or zero where to_floor is false"`
	Days       int     `json:"days" doc:"The latest days the pace is read over: 14, or every day where fewer are drawn"`
	Done       int     `json:"done" doc:"Fixed and dismissed over those days"`
	Added      int     `json:"added" doc:"New and returned over those days"`
	PerDay     float64 `json:"per_day" doc:"Done less added, a day. Zero or below is a backlog not converging"`
	Converging bool    `json:"converging" doc:"Whether done outran added over those days"`
	ReachedOn  string  `json:"reached_on,omitempty" format:"date" doc:"The day what is left reaches the target at that pace. Absent where it does not converge, where what is left is at the target already, or where it would take more than ten years"`
}

// ChosenBody is one package a name or a prefix chose.
type ChosenBody struct {
	Package   string `json:"package" doc:"The package identifier with version and qualifiers cut, or the name where the component has none"`
	Ecosystem string `json:"ecosystem,omitempty" doc:"The package identifier's type"`
	Name      string `json:"name" doc:"The component's name, folded for capitals"`
}

// BurndownBody is a burndown.
type BurndownBody struct {
	Since      string          `json:"since" format:"date" doc:"Day 0, as used"`
	Start      int             `json:"start" doc:"Left at the start of day 0"`
	StartNoFix int             `json:"start_no_fix" doc:"The no-fix floor at the start of day 0"`
	Points     []BurnPointBody `json:"points"`
	Projection ProjectionBody  `json:"projection"`
	Chosen     []ChosenBody    `json:"chosen" doc:"The packages a component name or a purl prefix chose, with the ecosystem each is in, at most 20. Empty where neither was sent"`
	MoreChosen bool            `json:"more_chosen" doc:"Whether the name or prefix chose more packages than chosen lists"`
}

func burndownBody(b *finding.Burndown) BurndownBody {
	out := BurndownBody{
		Since: b.Since.UTC().Format(time.DateOnly), Start: b.Start, StartNoFix: b.StartNoFix,
		Points: make([]BurnPointBody, 0, len(b.Points)),
		Chosen: make([]ChosenBody, 0, len(b.Chosen)), MoreChosen: b.MoreChosen,
		Projection: ProjectionBody{
			ToFloor: b.Ahead.ToFloor, Target: b.Ahead.Target,
			Days: b.Ahead.Days, Done: b.Ahead.Done, Added: b.Ahead.Added,
			PerDay: b.Ahead.PerDay, Converging: b.Ahead.Converging,
		},
	}
	if b.Ahead.ReachedOn != nil {
		out.Projection.ReachedOn = b.Ahead.ReachedOn.UTC().Format(time.DateOnly)
	}
	for _, p := range b.Points {
		out.Points = append(out.Points, BurnPointBody{
			At: core.LastDay(p.At), Left: p.Left, BySeverity: p.BySeverity, NoFix: p.NoFix,
			NoFixBy: p.NoFixBySeverity, New: p.New, Returned: p.Returned,
			Fixed: p.Fixed, Dismissed: p.Dismissed, Restored: p.Restored, Baseline: p.Baseline,
			FirstScans: p.FirstScans,
		})
	}
	for _, c := range b.Chosen {
		out.Chosen = append(out.Chosen, ChosenBody{Package: c.Package, Ecosystem: c.Ecosystem, Name: c.Name})
	}
	return out
}

// burndownSays is what the burndown and its file say they count.
const burndownSays = "Each count is of an issue at a component, as the trend counts. `left` is open " +
	"and not answered by a dismissal in force: not applicable, wrong match, will not fix or " +
	"already fixed, agreed by a second person or needing none. `fixed` and `dismissed` pull it " +
	"down, a statement by a supplier or an upstream that it is not affected counting as " +
	"dismissed; `new` and `returned` push it up, and a dismissal that lapses or is withdrawn " +
	"is returned. A deferral, a planned upgrade and a waiting proposal answer nothing. " +
	"`restored` and `baseline` are marks in no other count. `no_fix` is the part of `left` " +
	"with no fixed version at the day's end, read from the fix state each finding holds and " +
	"the day its fixed version became available."

func registerBurndown(api huma.API, in core.Deps) {
	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "get-burndown", Method: http.MethodGet, Path: "/v1/burndown",
		Summary: "Show the findings burndown",
		Description: "Returns, for each day from day 0 through today, the issues left at its end " +
			"and the issues that moved in it, with what was left at day 0's start and where the " +
			"latest 14 days' pace takes the line: toward today's no-fix floor, or toward zero " +
			"where `no_fix_floor` is false.\n\n" + burndownSays + "\n\n" +
			"Narrowable as the trend is, and also by `purl`, a package identifier prefix, and by " +
			"`severity`. `chosen` names the packages a name or a prefix matched, so a name two " +
			"ecosystems share can be told apart.",
		Tags: []string{"Findings"},
	}, core.AnyPerson, "Answers only what you may see."), func(ctx context.Context, input *BurndownQuery) (*struct {
		Body BurndownBody
	}, error) {
		in := core.Of(ctx, in)
		asked, err := input.read(ctx, in)
		if err != nil {
			return nil, err
		}
		b, err := finding.NewStore(in.DB.DB).Burndown(ctx, asked.subject, asked.scope, asked.since,
			string(input.Severity), asked.within, input.NoFixFloor)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "the burndown could not be worked out", err)
		}
		return &struct{ Body BurndownBody }{Body: burndownBody(b)}, nil
	})

	huma.Register(api, core.Requiring(huma.Operation{
		OperationID: "export-burndown", Method: http.MethodGet, Path: "/v1/burndown.{format}",
		Summary: "Export the findings burndown",
		Description: "One row per day from day 0, with what was left at its end, split by " +
			"severity, what moved in it, and the running totals of added and done since day 0. " +
			"The counts are the burndown's.\n\n" + burndownSays + "\n\n" +
			"Takes the burndown's parameters. Read with your own visibility, like the chart it " +
			"comes from.",
		Tags: []string{"Analytics"},
	}, core.AnyPerson, "Exports only what you may see."), func(ctx context.Context, input *struct {
		Format string `path:"format" enum:"csv,json"`
		BurndownQuery
	}) (*huma.StreamResponse, error) {
		in := core.Of(ctx, in)
		// Read, and the burndown worked out, before the file is begun, so a
		// refusal or a failure is a status rather than a file cut short, and
		// the file states the day 0 that was used.
		asked, err := input.read(ctx, in)
		if err != nil {
			return nil, err
		}
		bands := append(finding.Bands(), finding.Unrated)
		header := []string{"day", "left", "no fix", "new", "returned", "fixed", "dismissed",
			"returned after a gap", "baseline", "first scans", "added since day 0", "done since day 0"}
		for _, band := range bands {
			header = append(header, "left "+band)
		}
		for _, band := range bands {
			header = append(header, "no fix "+band)
		}
		b, err := finding.NewStore(in.DB.DB).Burndown(ctx, asked.subject, asked.scope, asked.since,
			string(input.Severity), asked.within, input.NoFixFloor)
		if err != nil {
			return nil, core.WentWrong(in.Logger, "the burndown could not be worked out", err)
		}
		used := b.Since.UTC().Format(time.DateOnly)
		day0 := used
		switch {
		case input.Since == "":
			day0 = used + ", the day the earliest finding opened"
		case input.Since != used:
			day0 = used + ", moved from " + input.Since
		}
		about := []core.Stated{{Label: "day 0", Value: day0}, {Label: "left at day 0's start", Value: strconv.Itoa(b.Start)},
			{Label: "no fix at day 0's start", Value: strconv.Itoa(b.StartNoFix)}, projectionStated(b)}
		if input.Severity != "" {
			about = append(about, core.Stated{Label: "severity", Value: string(input.Severity) + " and worse"})
		}
		if input.Purl != "" {
			about = append(about, core.Stated{Label: "purl", Value: input.Purl})
		}
		// Every day in one answer: a burndown is worked out over the whole
		// window, so it is held whole.
		rows := make([][]string, 0, len(b.Points))
		added, done := 0, 0
		for _, p := range b.Points {
			added += p.New + p.Returned
			done += p.Fixed + p.Dismissed
			row := []string{
				core.LastDay(p.At), strconv.Itoa(p.Left), strconv.Itoa(p.NoFix), strconv.Itoa(p.New),
				strconv.Itoa(p.Returned),
				strconv.Itoa(p.Fixed), strconv.Itoa(p.Dismissed), strconv.Itoa(p.Restored),
				strconv.Itoa(p.Baseline), strconv.Itoa(p.FirstScans), strconv.Itoa(added), strconv.Itoa(done),
			}
			for _, band := range bands {
				row = append(row, strconv.Itoa(p.BySeverity[band]))
			}
			for _, band := range bands {
				row = append(row, strconv.Itoa(p.NoFixBySeverity[band]))
			}
			rows = append(rows, row)
		}
		return core.Export(in, input.Format, "burndown", core.Exporting{
			What:   "the findings burndown",
			About:  about,
			Header: header,
			Held:   rows,
		})
	})
}

// projectionStated is the projection's line in an export's header: the no-fix
// floor setting used, its target, and where the pace takes the line.
func projectionStated(b *finding.Burndown) core.Stated {
	ahead := b.Ahead
	toward := "zero, the no-fix floor off"
	if ahead.ToFloor {
		toward = "the no-fix floor of " + strconv.Itoa(ahead.Target)
	}
	left := 0
	if len(b.Points) > 0 {
		left = b.Points[len(b.Points)-1].Left
	}
	switch {
	case left <= ahead.Target:
		toward += ", reached"
	case ahead.ReachedOn != nil:
		toward += ", reached on " + ahead.ReachedOn.UTC().Format(time.DateOnly)
	case ahead.Converging:
		toward += ", more than ten years away"
	default:
		toward += ", not converging"
	}
	return core.Stated{Label: "projection toward", Value: toward}
}
