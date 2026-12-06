// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package query

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// The fields a list over time is summarized by and narrowed to, in the order
// its summaries are given.
const (
	SummaryMove      = "move"
	SummaryDay       = "day"
	SummarySeverity  = "severity"
	SummaryComponent = "component"
	SummaryBuild     = "build"
	SummaryRun       = "run"
)

// summaryFields is every field a list over time is summarized by.
var summaryFields = []string{SummaryMove, SummaryDay, SummarySeverity, SummaryComponent, SummaryBuild, SummaryRun}

// Listing is how the rows behind a count are asked for: a page of limit rows
// from offset, a limit of zero or less keeping every row; narrowed to one
// value of each summary field named; with the summaries, and with the rows
// grouped by component.
type Listing struct {
	Limit, Offset int
	Narrow        map[string]string
	Summarize     bool
	Grouped       bool
}

// Summary is how a list's rows spread over the values of one field, most
// rows first.
type Summary struct {
	Field string
	// Entries is the values holding the most rows, mostSummaryEntries at
	// most, and Values how many values the rows hold.
	Entries []SummaryEntry
	Values  int
}

// SummaryEntry is one value of a summary's field: the key a list is narrowed
// to it by, the words it is shown by, and how many rows hold it.
type SummaryEntry struct {
	Key, Label string
	Rows       int
}

// CountedGroup is the rows of one component: its key and name, how many rows
// it holds, and the first of them.
type CountedGroup struct {
	Key, Label string
	Rows       int
	First      []CountedRow
}

const (
	// mostSummaryEntries is the most values a summary names.
	mostSummaryEntries = 50
	// mostGroups is the most components a grouped list holds, each with its
	// first groupedRows rows; the rest of a component is its narrowed list.
	mostGroups  = 30
	groupedRows = 5
	// noRun is the key of a row no run moved: one a person recorded or
	// closed, or a move out a dismissal made.
	noRun = "none"
)

// checkNarrow refuses a narrowing naming a field no list is summarized by.
func checkNarrow(narrow map[string]string) error {
	for field := range narrow {
		if !slices.Contains(summaryFields, field) {
			return refusal.Errorf("a list narrows by %s, and not by %s", strings.Join(summaryFields, ", "), field)
		}
	}
	return nil
}

// summaryKey is a row's value of a summary field, as the field's key writes it.
func summaryKey(field string, r CountedRow) string {
	switch field {
	case SummaryMove:
		return r.Move
	case SummaryDay:
		return r.Day
	case SummarySeverity:
		return r.Band
	case SummaryComponent:
		return r.Moment.Identifying
	case SummaryBuild:
		return strconv.FormatInt(r.Moment.BuildID, 10)
	case SummaryRun:
		if r.Run == 0 {
			return noRun
		}
		return strconv.FormatInt(r.Run, 10)
	}
	return ""
}

// listed is the rows of a list over time as a listing asks for them: each
// row's run where they are summarized or narrowed by one, the rows narrowed,
// their summaries and groups, and a page.
func (s *Store) listed(ctx context.Context, subject access.Subject, out Counted, rows []CountedRow,
	listing Listing) (Counted, error) {
	if err := checkNarrow(listing.Narrow); err != nil {
		return Counted{}, err
	}
	_, byRun := listing.Narrow[SummaryRun]
	if listing.Summarize || byRun {
		if err := s.runsOf(ctx, subject, rows); err != nil {
			return Counted{}, err
		}
	}
	narrowed := rows
	if len(listing.Narrow) > 0 {
		narrowed = slices.DeleteFunc(slices.Clone(rows), func(r CountedRow) bool {
			for field, key := range listing.Narrow {
				if summaryKey(field, r) != key {
					return true
				}
			}
			return false
		})
	}
	out.Total = len(narrowed)
	if listing.Summarize {
		summaries, err := s.summaries(ctx, narrowed)
		if err != nil {
			return Counted{}, err
		}
		out.Summaries = summaries
	}
	if listing.Grouped {
		out.Groups = grouped(narrowed, out.Summaries)
	}
	out.Rows = paged(narrowed, listing.Limit, listing.Offset)
	return out, nil
}

// runsOf puts on each row the run that moved it: on a move out the run
// closing its finding, read through what the subject may read, and otherwise
// the run opening it, which its moment holds.
func (s *Store) runsOf(ctx context.Context, subject access.Subject, rows []CountedRow) error {
	var out []int
	for i, r := range rows {
		switch {
		case MovedOut(r.Move):
			out = append(out, i)
		case r.Moment.OpenedRunID != nil:
			rows[i].Run = *r.Moment.OpenedRunID
		}
	}
	findings := finding.NewStore(s.db)
	for start := 0; start < len(out); start += database.BatchSize {
		batch := out[start:min(start+database.BatchSize, len(out))]
		moments := make([]finding.BurnMoment, len(batch))
		for j, i := range batch {
			moments[j] = rows[i].Moment
		}
		named, err := findings.NameMoments(ctx, subject, moments, nil)
		if err != nil {
			return err
		}
		for j, i := range batch {
			if run := named[j].ClosedRun; run != nil {
				rows[i].Run = *run
			}
		}
	}
	return nil
}

// summaries is how rows spread over each field, with the words each value is
// shown by.
func (s *Store) summaries(ctx context.Context, rows []CountedRow) ([]Summary, error) {
	out := make([]Summary, 0, len(summaryFields))
	for _, field := range summaryFields {
		counts := map[string]int{}
		for _, r := range rows {
			counts[summaryKey(field, r)]++
		}
		keys := slices.SortedFunc(maps.Keys(counts), func(a, b string) int {
			return cmp.Or(cmp.Compare(counts[b], counts[a]), cmp.Compare(a, b))
		})
		one := Summary{Field: field, Values: len(keys)}
		for _, key := range keys[:min(len(keys), mostSummaryEntries)] {
			one.Entries = append(one.Entries, SummaryEntry{Key: key, Label: key, Rows: counts[key]})
		}
		out = append(out, one)
	}
	if err := s.labeled(ctx, rows, out); err != nil {
		return nil, err
	}
	return out, nil
}

// labeled names the entries of the summaries by component, build and run:
// a component by its name, a build by its product, branch or tag and
// variant, and a run by the upload it read.
func (s *Store) labeled(ctx context.Context, rows []CountedRow, summaries []Summary) error {
	// One component and one build each key stands for.
	component, builtBy := map[string]int64{}, map[int64]int64{}
	var builds []int64
	for _, r := range rows {
		if _, seen := component[r.Moment.Identifying]; !seen {
			component[r.Moment.Identifying] = r.Moment.ComponentID
		}
		if r.Run != 0 {
			builtBy[r.Run] = r.Moment.BuildID
		}
		if !slices.Contains(builds, r.Moment.BuildID) {
			builds = append(builds, r.Moment.BuildID)
		}
	}
	var components []int64
	runs := map[int64]bool{}
	for i := range summaries {
		for _, e := range summaries[i].Entries {
			switch summaries[i].Field {
			case SummaryComponent:
				if id := component[e.Key]; id != 0 {
					components = append(components, id)
				}
			case SummaryRun:
				if run, err := strconv.ParseInt(e.Key, 10, 64); err == nil {
					runs[run] = true
				}
			}
		}
	}
	names, err := s.componentNames(ctx, components)
	if err != nil {
		return err
	}
	where, err := s.buildNames(ctx, builds)
	if err != nil {
		return err
	}
	read, err := finding.NewStore(s.db).RunsRead(ctx, runs)
	if err != nil {
		return err
	}
	for i := range summaries {
		for j := range summaries[i].Entries {
			e := &summaries[i].Entries[j]
			switch summaries[i].Field {
			case SummaryComponent:
				if name, ok := names[component[e.Key]]; ok {
					e.Label = name
				}
			case SummaryBuild:
				if id, err := strconv.ParseInt(e.Key, 10, 64); err == nil {
					e.Label = where[id]
				}
			case SummaryRun:
				e.Label = runLabel(e.Key, read, where, builtBy)
			}
		}
	}
	return nil
}

// runLabel is the words a run is shown by: the upload it read, a rescan, or
// the run alone where it recorded nothing of what it read, with its build.
func runLabel(key string, read map[int64]finding.RunRead, where map[int64]string, builtBy map[int64]int64) string {
	run, err := strconv.ParseInt(key, 10, 64)
	if err != nil {
		return "No run"
	}
	said := "Run " + key
	r := read[run]
	switch {
	case r.Upload != nil:
		said = "Upload " + strconv.FormatInt(*r.Upload, 10)
	case r.Rescan:
		said = "Rescan, run " + key
	}
	if build := where[builtBy[run]]; build != "" {
		said += " · " + build
	}
	return said
}

// componentNames is each component's name, by component.
func (s *Store) componentNames(ctx context.Context, ids []int64) (map[int64]string, error) {
	out := map[int64]string{}
	err := database.IDsInBatches(ctx, ids, func(ctx context.Context, batch []int64) error {
		var read []struct {
			ID   int64  `bun:"id"`
			Name string `bun:"name"`
		}
		if err := s.db.NewSelect().TableExpr(`"component" AS "c"`).ColumnExpr(`"c"."id", "c"."name"`).
			Where(`"c"."id" IN (?)`, bun.List(batch)).Scan(ctx, &read); err != nil {
			return err
		}
		for _, c := range read {
			out[c.ID] = c.Name
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("name the components summarized: %w", err)
	}
	return out, nil
}

// buildNames is each build as product, branch or tag and variant, by build.
// The builds are those of rows the asker's own walk counted.
func (s *Store) buildNames(ctx context.Context, ids []int64) (map[int64]string, error) {
	out := map[int64]string{}
	err := database.IDsInBatches(ctx, ids, func(ctx context.Context, batch []int64) error {
		var read []struct {
			ID          int64  `bun:"id"`
			Product     string `bun:"product"`
			BranchOrTag string `bun:"branch_or_tag"`
			Variant     string `bun:"variant"`
		}
		if err := s.db.NewSelect().TableExpr(`"build" AS "b"`).
			Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
			Join(`JOIN "product" AS "p" ON "p"."id" = "st"."product_id"`).
			Join(`JOIN "variant" AS "va" ON "va"."id" = "b"."variant_id"`).
			ColumnExpr(`"b"."id", "p"."name" AS "product", "st"."name" AS "branch_or_tag", "va"."name" AS "variant"`).
			Where(`"b"."id" IN (?)`, bun.List(batch)).Scan(ctx, &read); err != nil {
			return err
		}
		for _, b := range read {
			out[b.ID] = b.Product + " · " + b.BranchOrTag + " · " + b.Variant
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("name the builds summarized: %w", err)
	}
	return out, nil
}

// grouped is the rows by component, the components holding most first, each
// with its first rows in the list's order and named as the summary names it.
func grouped(rows []CountedRow, summaries []Summary) []CountedGroup {
	labels := map[string]string{}
	for _, summary := range summaries {
		if summary.Field == SummaryComponent {
			for _, e := range summary.Entries {
				labels[e.Key] = e.Label
			}
		}
	}
	at := map[string]int{}
	var out []CountedGroup
	for _, r := range rows {
		key := r.Moment.Identifying
		i, seen := at[key]
		if !seen {
			i = len(out)
			at[key] = i
			label := labels[key]
			if label == "" {
				label = key
			}
			out = append(out, CountedGroup{Key: key, Label: label})
		}
		out[i].Rows++
		if len(out[i].First) < groupedRows {
			out[i].First = append(out[i].First, r)
		}
	}
	slices.SortStableFunc(out, func(a, b CountedGroup) int { return cmp.Compare(b.Rows, a.Rows) })
	return out[:min(len(out), mostGroups)]
}
