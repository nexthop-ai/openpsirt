// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triage_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

const placeOfCurl = "place-of-curl"

// underNames opens an issue against a component in a build, matched under the
// other names given, one a line, or under its own where none is.
func (f *fixture) underNames(t *testing.T, in build, issue, componentID int64, occurrence, names string,
	visibility access.Visibility) {
	t.Helper()
	id := f.throughSource(t, in, issue, componentID, occurrence, "", visibility)
	if names == "" {
		return
	}
	if _, err := f.db.DB.NewUpdate().Table("finding").Set(`"matched_names" = ?`, names).
		Where(`"id" = ?`, id).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// curlWorld is a build shipping curl with one finding per case a correction by
// name has to tell apart, by issue.
type curlWorld struct {
	in                              build
	curl                            int64
	wrong, alsoWrong                int64
	own, furtherToo, further        int64
	private, otherComponent, listed int64
}

func (f *fixture) curlWorld(t *testing.T) curlWorld {
	t.Helper()
	w := curlWorld{in: f.build(t, f.product, "2026.11-curl")}
	w.curl = f.component(t, "curl", "8.0.0")
	other := f.component(t, "libcurl4", "8.0.0")
	for i, each := range []struct {
		issue *int64
		names string
	}{
		{&w.wrong, "haxx:libcurl"}, {&w.alsoWrong, "haxx:libcurl"}, {&w.own, ""},
		{&w.furtherToo, "curl:libcurl\nhaxx:libcurl"}, {&w.further, "curl:libcurl"},
	} {
		*each.issue = f.kernelIssue(t, "CVE-2026-9110"+string(rune('0'+i)))
		f.underNames(t, w.in, *each.issue, w.curl, placeOfCurl, each.names, access.Public)
	}
	// A record listing files asks nothing of a correction by name.
	w.listed = f.kernelIssue(t, "CVE-2026-91110", "lib/http.c")
	f.underNames(t, w.in, w.listed, w.curl, placeOfCurl, "haxx:libcurl", access.Public)
	w.private = f.kernelIssue(t, "CVE-2026-91111")
	f.underNames(t, w.in, w.private, w.curl, placeOfCurl, "haxx:libcurl", access.Private)
	w.otherComponent = f.kernelIssue(t, "CVE-2026-91112")
	f.underNames(t, w.in, w.otherComponent, other, "place-of-libcurl4", "haxx:libcurl", access.Public)
	return w
}

// curlCorrection is a correction that curl here is not libcurl.
func (f *fixture) curlCorrection() triage.NameProposal {
	return triage.NameProposal{
		ProductID: f.product, Component: "Curl", Name: "Haxx:LibCurl",
		Justification: triage.CodeNotPresent, Reasoning: "Only the headers are here.", By: f.proposer,
	}
}

// agreedCurl is the curl correction proposed and agreed to, with its rows by
// issue.
func (f *fixture) agreedCurl(t *testing.T) (int64, map[int64]triage.DecisionOccurrence) {
	t.Helper()
	proposed, err := f.store.ProposeByName(t.Context(), f.triager, f.curlCorrection())
	if err != nil {
		t.Fatal(err)
	}
	if err := agreeTo(t.Context(), f.store, f.reviewer, proposed.DecisionID, ""); err != nil {
		t.Fatal(err)
	}
	rows, _ := f.answeredIssues(t, proposed.DecisionID)
	return proposed.DecisionID, rows
}

func TestACorrectionByNameAnswersOnlyWhatIsMatchedUnderThatNameAlone(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		w := f.curlWorld(t)
		proposed, err := f.store.ProposeByName(t.Context(), f.triager, f.curlCorrection())
		if err != nil {
			t.Fatal(err)
		}
		answered, ids := f.answeredIssues(t, proposed.DecisionID)
		if proposed.Answered != 3 || len(answered) != 3 {
			t.Errorf("answered %d occurrences, %d issues, want three", proposed.Answered, len(answered))
		}
		for name, issue := range map[string]int64{"one": w.wrong, "another": w.alsoWrong, "one listing files": w.listed} {
			row, ok := answered[issue]
			if !ok || row.State != triage.Proposed {
				t.Errorf("%s matched under the name alone is answered as %+v, want waiting", name, row)
			}
		}
		for name, issue := range map[string]int64{
			"its own name": w.own, "a further name too": w.furtherToo, "a further name alone": w.further,
			"an undisclosed finding": w.private, "another component": w.otherComponent,
		} {
			if _, ok := answered[issue]; ok {
				t.Errorf("an issue under %s was answered", name)
			}
		}
		rule, err := f.store.SourceOf(t.Context(), proposed.DecisionID)
		if err != nil {
			t.Fatal(err)
		}
		if rule == nil || rule.Kind != triage.NameDecision || rule.Package != "curl" ||
			rule.Source != "haxx:libcurl" || len(rule.PathList()) != 0 {
			t.Errorf("the correction reads back as %+v", rule)
		}
		on, err := f.store.SourceAnswers(t.Context(), ids)
		if err != nil {
			t.Fatal(err)
		}
		for id, answer := range on {
			if len(answer.AnsweredOn) != 0 {
				t.Errorf("row %d says it was answered on files %v", id, answer.AnsweredOn)
			}
		}
	})
}

func TestAnIssuePublishedLaterUnderTheNameIsAnsweredByTheAgreedCorrection(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		w := f.curlWorld(t)
		decision, _ := f.agreedCurl(t)
		later := f.build(t, f.product, "2026.12")
		newer := f.component(t, "curl", "8.9.0")
		wrong, own := f.kernelIssue(t, "CVE-2026-91200"), f.kernelIssue(t, "CVE-2026-91201")
		f.underNames(t, later, wrong, newer, placeOfCurl, "haxx:libcurl", access.Public)
		f.underNames(t, later, own, newer, placeOfCurl, "", access.Public)
		pass, err := f.store.AnswerBySource(t.Context(), later.build)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Answered != 1 || pass.Withdrawn.Rows != 0 {
			t.Errorf("the scan answered %d and withdrew %d, want one and none", pass.Answered, pass.Withdrawn.Rows)
		}
		answered, _ := f.answeredIssues(t, decision)
		if row, ok := answered[wrong]; !ok || row.State != triage.Approved {
			t.Errorf("a later issue under the name is answered as %+v, want approved", row)
		}
		if _, ok := answered[own]; ok {
			t.Error("a later issue under the component's own name was answered")
		}
		if row := answered[w.wrong]; row.State != triage.Approved {
			t.Errorf("the earlier answer is %q, want approved", row.State)
		}
	})
}

// An issue the database files under the component's own name after it was
// answered is about the component, and so is one filed under a further name
// nobody has judged.
func TestAnAnswerMatchedUnderAnotherNameSinceIsWithdrawn(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		w := f.curlWorld(t)
		_, rows := f.agreedCurl(t)
		later := f.build(t, f.product, "2026.12")
		f.underNames(t, later, w.wrong, w.curl, placeOfCurl, "", access.Public)
		f.underNames(t, later, w.alsoWrong, w.curl, placeOfCurl, "curl:libcurl\nhaxx:libcurl", access.Public)
		f.underNames(t, later, w.listed, w.curl, placeOfCurl, "haxx:libcurl", access.Public)
		pass, err := f.store.AnswerBySource(t.Context(), later.build)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Withdrawn.Rows != 2 || len(pass.Withdrawn.Told) != 1 ||
			pass.Withdrawn.Told[0].SourceWithdrawn != triage.WithdrawnByMatch {
			t.Errorf("the scan withdrew %d, telling %+v, want two, for the match", pass.Withdrawn.Rows, pass.Withdrawn.Told)
		}
		for name, want := range map[int64]triage.State{
			w.wrong: triage.LapsedState, w.alsoWrong: triage.LapsedState, w.listed: triage.Approved,
		} {
			if got := f.rowOf(t, rows[name].ID); got.State != want {
				t.Errorf("issue %d is %q, want %q", name, got.State, want)
			}
		}
	})
}

// A flaw a person recorded in another build was matched under no name, so it
// neither withdraws the answer nor stops one being given.
func TestARecordedFlawLeavesACorrectionByNameStanding(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		w := f.curlWorld(t)
		record := func(in build, issue int64) {
			t.Helper()
			id := f.throughSource(t, in, issue, w.curl, placeOfCurl, "", access.Public)
			if _, err := f.db.DB.NewUpdate().Table("finding").Set(`"kind" = ?`, finding.Entered).
				Where(`"id" = ?`, id).Exec(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		elsewhere := f.build(t, f.product, "2026.12")
		record(elsewhere, w.alsoWrong)
		_, rows := f.agreedCurl(t)
		if _, answered := rows[w.alsoWrong]; !answered {
			t.Error("an issue also recorded by hand in another build was not answered")
		}
		record(elsewhere, w.wrong)
		pass, err := f.store.AnswerBySource(t.Context(), elsewhere.build)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.rowOf(t, rows[w.wrong].ID); pass.Withdrawn.Rows != 0 || got.State != triage.Approved {
			t.Errorf("a flaw recorded by hand withdrew %d answers, leaving this one %q", pass.Withdrawn.Rows, got.State)
		}
	})
}

// A CVE record says nothing about which product a name is, so one that moves
// leaves the answer standing.
func TestARecordThatMovesLeavesACorrectionByNameStanding(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		w := f.curlWorld(t)
		_, rows := f.agreedCurl(t)
		f.setFiles(t, w.listed)
		f.setFiles(t, w.wrong, "lib/url.c")
		pass, err := f.store.AnswerBySource(t.Context(), w.in.build)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Withdrawn.Rows != 0 {
			t.Errorf("a record withdrew %d answers, want none", pass.Withdrawn.Rows)
		}
		if got := f.rowOf(t, rows[w.listed].ID); got.State != triage.Approved {
			t.Errorf("the answer is %q, want approved", got.State)
		}
	})
}

func TestAnIncidentWithdrawsACorrectionByNamesAnswer(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		w := f.curlWorld(t)
		_, rows := f.agreedCurl(t)
		if _, _, err := f.store.RecordIncident(t.Context(), f.triager, f.product, w.wrong, knownAt,
			"Exploited through the transfer library."); err != nil {
			t.Fatal(err)
		}
		if got := f.rowOf(t, rows[w.wrong].ID); got.State != triage.LapsedState {
			t.Errorf("the attacked issue's answer is %q, want lapsed", got.State)
		}
		if got := f.rowOf(t, rows[w.alsoWrong].ID); got.State != triage.Approved {
			t.Errorf("the issue beside it is %q, want approved", got.State)
		}
		pass, err := f.store.AnswerBySource(t.Context(), w.in.build)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Answered != 0 {
			t.Errorf("the next scan answered %d, want the attacked issue left to a person", pass.Answered)
		}
	})
}

func TestAWithdrawnCorrectionByNameEndsForGood(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		w := f.curlWorld(t)
		decision, _ := f.agreedCurl(t)
		if _, err := f.store.Withdraw(t.Context(), f.triager, decision); err != nil {
			t.Fatal(err)
		}
		pass, err := f.store.AnswerBySource(t.Context(), w.in.build)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Answered != 0 {
			t.Errorf("a withdrawn correction answered %d occurrences", pass.Answered)
		}
		if _, err := f.store.Revise(t.Context(), f.triager, decision, "On reflection."); !errors.Is(err, triage.ErrSourceWithdrawn) {
			t.Errorf("revising it gave %v, want refused as withdrawn", err)
		}
	})
}

func TestACorrectionByNameIsRefusedWhatItCannotSay(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		f.curlWorld(t)
		for name, change := range map[string]func(*triage.NameProposal){
			"a reason about reachability": func(p *triage.NameProposal) { p.Justification = triage.CodeNotInExecutePath },
			"no reasoning":                func(p *triage.NameProposal) { p.Reasoning = " " },
			"no component":                func(p *triage.NameProposal) { p.Component = " " },
			"no name":                     func(p *triage.NameProposal) { p.Name = "" },
			"two names":                   func(p *triage.NameProposal) { p.Name = "curl:libcurl\nhaxx:libcurl" },
			"a name past its width":       func(p *triage.NameProposal) { p.Name = strings.Repeat("x", 192) },
			"somebody else's name":        func(p *triage.NameProposal) { p.By = f.approver },
		} {
			p := f.curlCorrection()
			change(&p)
			if _, err := f.store.ProposeByName(t.Context(), f.triager, p); err == nil ||
				errors.Is(err, triage.ErrNothingMatchedUnder) {
				t.Errorf("%s gave %v, want refused for what it says", name, err)
			}
		}
		p := f.curlCorrection()
		p.By = f.onlooker.ID
		if _, err := f.store.ProposeByName(t.Context(), f.onlooker, p); !errors.Is(err, triage.ErrNotTheirs) {
			t.Errorf("somebody who may not triage here gave %v, want refused", err)
		}
		p = f.curlCorrection()
		p.Name = "nobody:else"
		if _, err := f.store.ProposeByName(t.Context(), f.triager, p); !errors.Is(err, triage.ErrNothingMatchedUnder) {
			t.Errorf("a correction answering nothing gave %v", err)
		}
		kept, err := f.db.DB.NewSelect().Table("source_correction").Count(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if kept != 0 {
			t.Errorf("refused proposals left %d corrections", kept)
		}
	})
}

// A correction by source paths and one by name stand in one product and answer
// only what each is about.
func TestCorrectionsByPathsAndByNameKeepApart(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		paths := f.perfWorld(t)
		names := f.curlWorld(t)
		perf, _ := f.agreedPerf(t, "")
		curl, _ := f.agreedCurl(t)
		for _, in := range []build{paths.in, names.in} {
			pass, err := f.store.AnswerBySource(t.Context(), in.build)
			if err != nil {
				t.Fatal(err)
			}
			if pass.Answered != 0 || pass.Withdrawn.Rows != 0 {
				t.Errorf("a pass answered %d and withdrew %d, want neither", pass.Answered, pass.Withdrawn.Rows)
			}
		}
		if rows, _ := f.answeredIssues(t, perf); len(rows) != 2 {
			t.Errorf("the correction by paths answers %d issues, want two", len(rows))
		}
		if rows, _ := f.answeredIssues(t, curl); len(rows) != 3 {
			t.Errorf("the correction by name answers %d issues, want three", len(rows))
		}
	})
}
