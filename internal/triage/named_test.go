// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triage_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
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
	// elsewhere is a build of another product shipping the same component at
	// the same place, holding wrong as here and alsoWrong under curl's own
	// name.
	elsewhere build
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
	w.elsewhere = f.build(t, f.secondProduct(t), "2026.11-curl")
	f.underNames(t, w.elsewhere, w.wrong, w.curl, placeOfCurl, "haxx:libcurl", access.Public)
	f.underNames(t, w.elsewhere, w.alsoWrong, w.curl, placeOfCurl, "", access.Public)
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

// A correction speaks for its own product: what another holds of the same
// component is neither answered by it nor a reason to end an answer.
func TestACorrectionByNameStaysInItsProduct(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		w := f.curlWorld(t)
		decision, rows := f.agreedCurl(t)
		if _, ok := rows[w.alsoWrong]; !ok {
			t.Error("a match under curl's own name in another product kept this one's from being answered")
		}
		for _, in := range []build{w.in, w.elsewhere} {
			pass, err := f.store.AnswerBySource(t.Context(), in.build)
			if err != nil {
				t.Fatal(err)
			}
			if pass.Answered != 0 || pass.Withdrawn.Rows != 0 {
				t.Errorf("a pass answered %d and withdrew %d, want neither", pass.Answered, pass.Withdrawn.Rows)
			}
		}
		outside, err := f.db.DB.NewSelect().Table("decision_occurrence").
			Where(`"decision_id" = ?`, decision).Where(`"product_id" <> ?`, f.product).Count(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if outside != 0 {
			t.Errorf("the correction answers %d occurrences of another product", outside)
		}
	})
}

// states records the name a build calls a component it holds.
func (f *fixture) states(t *testing.T, in build, componentID int64, name string) {
	t.Helper()
	scan := &ingest.Scan{BuildID: in.build, ContentHash: name, ParserVersion: "test", Status: ingest.Accepted,
		BuiltAt: time.Now().UTC(), ReceivedAt: time.Now().UTC()}
	if _, err := f.db.DB.NewInsert().Model(scan).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.DB.NewInsert().Model(&graph.Node{BuildID: in.build, ComponentID: componentID,
		OpenedScanID: scan.ID, Name: name, NameFolded: graph.Folded(name)}).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// A finding shows a component by the name its build states, which can hold the
// component's own version. The correction proposed with it answers every
// version, and reads back with no version in it.
func TestACorrectionTakesTheNameAFindingShows(t *testing.T) {
	const headers, place = "Linux-Headers-6.12.41-common-sonic", "place-of-headers"
	each(t, func(t *testing.T, f *fixture) {
		w := f.curlWorld(t)
		here := f.component(t, headers, "6.12.41-1")
		first, second := f.kernelIssue(t, "CVE-2026-91300", "fs/x.c"), f.kernelIssue(t, "CVE-2026-91301", "fs/x.c")
		f.underNames(t, w.in, first, here, place, "haxx:libcurl", access.Public)
		f.throughSource(t, w.in, second, here, place, "linux", access.Public)

		// None of these is a finding the correction could answer, so none
		// bears on what the name means: the name at another version in another
		// product, undisclosed, closed and matched under its own name, and as
		// what another product calls curl.
		unmarked := f.component(t, headers, "1.0")
		f.underNames(t, w.elsewhere, first, unmarked, place, "haxx:libcurl", access.Public)
		f.throughSource(t, w.elsewhere, second, unmarked, place, "linux", access.Public)
		f.underNames(t, w.in, first, unmarked, "elsewhere", "haxx:libcurl", access.Private)
		f.underNames(t, w.in, second, unmarked, "elsewhere", "", access.Public)
		f.underNames(t, w.in, w.further, unmarked, "elsewhere", "haxx:libcurl", access.Public)
		if _, err := f.db.DB.NewUpdate().Table("finding").Set(`"closed_at" = ?`, time.Now().UTC()).
			Where(`"component_id" = ? AND "vulnerability_id" = ?`, unmarked, w.further).Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.states(t, w.elsewhere, w.curl, headers)

		byName := f.curlCorrection()
		byName.Component = headers
		named, err := f.store.ProposeByName(t.Context(), f.triager, byName)
		if err != nil {
			t.Fatal(err)
		}
		byPaths := f.perfCorrection()
		byPaths.Package = headers
		pathed, err := f.store.ProposeBySource(t.Context(), f.triager, byPaths)
		if err != nil {
			t.Fatal(err)
		}
		for what, proposed := range map[string]*triage.SourceProposed{"name": named, "source paths": pathed} {
			rule, err := f.store.SourceOf(t.Context(), proposed.DecisionID)
			if err != nil {
				t.Fatal(err)
			}
			if proposed.Answered != 1 || rule.PackageShown() != "linux-headers-*-common-sonic" {
				t.Errorf("by %s: answered %d and reads back as %q", what, proposed.Answered, rule.PackageShown())
			}
			if err := agreeTo(t.Context(), f.store, f.reviewer, proposed.DecisionID, ""); err != nil {
				t.Fatal(err)
			}
		}

		later := f.build(t, f.product, "2026.12")
		moved := f.component(t, "linux-headers-6.12.94-common-sonic", "6.12.94-1")
		f.underNames(t, later, f.kernelIssue(t, "CVE-2026-91302"), moved, place, "haxx:libcurl", access.Public)
		f.throughSource(t, later, f.kernelIssue(t, "CVE-2026-91303", "fs/y.c"), moved, place, "linux", access.Public)
		pass, err := f.store.AnswerBySource(t.Context(), later.build)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Answered != 2 {
			t.Errorf("the next version had %d answered, want one by each correction", pass.Answered)
		}
	})
}

// The name a build states need not be its component row's own.
func TestACorrectionTakesTheNameTheBuildStates(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		w := f.curlWorld(t)
		f.states(t, w.in, w.curl, "Curl-Tool")
		p := f.curlCorrection()
		p.Component = "Curl-Tool"
		proposed, err := f.store.ProposeByName(t.Context(), f.triager, p)
		if err != nil {
			t.Fatal(err)
		}
		if proposed.Answered != 3 {
			t.Errorf("answered %d, want the three under curl", proposed.Answered)
		}
	})
}

// Which of two packages shown under one name is meant is not known.
func TestANameTwoPackagesAreShownUnderIsNotGuessed(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		w := f.curlWorld(t)
		other := f.component(t, "curl-minimal", "8.0.0")
		f.underNames(t, w.in, w.further, other, "place-of-minimal", "haxx:libcurl", access.Public)
		f.states(t, w.in, w.curl, "http-tool")
		f.states(t, w.in, other, "HTTP-Tool")
		p := f.curlCorrection()
		p.Component = "http-tool"
		if _, err := f.store.ProposeByName(t.Context(), f.triager, p); !errors.Is(err, triage.ErrNothingMatchedUnder) {
			t.Errorf("a name two packages are shown under gave %v, want nothing answered", err)
		}
	})
}

// One of the two can be identified by the very name both are shown under, as a
// kernel package at a commit version is, and it is meant no more than the other.
func TestANameTwoPackagesShareIsNotGivenToTheOneItIdentifies(t *testing.T) {
	const shown, place = "linux-headers-6.12.41-common-sonic", "place-of-headers"
	each(t, func(t *testing.T, f *fixture) {
		in := f.build(t, f.product, "2026.06")
		for i, version := range []string{"6.12.41-1", "0f3e1c2"} {
			headers := f.component(t, shown, version)
			names, files := []string{"CVE-2026-91311", "CVE-2026-91312"}, []string{"CVE-2026-91313", "CVE-2026-91314"}
			f.underNames(t, in, f.kernelIssue(t, names[i]), headers, place+version, "haxx:libcurl", access.Public)
			f.throughSource(t, in, f.kernelIssue(t, files[i], "fs/y.c"), headers, place+version, "linux", access.Public)
		}
		byName := f.curlCorrection()
		byName.Component = shown
		if _, err := f.store.ProposeByName(t.Context(), f.triager, byName); !errors.Is(err, triage.ErrNothingMatchedUnder) {
			t.Errorf("by name gave %v, want nothing answered", err)
		}
		byPaths := f.perfCorrection()
		byPaths.Package = shown
		if _, err := f.store.ProposeBySource(t.Context(), f.triager, byPaths); !errors.Is(err, triage.ErrNothingMatchedThrough) {
			t.Errorf("by source paths gave %v, want nothing answered", err)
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

// recordedAt opens an issue against curl in a build as a flaw a person recorded.
func (f *fixture) recordedAt(t *testing.T, in build, issue, componentID int64) {
	t.Helper()
	id := f.throughSource(t, in, issue, componentID, placeOfCurl, "", access.Public)
	if _, err := f.db.DB.NewUpdate().Table("finding").Set(`"kind" = ?`, finding.Entered).
		Where(`"id" = ?`, id).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// An issue a person recorded against the component in another build of the
// product is never answered there: not as the correction is proposed, nor
// agreed to, nor on a later pass of either build.
func TestAnIssueRecordedByHandFirstIsNeverAnsweredByName(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		w := f.curlWorld(t)
		elsewhere := f.build(t, f.product, "2026.12")
		f.recordedAt(t, elsewhere, w.alsoWrong, w.curl)
		decision, rows := f.agreedCurl(t)
		if _, answered := rows[w.wrong]; !answered || len(rows) != 2 {
			t.Fatalf("answered %d issues, want the two nobody recorded", len(rows))
		}
		for _, in := range []build{elsewhere, w.in} {
			pass, err := f.store.AnswerBySource(t.Context(), in.build)
			if err != nil {
				t.Fatal(err)
			}
			if pass.Withdrawn.Rows != 0 {
				t.Errorf("a pass withdrew %d answers, want none", pass.Withdrawn.Rows)
			}
			if rows, _ = f.answeredIssues(t, decision); len(rows) != 2 {
				t.Errorf("a pass left %d issues answered, want the two nobody recorded", len(rows))
			}
		}
	})
}

// An answer is withdrawn by the pass after a person records the issue against
// the component in another build of the product, and the other answers stand.
func TestAnIssueRecordedByHandSinceWithdrawsTheAnswerByName(t *testing.T) {
	each(t, func(t *testing.T, f *fixture) {
		w := f.curlWorld(t)
		_, rows := f.agreedCurl(t)
		elsewhere := f.build(t, f.product, "2026.12")
		f.recordedAt(t, elsewhere, w.wrong, w.curl)
		for i, want := range []int64{1, 0} {
			pass, err := f.store.AnswerBySource(t.Context(), w.in.build)
			if err != nil {
				t.Fatal(err)
			}
			if int64(pass.Withdrawn.Rows) != want {
				t.Errorf("pass %d withdrew %d answers, want %d", i+1, pass.Withdrawn.Rows, want)
			}
		}
		if got := f.rowOf(t, rows[w.wrong].ID); got.State != triage.LapsedState {
			t.Errorf("the answer about the recorded issue is %q, want lapsed", got.State)
		}
		if got := f.rowOf(t, rows[w.alsoWrong].ID); got.State != triage.Approved {
			t.Errorf("an answer about another issue is %q, want approved", got.State)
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
