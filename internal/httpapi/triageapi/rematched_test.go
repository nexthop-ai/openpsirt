// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triageapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
	"github.com/nexthop-ai/openpsirt/internal/publish"
	"github.com/nexthop-ai/openpsirt/internal/publisher"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

// The issue a correction answers, the other name a recorded flaw is given, and
// an issue nothing else touches.
const (
	answeredCVE  = "CVE-2023-38039"
	flawsOther   = "GHSA-99V9-3V5H-26CQ"
	untouchedCVE = "CVE-2023-38545"
)

// standingKind is one kind of standing correction about curl: what proposes it,
// and a report it covers.
type standingKind struct {
	name, path, body string
	covers           func(identifier string, aliases ...string) finding.Reported
}

const curlArgued = `,"justification":"vulnerable_code_not_present","reasoning":"Only the tool is here."}`

var standingKinds = []standingKind{
	{"by name", "name-corrections", `{"component":"curl","name":"haxx:libcurl"` + curlArgued,
		func(identifier string, aliases ...string) finding.Reported {
			return finding.Reported{Issue: finding.Named{Identifier: identifier, Aliases: aliases, Severity: "high"},
				Component: curl8, MatchedNames: "haxx:libcurl"}
		}},
	{"by source paths", "source-corrections", `{"package":"curl","source":"linux","paths":["tools/perf"]` + curlArgued,
		func(identifier string, aliases ...string) finding.Reported {
			return finding.Reported{Issue: finding.Named{Identifier: identifier, Aliases: aliases, Severity: "high"},
				Component: curl8, MatchedThrough: "linux", RecordRead: true, RecordFiles: []string{"drivers/x.c"}}
		}},
}

// eachStanding runs fn for each kind of standing correction, on every engine:
// what withdraws an answer is one statement per kind.
func eachStanding(t *testing.T, fn func(t *testing.T, w *rematchedWorld)) {
	for _, kind := range standingKinds {
		t.Run(kind.name, func(t *testing.T) {
			httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
				fn(t, &rematchedWorld{r: r, kind: kind})
			})
		})
	}
}

type rematchedWorld struct {
	r    *httpapitest.Reach
	kind standingKind
	// scans is how many scans of the other product were applied.
	scans int
}

// tag is a release of "mine" shipping this, scanned and reporting nothing in curl.
func (w *rematchedWorld) tag(t *testing.T, name string, ships graph.Snapshot) {
	t.Helper()
	w.r.ScannedTag(t, name, "9.9")
	w.r.ScanAt(t, httpapitest.Build{Product: "mine", BranchOrTag: name, Variant: "broadcom"}, "shipped-"+name, ships, nil)
}

// agreed is the correction proposed and agreed to, answering this many.
func (w *rematchedWorld) agreed(t *testing.T, product string, answers int) int64 {
	t.Helper()
	decision := w.proposed(t, product, answers)
	w.r.Agreed(t, decision)
	return decision
}

// proposed is the correction proposed, answering this many.
func (w *rematchedWorld) proposed(t *testing.T, product string, answers int) int64 {
	t.Helper()
	got := httpapitest.AsPerson(t, w.r, "triager", http.MethodPost, "/v1/products/"+product+"/"+w.kind.path, w.kind.body)
	var made struct {
		DecisionID int64 `json:"decision_id"`
		Answered   int   `json:"answered"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &made); err != nil || got.Code != http.StatusCreated || made.Answered != answers {
		t.Fatalf("proposing answered %d: %s, want %d occurrences", got.Code, got.Body.String(), answers)
	}
	return made.DecisionID
}

// recorded is a flaw recorded in curl in one release, also known as a name.
func (w *rematchedWorld) recorded(t *testing.T, tag, alias string, disclosed bool) string {
	t.Helper()
	got := httpapitest.AsPerson(t, w.r, "private-triage", http.MethodPost, "/v1/products/mine/findings",
		fmt.Sprintf(`{"builds":[{"branch_or_tag":%q,"variant":"broadcom"}],"component":"curl",`+
			`"summary":"The transfer reads past its buffer.","severity":"high","disclosed":%t,"found_here":true}`, tag, disclosed))
	var flaw struct {
		Identifier string `json:"identifier"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &flaw); err != nil || got.Code != http.StatusCreated {
		t.Fatalf("recording answered %d: %s", got.Code, got.Body.String())
	}
	if code := w.r.Alias(t, http.MethodPut, flaw.Identifier, alias); code != http.StatusNoContent {
		t.Fatalf("naming it %s answered %d", alias, code)
	}
	return flaw.Identifier
}

// reportedElsewhere is a scan of another product reporting this.
func (w *rematchedWorld) reportedElsewhere(t *testing.T, reported ...finding.Reported) {
	t.Helper()
	w.scans++
	w.r.ScanAt(t, httpapitest.Build{Product: "theirs", BranchOrTag: "master", Variant: "broadcom"},
		fmt.Sprintf("elsewhere-%d", w.scans), curlIn, reported)
}

// notAffected is where an issue is said not to affect the product: each build
// of these whose OpenVEX says so as the API answers it, and each document anybody
// may fetch, written now, that does.
func (w *rematchedWorld) notAffected(t *testing.T, issue string, builds ...string) []string {
	t.Helper()
	var where []string
	says := func(doc []byte) bool {
		var out struct {
			Statements []struct {
				Vulnerability struct {
					Name string `json:"name"`
				} `json:"vulnerability"`
				Status string `json:"status"`
			} `json:"statements"`
			Vulnerabilities []struct {
				CVE    string `json:"cve"`
				Status struct {
					NotAffected []string `json:"known_not_affected"`
				} `json:"product_status"`
			} `json:"vulnerabilities"`
		}
		if err := json.Unmarshal(doc, &out); err != nil {
			t.Fatal(err)
		}
		for _, one := range out.Statements {
			if one.Vulnerability.Name == issue && one.Status == "not_affected" {
				return true
			}
		}
		for _, one := range out.Vulnerabilities {
			if one.CVE == issue && len(one.Status.NotAffected) > 0 {
				return true
			}
		}
		return false
	}
	for _, build := range builds {
		got := httpapitest.AsPerson(t, w.r, "triager", http.MethodGet,
			"/v1/products/mine/branches-and-tags/"+build+"/variants/broadcom/vex", "")
		if got.Code != http.StatusOK {
			t.Fatalf("%s's OpenVEX answered %d: %s", build, got.Code, got.Body.String())
		}
		if says(got.Body.Bytes()) {
			where = append(where, build)
		}
	}
	db := w.r.DB.DB
	products := catalog.NewStore(db)
	mine, err := products.ProductByName(t.Context(), "mine")
	if err != nil {
		t.Fatal(err)
	}
	if err := products.SetPublishes(t.Context(), mine.ID, true); err != nil {
		t.Fatal(err)
	}
	const base = "https://psirt.example.test"
	pass := publish.NewPass(db, publish.NewGenerator(db,
		publisher.Named{Name: "Example", Namespace: base}, base), "test", slog.New(slog.DiscardHandler))
	if _, err := pass.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
	anybody, documents := access.Published([]int64{mine.ID}), publish.NewStore(db)
	listed, err := documents.Listed(t.Context(), anybody, "all")
	if err != nil {
		t.Fatal(err)
	}
	for _, one := range listed {
		doc, err := documents.At(t.Context(), anybody, one.Path, "all")
		if err != nil {
			t.Fatal(err)
		}
		if says([]byte(doc.Body)) {
			where = append(where, string(one.Kind)+" "+strings.TrimSuffix(one.Path[strings.LastIndex(one.Path, "/")+1:], ".json"))
		}
	}
	slices.Sort(where)
	return where
}

// saidOf is where an answer about one issue in these builds is published.
func saidOf(t *testing.T, w *rematchedWorld, what, issue string, builds []string, want bool) {
	t.Helper()
	got := w.notAffected(t, issue, builds...)
	if !want && len(got) != 0 {
		t.Errorf("%s: %s is published as not affected at %v, want nowhere", what, issue, got)
	}
	// In a build's own OpenVEX, its public one, and CSAF.
	if want && len(got) != 3 {
		t.Errorf("%s: %s is published as not affected at %v, want master, its public OpenVEX and CSAF", what, issue, got)
	}
}

// An issue joined to a flaw recorded in a shipped release by a scan of another
// product is published as not affected by no document once that scan is
// applied, with no scan of the product in between, and whoever proposed the
// answer reads why. An issue the same scan does not join keeps its answer.
func TestAMergeWithARecordedFlawPublishesNoAnswer(t *testing.T) {
	eachStanding(t, func(t *testing.T, w *rematchedWorld) {
		builds := []string{"202611", "master"}
		w.tag(t, "202611", curlIn)
		w.r.Scan(t, "answered", curlIn, []finding.Reported{w.kind.covers(answeredCVE), w.kind.covers(untouchedCVE)})
		decision := w.agreed(t, "mine", 2)
		w.recorded(t, "202611", flawsOther, true)
		saidOf(t, w, "recorded under another name", answeredCVE, builds, true)

		w.reportedElsewhere(t, w.kind.covers(answeredCVE, flawsOther), w.kind.covers(untouchedCVE, "GHSA-2222-3333-4444"))
		saidOf(t, w, "joined", answeredCVE, builds, false)
		saidOf(t, w, "joined", untouchedCVE, builds, true)

		if because := recantedBy(t, w.r, "triager", "mine", decision); !slices.Equal(because, []string{"", "match"}) {
			t.Errorf("the answers read as withdrawn by %q, want the joined one alone, by the match", because)
		}
	})
}

// recantedBy is what withdrew each answer of a correction, sorted, empty for
// one that stands.
func recantedBy(t *testing.T, r *httpapitest.Reach, who, product string, decision int64) []string {
	t.Helper()
	var listed struct {
		Items []struct {
			DecisionOccurrence struct {
				DecisionID int64 `json:"decision_id"`
			} `json:"decision_occurrence"`
			RecantedBy string `json:"recanted_by"`
		} `json:"items"`
	}
	httpapitest.Read(t, r, who, "/v1/decision-occurrences?product="+product, &listed)
	out := []string{}
	for _, one := range listed.Items {
		if one.DecisionOccurrence.DecisionID == decision {
			out = append(out, one.RecantedBy)
		}
	}
	slices.Sort(out)
	return out
}

// Two scanned issues joined in a build that held both is one finding there,
// matched every way either was: an answer about the one is withdrawn where the
// other was matched on the package itself.
func TestAMergeWithAMatchOnThePackageItselfPublishesNoAnswer(t *testing.T) {
	eachStanding(t, func(t *testing.T, w *rematchedWorld) {
		// The covered one opens first, so it is the finding that stays.
		w.r.Scan(t, "first", curlIn, []finding.Reported{w.kind.covers(answeredCVE)})
		w.r.Scan(t, "answered", curlIn, []finding.Reported{w.kind.covers(answeredCVE), w.kind.covers(untouchedCVE),
			{Issue: finding.Named{Identifier: flawsOther, Severity: "high"}, Component: curl8}})
		w.agreed(t, "mine", 2)
		saidOf(t, w, "agreed", answeredCVE, []string{"master"}, true)
		w.reportedElsewhere(t, w.kind.covers(answeredCVE, flawsOther))
		saidOf(t, w, "joined", answeredCVE, []string{"master"}, false)
		saidOf(t, w, "joined", untouchedCVE, []string{"master"}, true)
	})
}

// Two issues matched under two different names, joined in a build that held
// both, are one finding matched under both: more than the correction names.
func TestAMergeOfMatchesUnderTwoNamesPublishesNoAnswer(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		w := &rematchedWorld{r: r, kind: standingKinds[0]}
		// The covered one opens first, so it is the finding that stays.
		w.r.Scan(t, "first", curlIn, []finding.Reported{w.kind.covers(answeredCVE)})
		w.r.Scan(t, "answered", curlIn, []finding.Reported{w.kind.covers(answeredCVE),
			{Issue: finding.Named{Identifier: flawsOther, Severity: "high"}, Component: curl8, MatchedNames: "acme:curl"}})
		w.agreed(t, "mine", 1)
		saidOf(t, w, "agreed", answeredCVE, []string{"master"}, true)
		w.reportedElsewhere(t, w.kind.covers(answeredCVE, flawsOther))
		saidOf(t, w, "joined", answeredCVE, []string{"master"}, false)
	})
}

// wrapOnly is a build holding no curl.
func wrapOnly() graph.Snapshot {
	wrap := graph.Described{Purl: "pkg:generic/wrap@1", Name: "wrap", Version: "1"}
	return graph.Snapshot{Root: httpapitest.SeededRoot, Components: []graph.Described{wrap},
		Dependencies: []graph.Dependency{{Parent: httpapitest.SeededRoot, Child: wrap}}}
}

// A scan joining an answered issue to one its own build held judges that build
// by what the scan reports. The match it replaces withdraws nothing, one a run
// that recorded no sources wrote among them, and a match on the package itself
// it reports withdraws.
func TestAScanJoiningIssuesIsJudgedByWhatItReports(t *testing.T) {
	onItself := finding.Reported{Issue: finding.Named{Identifier: flawsOther, Severity: "high"}, Component: curl8}
	for _, c := range []struct {
		name     string
		ships    graph.Snapshot
		reports  func(k standingKind) finding.Reported
		unread   bool
		recanted []string
		// said is how many places publish the answer: master's OpenVEX, each
		// build's public one, and CSAF.
		said int
	}{
		{"the package dropped", wrapOnly(), func(standingKind) finding.Reported {
			return finding.Reported{Issue: finding.Named{Identifier: answeredCVE, Aliases: []string{flawsOther}, Severity: "high"},
				Component: wrapOnly().Components[0]}
		}, false, []string{""}, 3},
		{"matched the way the correction names", curlIn, func(k standingKind) finding.Reported {
			return k.covers(answeredCVE, flawsOther)
		}, false, []string{""}, 4},
		{"no sources recorded before", curlIn, func(k standingKind) finding.Reported {
			return k.covers(answeredCVE, flawsOther)
		}, true, []string{""}, 4},
		{"matched on the package itself", curlIn, func(standingKind) finding.Reported {
			return finding.Reported{Issue: finding.Named{Identifier: answeredCVE, Aliases: []string{flawsOther}, Severity: "high"},
				Component: curl8}
		}, false, []string{"match"}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			eachStanding(t, func(t *testing.T, w *rematchedWorld) {
				w.tag(t, "202611", curlIn)
				shipped := httpapitest.Build{Product: "mine", BranchOrTag: "202611", Variant: "broadcom"}
				w.r.ScanAt(t, shipped, "held", curlIn, []finding.Reported{onItself})
				w.r.Scan(t, "answered", curlIn, []finding.Reported{w.kind.covers(answeredCVE)})
				decision := w.agreed(t, "mine", 1)
				if c.unread {
					if _, err := w.r.DB.NewUpdate().Table("scan_run").Set(`"sources_recorded" = ?`, false).
						Where("1 = 1").Exec(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				w.r.ScanAt(t, shipped, "joining", c.ships, []finding.Reported{c.reports(w.kind)})
				// One row, so an answer is neither withdrawn nor written again.
				if because := recantedBy(t, w.r, "triager", "mine", decision); !slices.Equal(because, c.recanted) {
					t.Errorf("the answers read as withdrawn by %q, want %q", because, c.recanted)
				}
				if got := w.notAffected(t, answeredCVE, "master"); len(got) != c.said {
					t.Errorf("published as not affected at %v, want %d places", got, c.said)
				}
			})
		})
	}
}

// A merge bringing a standing incident onto an answered issue withdraws the
// answer in the product the incident stands in, and no document publishes it.
// The incident is through another package, so no match withdraws it. The same
// rule keeps its answer in a product with no incident, and its answer about an
// issue the merge does not touch.
func TestAMergeBringingAnIncidentPublishesNoAnswer(t *testing.T) {
	eachStanding(t, func(t *testing.T, w *rematchedWorld) {
		wrap := wrapOnly()
		w.tag(t, "202611", wrap)
		w.r.ScanAt(t, httpapitest.Build{Product: "mine", BranchOrTag: "202611", Variant: "broadcom"}, "attacked", wrap,
			[]finding.Reported{{Issue: finding.Named{Identifier: flawsOther, Severity: "high"}, Component: wrap.Components[0]}})
		w.r.Scan(t, "answered", curlIn, []finding.Reported{w.kind.covers(answeredCVE), w.kind.covers(untouchedCVE)})
		decision := w.agreed(t, "mine", 2)
		w.grantedInTheirs(t, "triager", "reviewer")
		w.reportedElsewhere(t, w.kind.covers(answeredCVE))
		elsewhere := w.agreed(t, "theirs", 1)
		w.r.AttackedThrough(t, flawsOther, time.Now().Add(-time.Hour))
		saidOf(t, w, "attacked under another name", answeredCVE, []string{"master"}, true)

		stamp := stampHeld(t, w.r, decision)
		w.reportedElsewhere(t, w.kind.covers(answeredCVE, flawsOther))
		saidOf(t, w, "joined", answeredCVE, []string{"master"}, false)
		saidOf(t, w, "joined", untouchedCVE, []string{"master"}, true)
		if because := recantedBy(t, w.r, "triager", "mine", decision); !slices.Equal(because, []string{"", "incident"}) {
			t.Errorf("the answers read as withdrawn by %q, want the joined one alone, by the incident", because)
		}
		if because := recantedBy(t, w.r, "triager", "theirs", elsewhere); !slices.Equal(because, []string{""}) {
			t.Errorf("the other product's answer reads as withdrawn by %q, want it standing", because)
		}
		if stampHeld(t, w.r, decision) == stamp {
			t.Error("the merge left the correction's stamp, so a pass beside it loses no race")
		}
		// A pass brings nothing back.
		build := w.r.BuildOf(t, httpapitest.SeededBuild)
		if _, err := triage.NewStore(w.r.DB.DB).AnswerBySource(t.Context(), build); err != nil {
			t.Fatal(err)
		}
		saidOf(t, w, "a pass later", answeredCVE, []string{"master"}, false)
	})
}

// A merge of two issues matched the way the correction names, in a build that
// held both, withdraws nothing and leaves one answer standing.
func TestAMergeOfTwoAnsweredIssuesKeepsAnAnswer(t *testing.T) {
	eachStanding(t, func(t *testing.T, w *rematchedWorld) {
		w.r.Scan(t, "answered", curlIn, []finding.Reported{w.kind.covers(answeredCVE), w.kind.covers(flawsOther)})
		decision := w.agreed(t, "mine", 2)
		w.reportedElsewhere(t, w.kind.covers(answeredCVE, flawsOther))
		saidOf(t, w, "joined", answeredCVE, []string{"master"}, true)
		live, err := w.r.DB.NewSelect().Table("decision_occurrence").Where(`"decision_id" = ?`, decision).
			Where(`"live_key" IS NOT NULL`).Count(t.Context())
		if err != nil || live != 1 {
			t.Errorf("%d answers stand at the one occurrence (%v), want one", live, err)
		}
	})
}

// curlUnder is a build shipping curl beneath another component, a place of its
// own.
func curlUnder() graph.Snapshot {
	wrap := graph.Described{Purl: "pkg:generic/wrap@1", Name: "wrap", Version: "1"}
	return graph.Snapshot{Root: httpapitest.SeededRoot, Components: []graph.Described{wrap, curl8},
		Dependencies: []graph.Dependency{{Parent: httpapitest.SeededRoot, Child: wrap}, {Parent: wrap, Child: curl8}}}
}

// widened makes these the releases a flaw affects.
func (w *rematchedWorld) widened(t *testing.T, issue string, tags ...string) {
	t.Helper()
	var builds []string
	for _, tag := range tags {
		builds = append(builds, fmt.Sprintf(`{"branch_or_tag":%q,"variant":"broadcom"}`, tag))
	}
	got := httpapitest.AsPerson(t, w.r, "private-triage", http.MethodPut, "/v1/products/mine/issues/"+issue+"/builds",
		`{"builds":[`+strings.Join(builds, ",")+`]}`)
	if got.Code != http.StatusOK {
		t.Fatalf("widening %s answered %d: %s", issue, got.Code, got.Body.String())
	}
}

// stampHeld is the stamp a decision holds.
func stampHeld(t *testing.T, r *httpapitest.Reach, decision int64) int {
	t.Helper()
	held, err := finding.DecisionStamps(t.Context(), r.DB.DB, []int64{decision})
	if err != nil {
		t.Fatal(err)
	}
	return held[decision]
}

// A recorded flaw widened to a release holding curl where a correction answered
// the issue, in a build that no longer reports it, is published as not affected
// by no document, and whoever proposed the answer is told. Widening another flaw
// to the same release withdraws nothing.
func TestAFlawWidenedToAnAnsweredPlacePublishesNoAnswer(t *testing.T) {
	eachStanding(t, func(t *testing.T, w *rematchedWorld) {
		w.tag(t, "202605", curlIn)
		w.tag(t, "202611", curlUnder())
		w.recorded(t, "202611", answeredCVE, true)
		other := w.recorded(t, "202611", flawsOther, true)
		w.r.Scan(t, "answered", curlIn, []finding.Reported{w.kind.covers(answeredCVE), w.kind.covers(untouchedCVE)})
		decision := w.agreed(t, "mine", 2)
		w.r.Scan(t, "gone", curlIn, []finding.Reported{w.kind.covers(untouchedCVE)})

		w.widened(t, other, "202611", "202605")
		if because := recantedBy(t, w.r, "triager", "mine", decision); !slices.Equal(because, []string{"", ""}) {
			t.Errorf("widening another flaw leaves the answers withdrawn by %q, want none", because)
		}
		if told := w.r.Told(t, "triager", "decision-lapsed"); len(told) != 0 {
			t.Errorf("widening another flaw told the proposer %q", told)
		}

		stamp := stampHeld(t, w.r, decision)
		w.widened(t, answeredCVE, "202611", "202605")
		if stampHeld(t, w.r, decision) == stamp {
			t.Error("the widening withdrew an answer and left the correction's stamp, so a writer beside it loses no race")
		}
		saidOf(t, w, "widened", answeredCVE, []string{"202605", "202611", "master"}, false)
		saidOf(t, w, "widened", untouchedCVE, []string{"202605", "202611", "master"}, true)
		if because := recantedBy(t, w.r, "triager", "mine", decision); !slices.Equal(because, []string{"", "match"}) {
			t.Errorf("widening leaves the answers withdrawn by %q, want one, by the match", because)
		}
		told := w.r.Told(t, "triager", "decision-lapsed")
		if len(told) != 1 || !strings.Contains(told[0], "no longer matched only the way the correction names") {
			t.Errorf("the proposer was told %q, want once, why", told)
		}
	})
}

// grantedInTheirs gives people triage on disclosed work in the other product.
func (w *rematchedWorld) grantedInTheirs(t *testing.T, people ...string) {
	t.Helper()
	theirs, err := catalog.NewStore(w.r.DB.DB).ProductByName(t.Context(), "theirs")
	if err != nil {
		t.Fatal(err)
	}
	rights := access.NewStore(w.r.DB.DB)
	for _, who := range people {
		person, err := rights.Resolve(t.Context(), who)
		if err != nil {
			t.Fatal(err)
		}
		if err := rights.GrantRole(t.Context(), person.ID, theirs.ID, access.PublicTriage); err != nil {
			t.Fatal(err)
		}
	}
}

// An answer withdrawn by a merge with an undisclosed flaw says nothing of the
// flaw to somebody who does not read undisclosed work: the decision reads as it
// does for any match, neither naming the flaw nor its release. The same rule in a
// product holding no such flaw keeps its answer.
func TestAnUndisclosedFlawWithdrawsWithoutSayingSo(t *testing.T) {
	eachStanding(t, func(t *testing.T, w *rematchedWorld) {
		w.tag(t, "202611", curlIn)
		w.r.Scan(t, "answered", curlIn, []finding.Reported{w.kind.covers(answeredCVE)})
		decision := w.agreed(t, "mine", 1)
		w.grantedInTheirs(t, "triager", "reviewer")
		w.reportedElsewhere(t, w.kind.covers(answeredCVE))
		elsewhere := w.agreed(t, "theirs", 1)
		flaw := w.recorded(t, "202611", flawsOther, false)
		w.reportedElsewhere(t, w.kind.covers(answeredCVE, flawsOther))

		saidOf(t, w, "joined", answeredCVE, []string{"202611", "master"}, false)
		if because := recantedBy(t, w.r, "triager", "theirs", elsewhere); !slices.Equal(because, []string{""}) {
			t.Errorf("the other product's answer reads as withdrawn by %q, want it standing", because)
		}
		if because := recantedBy(t, w.r, "triager", "mine", decision); !slices.Equal(because, []string{"match"}) {
			t.Errorf("the answer reads as withdrawn by %q, want the match", because)
		}
		const mine = "/v1/products/mine/branches-and-tags/"
		for _, path := range []string{
			fmt.Sprintf("/v1/decisions/%d", decision), "/v1/my-decisions", "/v1/notifications",
			"/v1/decision-occurrences?product=mine",
			mine + "master/variants/broadcom/findings/" + answeredCVE + "/components/curl",
			mine + "master/variants/broadcom/vex", mine + "202611/variants/broadcom/vex",
		} {
			got := httpapitest.AsPerson(t, w.r, "triager", http.MethodGet, path, "")
			if got.Code != http.StatusOK {
				t.Errorf("%s answered %d: %s", path, got.Code, got.Body.String())
			}
			for _, secret := range []string{flaw, "reads past its buffer", "by hand"} {
				if strings.Contains(got.Body.String(), secret) {
					t.Errorf("%s says %q to a reader of disclosed work alone: %s", path, secret, got.Body.String())
				}
			}
		}
	})
}

// An approval of an answer and a recorded flaw of its issue widened to the place
// it answers, at once, leave no answer: each lands inside the other. A pass is
// no rival, because a flaw is widened only where no scan holds the issue open.
func TestAnApprovalAndAWideningAtOnceLeaveNoAnswer(t *testing.T) {
	for _, order := range []struct {
		name       string
		wideningIn bool
	}{
		{"widening inside the approval", true},
		{"approval inside the widening", false},
	} {
		t.Run(order.name, func(t *testing.T) {
			eachStanding(t, func(t *testing.T, w *rematchedWorld) {
				w.tag(t, "202605", curlIn)
				w.tag(t, "202611", curlUnder())
				w.recorded(t, "202611", answeredCVE, true)
				w.r.Scan(t, "answered", curlIn, []finding.Reported{w.kind.covers(answeredCVE), w.kind.covers(untouchedCVE)})
				decision := w.proposed(t, "mine", 2)
				w.r.Scan(t, "gone", curlIn, []finding.Reported{w.kind.covers(untouchedCVE)})

				db := w.r.DB
				var builds []struct {
					ID   int64  `bun:"id"`
					Name string `bun:"name"`
				}
				if err := db.NewSelect().TableExpr(`"build" AS "b"`).
					Join(`JOIN "branch_or_tag" AS "st" ON "st"."id" = "b"."branch_or_tag_id"`).
					ColumnExpr(`"b"."id", "st"."name"`).Scan(t.Context(), &builds); err != nil {
					t.Fatal(err)
				}
				at := map[string]int64{}
				for _, one := range builds {
					at[one.Name] = one.ID
				}
				mine, err := catalog.NewStore(db.DB).ProductByName(t.Context(), "mine")
				if err != nil {
					t.Fatal(err)
				}
				who, err := access.NewStore(db.DB).Resolve(t.Context(), "private-triage")
				if err != nil {
					t.Fatal(err)
				}
				reviewer, err := access.NewStore(db.DB).Resolve(t.Context(), "reviewer")
				if err != nil {
					t.Fatal(err)
				}
				issue, err := finding.NewVulnerabilities(db.DB).ByName(t.Context(), answeredCVE)
				if err != nil {
					t.Fatal(err)
				}
				widen := func(ctx context.Context, on *bun.DB) error {
					_, err := finding.NewStore(on).Affects(ctx, who, mine.ID, issue,
						[]int64{at["202611"], at["202605"]}, "")
					return err
				}
				approve := func(ctx context.Context, on *bun.DB) error {
					_, err := triage.NewStore(on).ApproveDecision(ctx, reviewer, decision, "", nil, "")
					return err
				}
				outer, inner := widen, approve
				if order.wideningIn {
					outer, inner = approve, widen
				}
				hooked, rival := dbtest.RivalAfterRead(t, db, "source_correction", "decision_occurrence", 5*time.Second,
					func() error { return inner(context.Background(), db.DB) })
				// An approval whose rows moved under it is refused, to be read
				// again; the widening goes through either way.
				outcome := map[bool]error{}
				outcome[order.wideningIn] = outer(t.Context(), hooked)
				outcome[!order.wideningIn] = rival()
				if err := outcome[true]; err != nil && !refusal.In(err) {
					t.Fatalf("the approval: %v", err)
				}
				if err := outcome[false]; err != nil {
					t.Fatalf("the widening: %v", err)
				}
				live, err := db.NewSelect().TableExpr(finding.DecisionOccurrences).
					Where(`"de"."decision_id" = ?`, decision).Where(`"dv"."issue_id" = ?`, issue).
					Where(`"de"."live_key" IS NOT NULL`).Count(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if live != 0 {
					t.Errorf("%d answers stand at a place a flaw was recorded", live)
				}
			})
		})
	}
}
