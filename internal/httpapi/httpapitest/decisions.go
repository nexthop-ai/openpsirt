// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package httpapitest

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/queue"
	"github.com/nexthop-ai/openpsirt/internal/sbom"
	"github.com/nexthop-ai/openpsirt/internal/setting"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

// ScannedTwoIssues is a build whose one component carries two issues that
// look nothing alike: one exploited, high and fixable, one low with no fix and
// a driver in its description. The shape a bulk decision's outliers are read from.
func (r *Reach) ScannedTwoIssues(t *testing.T) {
	t.Helper()
	r.ScannedTwoIssuesArguing(t, "two-issues", nil)
}

// ScannedTwoIssuesArguing is the same build on a scan of its own, carrying
// what the build argues about what it ships.
func (r *Reach) ScannedTwoIssuesArguing(t *testing.T, hash string, claims []sbom.Suppression) {
	t.Helper()
	kernel := graph.Described{
		Purl: "pkg:deb/debian/linux-image@5.10", Name: "linux-image", Version: "5.10",
	}
	build, scan := r.Shipped(t, SeededBuild, hash, graph.Snapshot{
		Root:         SeededRoot,
		Components:   []graph.Described{kernel},
		Dependencies: []graph.Dependency{{Parent: SeededRoot, Child: kernel}},
	})
	r.Argued(t, build, scan, claims)
	r.Ran(t, build, []finding.Reported{
		{
			Issue: finding.Named{
				Identifier: "CVE-2026-9999", Severity: "high",
				Description: "A crafted packet writes past the end of a buffer in the netfilter connection tracker.",
				Exploited:   true, Score: 8.1,
			},
			Component: kernel, FixState: finding.FixedUpstream, FixedIn: "5.10.0-27",
		},
		{
			Issue: finding.Named{
				Identifier: "CVE-2026-1000", Severity: "low",
				Description: "Race in a joystick driver.",
				Score:       3.1,
			},
			Component: kernel, FixState: finding.NoFix,
		},
	})
}

// Claimed records one decision about a finding through the API and returns
// it with the rows it wrote.
func (r *Reach) Claimed(t *testing.T, who, vulnerability, component, body string) (decision int64, ids []int64) {
	t.Helper()
	_, decision, ids = r.decided(t, who, fmt.Sprintf("/v1/products/mine/branches-and-tags/master/variants/broadcom"+
		"/findings/%s/components/%s/decision", vulnerability, component), body)
	return decision, ids
}

// decided posts a decision as who to path, failing the test unless it is
// recorded, and answers with the row the response names, the decision and
// every row it wrote.
func (r *Reach) decided(t *testing.T, who, path, body string) (row, decision int64, ids []int64) {
	t.Helper()
	got := AsPerson(t, r, who, http.MethodPost, path, body)
	if got.Code != http.StatusCreated {
		t.Fatalf("deciding answered %d: %s", got.Code, got.Body.String())
	}
	var out struct {
		ID         int64   `json:"id"`
		DecisionID int64   `json:"decision_id"`
		IDs        []int64 `json:"ids"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v (%s)", err, got.Body.String())
	}
	if out.DecisionID == 0 {
		t.Fatalf("a decision came back without its identifier: %s", got.Body.String())
	}
	return out.ID, out.DecisionID, out.IDs
}

// BulkDecided records one decision as who over the issues body names at a
// component of the scanned build, and answers with the decision and the rows
// it wrote.
func (r *Reach) BulkDecided(t *testing.T, who, component, body string) (decision int64, ids []int64) {
	t.Helper()
	_, decision, ids = r.decided(t, who, "/v1/products/mine/branches-and-tags/master/variants/broadcom"+
		"/components/"+component+"/bulk-decision", body)
	return decision, ids
}

const Dismissal = `{"outcome":"not-applicable","justification":"vulnerable_code_not_present",` +
	`"reasoning":"The driver is not built for this image."}`

// AgreedThenLapsed decides one issue across the whole curl fold, has it agreed
// to, then moves the code under it — which is what makes a decision lapse. It
// answers with the decision whose rows are now lapsed.
func (r *Reach) AgreedThenLapsed(t *testing.T) int64 {
	t.Helper()
	ctx := t.Context()
	// One decision over the fold: two packages, two occurrences, one decision.
	decision, ids := r.BulkDecided(t, "triager", "libcurl4t64",
		`{"vulnerabilities":["CVE-2026-CURL1"],"outcome":"not-applicable",`+
			`"justification":"vulnerable_code_cannot_be_controlled_by_adversary",`+
			`"selected_by":"the transfer path",`+
			`"reasoning":"Nothing an attacker sends reaches the transfer path."}`)
	if len(ids) != 2 {
		t.Fatalf("the decision covers %d occurrences, want the two of the fold", len(ids))
	}
	r.Agreed(t, decision)

	// The code moves under them, which is what a lapse is.
	r.CurlMovedTo(t, "8.6.0")
	lapsed, err := r.DB.DB.NewSelect().Table("decision_occurrence").
		Where(`"decision_id" = ?`, decision).Where(`"state" = ?`, "lapsed").Count(ctx)
	if err != nil || lapsed != 2 {
		t.Fatalf("%d rows of the decision lapsed (err %v), want both", lapsed, err)
	}

	return decision
}

// AgreedAcrossTheFold decides one issue over the curl fold with the reason
// given, has it agreed to, and answers with the decision.
func (r *Reach) AgreedAcrossTheFold(t *testing.T, issue, justification string) int64 {
	t.Helper()
	decision, _ := r.BulkDecided(t, "triager", "libcurl4t64",
		fmt.Sprintf(`{"vulnerabilities":[%q],"outcome":"not-applicable",`+
			`"justification":%q,"selected_by":"the transfer path",`+
			`"reasoning":"Judged at 8.4.0."}`, issue, justification))
	r.Agreed(t, decision)
	return decision
}

// Agreed has the reviewer agree to a decision.
func (r *Reach) Agreed(t *testing.T, decision int64) {
	t.Helper()
	r.AgreedBy(t, "reviewer", decision)
}

// AgreedBy is one person agreeing to a decision, failing the test where the
// approval is refused.
func (r *Reach) AgreedBy(t *testing.T, who string, decision int64) {
	t.Helper()
	if ok := AsPerson(t, r, who, http.MethodPost,
		fmt.Sprintf("/v1/decisions/%d/approval", decision), `{}`); ok.Code != http.StatusOK {
		t.Fatalf("%s approving answered %d: %s", who, ok.Code, ok.Body.String())
	}
}

// CurlMovedTo moves curl to a new upstream version and sweeps every build, which
// is what lapses the decisions made about the old one.
func (r *Reach) CurlMovedTo(t *testing.T, upstream string) {
	t.Helper()
	r.MovedTo(t, "%curl%", upstream)
}

// MovedTo moves every component whose name is like nameLike to a new upstream
// version and sweeps every build, which is what lapses the decisions made
// about the old one.
func (r *Reach) MovedTo(t *testing.T, nameLike, upstream string) {
	t.Helper()
	ctx := t.Context()
	if _, err := r.DB.DB.NewUpdate().Table("component").
		Set(`"version" = ?`, upstream+"-1").Set(`"upstream_version" = ?`, upstream).
		Where(`"name" LIKE ?`, nameLike).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	var buildIDs []int64
	if err := r.DB.DB.NewSelect().TableExpr(`"build" AS "t"`).
		ColumnExpr(`"t"."id"`).Scan(ctx, &buildIDs); err != nil {
		t.Fatal(err)
	}
	store := triage.NewStore(r.DB.DB)
	for _, build := range buildIDs {
		if _, err := store.Lapse(ctx, build); err != nil {
			t.Fatal(err)
		}
	}
}

// Rated records a rating of CVE-2026-CURL1 here, has the reviewer agree where it
// waits, and answers the assessment.
func (r *Reach) Rated(t *testing.T, severity string) int64 {
	t.Helper()
	made := AsPerson(t, r, "triager", http.MethodPost,
		"/v1/products/mine/issues/CVE-2026-CURL1/assessment",
		`{"severity":"`+severity+`","reasoning":"How we use it."}`)
	if made.Code != http.StatusCreated {
		t.Fatalf("rating answered %d: %s", made.Code, made.Body.String())
	}
	var decision struct {
		ID            int64 `json:"id"`
		NeedsApproval bool  `json:"needs_approval"`
	}
	if err := json.Unmarshal(made.Body.Bytes(), &decision); err != nil {
		t.Fatal(err)
	}
	if decision.NeedsApproval {
		if ok := AsPerson(t, r, "reviewer", http.MethodPost,
			fmt.Sprintf("/v1/assessments/%d/agreement", decision.ID), ""); ok.Code >= 300 {
			t.Fatalf("agreeing to the rating answered %d: %s", ok.Code, ok.Body.String())
		}
	}
	return decision.ID
}

// StateOfDecision reads the state of one row of a decision.
func (r *Reach) StateOfDecision(t *testing.T, decision int64) string {
	t.Helper()
	var state string
	if err := r.DB.DB.NewSelect().Table("decision_occurrence").Column("state").
		Where(`"decision_id" = ?`, decision).Limit(1).Scan(t.Context(), &state); err != nil {
		t.Fatal(err)
	}
	return state
}

// LimitsOf sets the two issue limits.
func (r *Reach) LimitsOf(t *testing.T, review, agreed string) {
	t.Helper()
	for key, value := range map[string]string{
		setting.ReviewIssues: review, setting.AgreedIssues: agreed,
	} {
		if got := AsPerson(t, r, "admin", http.MethodPut, "/v1/settings/"+key,
			`{"value":"`+value+`"}`); got.Code != http.StatusNoContent {
			t.Fatalf("setting %s answered %d: %s", key, got.Code, got.Body.String())
		}
	}
}

// TwoOccurrencesOf is the occurrences one issue sits at in the seeded build.
func (r *Reach) TwoOccurrencesOf(t *testing.T, vulnerability string) []string {
	t.Helper()
	r.ScannedAtTwoOccurrences(t)
	var found struct {
		Occurrences []struct {
			Occurrence string `json:"occurrence"`
		} `json:"occurrences"`
	}
	Read(t, r, "triager", FindingAt(vulnerability), &found)
	if len(found.Occurrences) < 2 {
		t.Fatalf("the fixture holds this issue at %d occurrences, so there is nothing to prove",
			len(found.Occurrences))
	}
	out := make([]string, 0, len(found.Occurrences))
	for _, one := range found.Occurrences {
		out = append(out, one.Occurrence)
	}
	return out
}

// AgreedAt records a decision about one occurrence and has a second person agree.
func (r *Reach) AgreedAt(t *testing.T, occurrence, body string) {
	t.Helper()
	made := AsPerson(t, r, "triager", http.MethodPost,
		"/v1/products/mine/branches-and-tags/master/variants/broadcom"+
			"/findings/CVE-2026-9999/occurrences/"+occurrence+"/decision", body)
	if made.Code != http.StatusCreated {
		t.Fatalf("deciding an occurrence answered %d: %s", made.Code, made.Body.String())
	}
	var decision struct {
		DecisionID int64 `json:"decision_id"`
	}
	if err := json.Unmarshal(made.Body.Bytes(), &decision); err != nil {
		t.Fatal(err)
	}
	r.Agreed(t, decision.DecisionID)
}

// StandsOn is what the comparison says stands about one still-present row.
func (r *Reach) StandsOn(t *testing.T, vulnerability string) (string, string) {
	t.Helper()
	var out struct {
		Still []struct {
			Vulnerability string `json:"vulnerability"`
			Outcome       string `json:"outcome"`
			Justification string `json:"justification"`
		} `json:"still_present"`
	}
	Read(t, r, "private-triage",
		"/v1/products/mine/comparison?from=master&from_variant=broadcom"+
			"&to=master&to_variant=broadcom&include_undisclosed=true", &out)
	for _, row := range out.Still {
		if row.Vulnerability == vulnerability {
			return row.Outcome, row.Justification
		}
	}
	t.Fatalf("%s is not in the comparison", vulnerability)
	return "", ""
}

// Each of these is wrong because nothing has happened, which is the
// one thing no message driven by an event can report — so each is derived by
// the sweep and each clears by the thing finally happening.

// Aged moves a decision's rows back in time, which is how a threshold measured in
// days is tested without waiting days.
func (r *Reach) Aged(t *testing.T, decision int64, column string, when time.Time) {
	t.Helper()
	if _, err := r.DB.DB.NewUpdate().Table("decision_occurrence").
		Set("? = ?", bun.Ident(column), when).
		Where(`"decision_id" = ?`, decision).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Told is what somebody has been told, of one kind, without running the sweep.
//
// Apart from alerts because these two are events: they were written when
// somebody acted, and driving the condition pass to read them would say the
// sweep had something to do with it.
func (r *Reach) Told(t *testing.T, who, kind string) []string {
	t.Helper()
	var waiting struct {
		Items []struct {
			Kind string `json:"kind"`
			Body string `json:"body"`
		} `json:"items"`
	}
	Read(t, r, who, "/v1/notifications", &waiting)
	var about []string
	for _, one := range waiting.Items {
		if one.Kind == kind {
			about = append(about, one.Body)
		}
	}
	return about
}

// Became is what somebody's own page says happened to what they proposed.
func (r *Reach) Became(t *testing.T, who string) []becameRow {
	t.Helper()
	var out struct {
		Items []becameRow `json:"items"`
	}
	Read(t, r, who, "/v1/my-decisions", &out)
	return out.Items
}

type becameRow struct {
	Decision struct {
		ID int64 `json:"id"`
	} `json:"decision"`
	Happened string `json:"happened"`
	When     string `json:"when"`
	By       string `json:"by"`
}

// AgreedTo has a second person agree to what the advisory at this path says,
// which is what an issuance asks for.
//
// private-dispatcher holds private triage on the one product and did not start
// any of these advisories, which is the pair of things agreeing asks of
// somebody.
func AgreedTo(t *testing.T, r *Reach, at string) {
	t.Helper()
	if got := AsPerson(t, r, "private-dispatcher", http.MethodPost,
		at+"/approval", AgreeingTo(t, r, "private-dispatcher", at)); got.Code != http.StatusCreated {
		t.Fatalf("agreeing to the advisory at %s answered %d: %s",
			at, got.Code, got.Body.String())
	}
}

// AgreeingTo is the body agreeing to the advisory at the address given takes:
// the edition it says now, as the person named reads it.
func AgreeingTo(t *testing.T, r *Reach, who, at string) string {
	t.Helper()
	var read struct {
		Edition int `json:"edition"`
	}
	Read(t, r, who, at, &read)
	return fmt.Sprintf(`{"edition":%d}`, read.Edition)
}

// Reported records a vulnerability report saying this and returns its
// reference.
func (r *Reach) Reported(t *testing.T, problem string) string {
	t.Helper()
	got := AsPerson(t, r, "private-triage", http.MethodPost, "/v1/products/mine/reports",
		`{"reported_problem":"`+problem+`"}`)
	if got.Code != http.StatusCreated {
		t.Fatalf("recording a report answered %d: %s", got.Code, got.Body.String())
	}
	var recorded ReportRead
	if err := json.Unmarshal(got.Body.Bytes(), &recorded); err != nil {
		t.Fatal(err)
	}
	return recorded.Reference
}

// Swept runs the assignment sweep the way the worker does.
func (r *Reach) Swept(t *testing.T) int {
	t.Helper()
	work := queue.New(r.DB, queue.DefaultOptions())
	_, placed, err := finding.NewSweeper(r.DB, work,
		slog.New(slog.NewTextHandler(io.Discard, nil)), "test").Once(t.Context())
	if err != nil {
		t.Fatalf("sweeping: %v", err)
	}
	return placed
}

type caught struct {
	Components []string `json:"components"`
	Total      int      `json:"total"`
	Work       int      `json:"work"`
	Unheld     int      `json:"unheld"`
}

func (r *Reach) Preview(t *testing.T, query string) caught {
	t.Helper()
	var out caught
	Read(t, r, "triager", "/v1/products/mine/assignment-rules/preview?"+query, &out)
	return out
}

// PreviewAs is the assignment rule preview read as somebody in particular, because
// what it answers is supposed to depend on that.
func (r *Reach) PreviewAs(t *testing.T, who, query string) caught {
	t.Helper()
	var out caught
	Read(t, r, who, "/v1/products/mine/assignment-rules/preview?"+query, &out)
	return out
}

// The root of the seeded build, and the two components the seeds below hang
// off it. Named once so a test reading a component by name reads the name the
// seed wrote.
var (
	SeededRoot = graph.Described{Purl: "pkg:deb/debian/mine@1.0", Name: "mine", Version: "1.0"}
	SeededLib  = graph.Described{
		Purl: "pkg:deb/debian/libnl-3-200@3.7.0", Name: "libnl-3-200", Version: "3.7.0",
	}
	SeededConsumer = graph.Described{
		Purl: "pkg:deb/debian/libswsscommon@1.0.0", Name: "libswsscommon", Version: "1.0.0",
	}
)

// AttackedAt records that "mine" was exploited through the scanned issue, as
// having become known at a moment, and returns the record.
func (r *Reach) AttackedAt(t *testing.T, known time.Time) int64 {
	t.Helper()
	return r.AttackedThrough(t, "CVE-2026-9999", known)
}

// AttackedThrough is AttackedAt through this issue.
func (r *Reach) AttackedThrough(t *testing.T, issue string, known time.Time) int64 {
	t.Helper()
	got := AsPerson(t, r, "private-triage", http.MethodPost,
		"/v1/products/mine/issues/"+issue+"/incidents",
		`{"known_at":"`+known.UTC().Format(time.RFC3339)+`",`+
			`"grounds":"A customer sent packet captures."}`)
	if got.Code != http.StatusCreated {
		t.Fatalf("recording answered %d: %s", got.Code, got.Body.String())
	}
	var kept struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &kept); err != nil {
		t.Fatal(err)
	}
	return kept.ID
}

// Declared adds a window as the administrator and returns its identifier.
func (r *Reach) Declared(t *testing.T, name string, hours int) int64 {
	t.Helper()
	got := AsPerson(t, r, "admin", http.MethodPost, "/v1/response-windows",
		fmt.Sprintf(`{"name":%q,"hours":%d}`, name, hours))
	if got.Code != http.StatusCreated {
		t.Fatalf("declaring a window answered %d: %s", got.Code, got.Body.String())
	}
	var window struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &window); err != nil {
		t.Fatal(err)
	}
	return window.ID
}

// Undisclosed makes every finding the fixture scanned undisclosed.
func (r *Reach) Undisclosed(t *testing.T) {
	t.Helper()
	if _, err := r.DB.DB.NewUpdate().Table("finding").
		Set(`"visibility" = ?`, access.Private).Where("1 = 1").Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// SecurityTesting makes every finding of one issue security testing work.
//
// Written straight to the column: no producer here opens a security testing finding,
// and what is being tested is who reads one rather than how one arrives.
func (r *Reach) SecurityTesting(t *testing.T, identifier string) {
	t.Helper()
	if _, err := r.DB.DB.NewUpdate().Table("finding").
		Set(`"visibility" = ?`, access.SecurityTesting).
		Where(`"vulnerability_id" IN (SELECT "id" FROM "vulnerability" WHERE "identifier" = ?)`,
			identifier).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// DeclaredAs adds a window as the administrator from a body of its own, and
// returns the answer.
func (r *Reach) DeclaredAs(t *testing.T, body string) int {
	t.Helper()
	return AsPerson(t, r, "admin", http.MethodPost, "/v1/response-windows", body).Code
}

// Embargoed records a flaw nobody has announced and returns its identifier.
func (r *Reach) Embargoed(t *testing.T) string {
	t.Helper()
	return r.RecordedFlaw(t, `{"builds":[{"branch_or_tag":"master","variant":"broadcom"}],`+
		`"summary":"The management socket answers before anyone has authenticated.",`+
		`"severity":"high","component":"libnl-3-200"}`)
}

// RecordedFlaw records the flaw body describes in the product mine, as
// private-triage, and returns its identifier.
func (r *Reach) RecordedFlaw(t *testing.T, body string) string {
	t.Helper()
	got := AsPerson(t, r, "private-triage", http.MethodPost, "/v1/products/mine/findings", body)
	if got.Code != http.StatusCreated {
		t.Fatalf("recording a flaw answered %d: %s", got.Code, got.Body.String())
	}
	var recorded struct {
		Identifier string `json:"identifier"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &recorded); err != nil {
		t.Fatal(err)
	}
	return recorded.Identifier
}

// FindingAt is where one issue in the scanned build is read.
func FindingAt(vulnerability string) string {
	return "/v1/products/mine/branches-and-tags/master/variants/broadcom/findings/" +
		vulnerability + "/components/libnl-3-200"
}

// ReportRead is what the report routes answer, as a test reads it.
type ReportRead struct {
	Reference       string `json:"reference"`
	ReportedProblem string `json:"reported_problem"`
	ReportedBy      string `json:"reported_by"`
	Contact         string `json:"contact"`
	Received        string `json:"received"`
	Acknowledged    string `json:"acknowledged"`
	AcknowledgedBy  string `json:"acknowledged_by"`
	Issue           string `json:"issue"`
	Evaluated       string `json:"evaluated"`
	EvaluatedBy     string `json:"evaluated_by"`
	RecordedBy      string `json:"recorded_by"`
	RecordedAt      string `json:"recorded_at"`
}

// EndingIn declares a second release of the product with its own end-of-life
// date, so an ordering over more than one row means something.
//
// A second release rather than a second variant: the report is per release,
// and two variants of one are one row.
func (r *Reach) EndingIn(t *testing.T, branchOrTag string, days int) {
	t.Helper()
	made := AsPerson(t, r, "admin", http.MethodPost, "/v1/products/mine/branches-and-tags",
		fmt.Sprintf(`{"name":%q,"kind":"tag","parent":"master"}`, branchOrTag))
	if made.Code != http.StatusCreated {
		t.Fatalf("declaring a release answered %d: %s", made.Code, made.Body.String())
	}
	on := time.Now().UTC().AddDate(0, 0, days).UTC().Format(time.DateOnly)
	ended := AsPerson(t, r, "admin", http.MethodPut,
		"/v1/products/mine/branches-and-tags/"+branchOrTag+"/end-of-life", fmt.Sprintf(`{"on":%q}`, on))
	if ended.Code != http.StatusNoContent {
		t.Fatalf("giving it an end date answered %d: %s", ended.Code, ended.Body.String())
	}
}

// FailJob queues one job and fails it, answering its identifier.
func (r *Reach) FailJob(t *testing.T, kind, reference string) int64 {
	t.Helper()
	ctx := t.Context()
	job, err := queue.New(r.DB, queue.DefaultOptions()).Add(ctx, kind, reference)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.DB.NewUpdate().Model((*queue.Job)(nil)).
		Set(`"state" = ?`, queue.Failed).Set(`"attempts" = "max_attempts"`).
		Where(`"id" = ?`, job.ID).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	return job.ID
}

// RanAgainst records a finished scanner run stating a data version.
func (r *Reach) RanAgainst(t *testing.T, version string, started time.Time) {
	t.Helper()
	r.RanReading(t, version, "", started)
}

// RanReading records a finished scanner run stating a data version and the
// CVE record snapshot it narrowed its matches with.
func (r *Reach) RanReading(t *testing.T, version, records string, started time.Time) {
	t.Helper()
	finished := started.Add(time.Minute)
	if _, err := r.DB.NewInsert().Model(&finding.Run{
		BuildID: r.BuildOf(t, SeededBuild), Scanner: seededScanner, DatabaseVersion: version, RecordsVersion: records,
		RanHere: true, StartedAt: started, FinishedAt: &finished,
	}).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Attached puts one file against the scanned issue and returns its token.
func (r *Reach) Attached(t *testing.T, who string) string {
	t.Helper()
	body, kind := Form(t,
		Part{Field: "file", Filename: "evidence.txt",
			Content: "the request that answered before anybody signed in"},
		// Hanging off the issue rather than off text somebody is part way
		// through writing, so it is listed at once and never swept.
		Part{Field: "evidence", Content: "true"})
	rec := r.Post(t, who, http.MethodPost,
		"/v1/products/mine/issues/CVE-2026-9999/attachments", body, kind)
	if rec.Code != http.StatusCreated {
		t.Fatalf("attaching a file answered %d: %s", rec.Code, rec.Body.String())
	}
	var stored struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Token == "" {
		t.Fatalf("attaching a file returned no token: %s", rec.Body.String())
	}
	return stored.Token
}
