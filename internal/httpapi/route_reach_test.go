// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// Routes driven through the real router, each with its success shape and its
// refusal.
//
// A registered operation is covered by its `huma.Register` call running at
// suite start whether or not its handler ever runs, so these drive the
// handler. Among them are writes, a document meant to be pasted into a
// customer release note, a read that deliberately bypasses the visibility
// check, and one that stores a shared signing secret.
//
// Each needs the same pair — the success shape, and a subject holding
// none of the declared roles refused with the exact status — so they are one
// table, with the cases that are particular to a route written out beneath it.

// reached is one operation driven through the real router.
type reached struct {
	what string
	// who asks, and what they get.
	who  string
	want int
	// refusedFor is somebody holding none of what the operation declares.
	refusedFor string
	refusal    int
	method     string
	path       string
	body       string
}

func TestEachRouteAnswersItsHolderAndRefusesAnOutsider(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedWithEvidence(t)
		// A second build of the product, holding a package matched through
		// its source, for a correction by source paths to answer, and one
		// matched only under another name, for a correction by name.
		names := catalog.NewStore(r.DB.DB)
		product, err := names.ProductByName(t.Context(), "mine")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := names.DeclareBranchOrTag(t.Context(), product.ID, "perf", catalog.Branch, nil); err != nil {
			t.Fatal(err)
		}
		perf := graph.Described{
			Purl: "pkg:deb/debian/linux-perf@6.12.57-1", Name: "linux-perf", Version: "6.12.57-1",
		}
		curl := graph.Described{Purl: "pkg:generic/curl@8.0.0", Name: "curl", Version: "8.0.0"}
		r.ScanAt(t, httpapitest.Build{Product: "mine", BranchOrTag: "perf", Variant: "broadcom"}, "perf",
			graph.Snapshot{
				Root:       httpapitest.SeededRoot,
				Components: []graph.Described{perf, curl},
				Dependencies: []graph.Dependency{
					{Parent: httpapitest.SeededRoot, Child: perf}, {Parent: httpapitest.SeededRoot, Child: curl},
				},
			},
			[]finding.Reported{{
				Issue:     finding.Named{Identifier: "CVE-2024-26600", Severity: "high"},
				Component: perf, MatchedThrough: "linux",
				RecordRead: true, RecordFiles: []string{"drivers/phy/ti/phy-omap-usb2.c"},
			}, {
				Issue:     finding.Named{Identifier: "CVE-2023-38039", Severity: "high"},
				Component: curl, MatchedNames: "haxx:libcurl",
			}})

		const build = "/v1/products/mine/branches-and-tags/master/variants/broadcom"
		for _, c := range []reached{
			{
				what: "what is ready to ship", method: http.MethodGet,
				path: build + "/readiness",
				who:  "reader", want: http.StatusOK,
				refusedFor: "outsider", refusal: http.StatusNotFound,
			},
			{
				what: "what a build ships of one component", method: http.MethodGet,
				path: "/v1/products/mine/components/libnl-3-200",
				who:  "reader", want: http.StatusOK,
				refusedFor: "outsider", refusal: http.StatusNotFound,
			},
			{
				what: "where an issue reaches from a component", method: http.MethodGet,
				path: build + "/findings/CVE-2026-9999/components/libnl-3-200/reach",
				who:  "triager", want: http.StatusOK,
				refusedFor: "outsider", refusal: http.StatusNotFound,
			},
			{
				what: "what is owed and when", method: http.MethodGet,
				path: "/v1/remediation",
				who:  "reader", want: http.StatusOK,
				refusedFor: "", refusal: http.StatusUnauthorized,
			},
			{
				what: "what keeps being deferred", method: http.MethodGet,
				path: "/v1/deferrals/repeated",
				who:  "reader", want: http.StatusOK,
				refusedFor: "", refusal: http.StatusUnauthorized,
			},
			{
				what: "the chains somebody's own work sits on", method: http.MethodGet,
				path: build + "/components/mine",
				who:  "triager", want: http.StatusOK,
				refusedFor: "outsider", refusal: http.StatusNotFound,
			},
			{
				what: "what one release changed against another", method: http.MethodGet,
				path: "/v1/products/mine/comparison?from=master&from_variant=broadcom" +
					"&to=master&to_variant=broadcom",
				who: "reader", want: http.StatusOK,
				refusedFor: "outsider", refusal: http.StatusNotFound,
			},
			{
				what: "what to carry from another build", method: http.MethodGet,
				path: build + "/carried?from=master&from_variant=broadcom",
				who:  "triager", want: http.StatusOK,
				refusedFor: "outsider", refusal: http.StatusNotFound,
			},
			{
				what: "a correction by source paths", method: http.MethodPost,
				path: "/v1/products/mine/source-corrections",
				body: `{"package":"linux-perf","source":"linux","paths":["tools/perf"],` +
					`"justification":"vulnerable_code_not_present","reasoning":"Built from tools/."}`,
				who: "triager", want: http.StatusCreated,
				refusedFor: "outsider", refusal: http.StatusNotFound,
			},
			{
				what: "a correction by name", method: http.MethodPost,
				path: "/v1/products/mine/name-corrections",
				body: `{"component":"curl","name":"haxx:libcurl",` +
					`"justification":"vulnerable_code_not_present","reasoning":"Only the tool is here."}`,
				who: "triager", want: http.StatusCreated,
				refusedFor: "outsider", refusal: http.StatusNotFound,
			},
			{
				what: "what somebody asks to be sent", method: http.MethodPut,
				path: "/v1/session/me/digest", body: `{"digest":true}`,
				who: "reader", want: http.StatusNoContent,
				refusedFor: "", refusal: http.StatusUnauthorized,
			},
		} {
			if got := httpapitest.AsPerson(t, r, c.who, c.method, c.path, c.body); got.Code != c.want {
				t.Errorf("%s answered %s %d, want %d: %s",
					c.what, c.who, got.Code, c.want, got.Body.String())
			}
			if got := httpapitest.AsPerson(t, r, c.refusedFor, c.method, c.path, c.body); got.Code != c.refusal {
				who := c.refusedFor
				if who == "" {
					who = "nobody"
				}
				t.Errorf("%s answered %s %d, want %d: %s",
					c.what, who, got.Code, c.refusal, got.Body.String())
			}
		}
	})
}

// TestADestinationIsNeverHandedBackWhatItIsSignedWith is the outbound trio.
//
// `add-outbound` is the only place the https-only and no-userinfo rules on a
// destination are enforced, and it stores a shared signing secret; the two
// store methods behind the listing and the retirement take no subject, so the
// only thing narrowing them is a check in the handler.
func TestADestinationIsNeverHandedBackWhatItIsSignedWith(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		const secret = "sixteen-characters-at-least"
		const at = "/v1/outbound"

		// A plain reader and a product triager reach none of the three.
		for _, who := range []string{"reader", "triager"} {
			for _, c := range []struct {
				method, path, body string
			}{
				{http.MethodGet, at, ""},
				{http.MethodPost, at, `{"name":"theirs","kind":"*",` +
					`"url":"https://hooks.example.test/t/abc","secret":"` + secret + `"}`},
				{http.MethodDelete, at + "/theirs/*", ""},
			} {
				if got := httpapitest.AsPerson(t, r, who, c.method, c.path, c.body); got.Code != http.StatusForbidden {
					t.Errorf("%s reached %s %s, answering %d", who, c.method, c.path, got.Code)
				}
			}
		}

		created := httpapitest.AsPerson(t, r, "admin", http.MethodPost, at,
			`{"name":"ops","kind":"*","url":"https://hooks.example.test/t/s3cr3t-path",`+
				`"secret":"`+secret+`"}`)
		if created.Code != http.StatusCreated {
			t.Fatalf("recording a destination answered %d: %s", created.Code, created.Body.String())
		}
		if body := created.Body.String(); strings.Contains(body, "s3cr3t-path") ||
			strings.Contains(body, secret) {
			t.Errorf("recording a destination hands back a credential: %s", body)
		}

		// Never what it is signed with. For Slack and for Teams the
		// address is itself the credential — the path carries the token and
		// there is no other authentication — so neither may come back.
		listed := httpapitest.AsPerson(t, r, "admin", http.MethodGet, at, "")
		if listed.Code != http.StatusOK {
			t.Fatalf("listing answered %d: %s", listed.Code, listed.Body.String())
		}
		if body := listed.Body.String(); strings.Contains(body, secret) {
			t.Errorf("the listing hands back the signing secret: %s", body)
		}
		// Nor the path of the address. For Slack and for Teams the path
		// carries the token and there is no other authentication, so the
		// listing carries the host and nothing more.
		if body := listed.Body.String(); strings.Contains(body, "s3cr3t-path") {
			t.Errorf("the listing hands back the path of the address: %s", body)
		}
		var destinations struct {
			Items []struct {
				Name string `json:"name"`
				Host string `json:"host"`
			} `json:"items"`
		}
		if err := json.Unmarshal(listed.Body.Bytes(), &destinations); err != nil {
			t.Fatal(err)
		}
		if len(destinations.Items) != 1 || destinations.Items[0].Host != "hooks.example.test" {
			t.Errorf("the listing does not say which host it sends to: %+v", destinations.Items)
		}

		// And the rules on a destination are enforced here and nowhere else.
		for _, c := range []struct {
			what, url string
		}{
			{"a plain http address", "http://hooks.example.test/t/abc"},
			{"a name and password in the address",
				"https://hooks.slack.com@127.0.0.1/services/x"},
			{"a password the parser reads as a host and port",
				"https://bot:1234/T0KEN@hooks.example.test/services/x"},
			{"an address that is not one", "not-an-address"},
		} {
			httpapitest.RefusedWith(t, httpapitest.AsPerson(t, r, "admin", http.MethodPost, at,
				`{"name":"bad","kind":"*","url":"`+c.url+`","secret":"`+secret+`"}`),
				http.StatusUnprocessableEntity)
		}
	})
}

// TestReleaseNotesNameNothingNobodyHasAnnounced drives the one route whose
// output is meant to be pasted into a customer release note.
//
// It writes text/markdown. An undisclosed fix is counted there and never
// named: the document is the thing that leaves this deployment, so the rule
// that governs it is the one that governs an advisory. The later build lacks
// the undisclosed flaw the earlier one carries, so there is a fix to leave
// out, and asking for undisclosed findings names it.
func TestReleaseNotesNameNothingNobodyHasAnnounced(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedWithEvidence(t)
		r.ScannedAlso(t, "mellanox", "3.7.0")
		embargoed := recordedIn(t, r, "broadcom", "mellanox")
		// Fixed in the later build, which is what a closure with that
		// reason records; how a scan derives one has tests of its own.
		later := r.BuildOf(t, httpapitest.Build{Product: "mine", BranchOrTag: "master", Variant: "mellanox"})
		if _, err := r.DB.DB.NewUpdate().Table("finding").
			Set(`"closed_at" = ?`, time.Now().UTC()).
			Set(`"closed_because" = ?`, finding.Fixed).
			Where(`"build_id" = ?`, later).
			Where(`"vulnerability_id" IN (SELECT "id" FROM "vulnerability" WHERE "identifier" = ?)`, embargoed).
			Exec(t.Context()); err != nil {
			t.Fatal(err)
		}

		const notes = "/v1/products/mine/comparison/notes" +
			"?from=master&from_variant=broadcom&to=master&to_variant=mellanox"

		got := httpapitest.AsPerson(t, r, "private-triage", http.MethodGet, notes, "")
		if got.Code != http.StatusOK {
			t.Fatalf("release notes answered %d: %s", got.Code, got.Body.String())
		}
		if kind := got.Header().Get("Content-Type"); !strings.HasPrefix(kind, "text/markdown") {
			t.Errorf("release notes came back as %q, want text/markdown", kind)
		}
		body := got.Body.String()
		if strings.Contains(body, embargoed) {
			t.Errorf("release notes name an undisclosed issue: %s", body)
		}
		const leftOut = "One further fix is not listed here, for a finding that has not been disclosed."
		if !strings.Contains(body, leftOut) {
			t.Errorf("release notes do not count the undisclosed fix they leave out: %s", body)
		}

		// Asked for, the same fix is named, so its absence above is the rule
		// at work rather than a comparison that fixed nothing.
		named := httpapitest.AsPerson(t, r, "private-triage", http.MethodGet,
			notes+"&include_undisclosed=true", "")
		if named.Code != http.StatusOK || !strings.Contains(named.Body.String(), embargoed) {
			t.Errorf("release notes asked to include undisclosed fixes answered %d without %s: %s",
				named.Code, embargoed, named.Body.String())
		}

		// And somebody holding nothing on the product does not get them.
		if refusedFor := httpapitest.AsPerson(t, r, "outsider", http.MethodGet, notes,
			""); refusedFor.Code != http.StatusNotFound {
			t.Errorf("somebody holding nothing on the product read its release notes: %d",
				refusedFor.Code)
		}
	})
}

// recordedIn records an undisclosed flaw against the seeded library in each
// variant of master, and answers its identifier.
func recordedIn(t *testing.T, r *httpapitest.Reach, variants ...string) string {
	t.Helper()
	builds := make([]string, 0, len(variants))
	for _, v := range variants {
		builds = append(builds, `{"branch_or_tag":"master","variant":"`+v+`"}`)
	}
	got := httpapitest.AsPerson(t, r, "private-triage", http.MethodPost, "/v1/products/mine/findings",
		`{"builds":[`+strings.Join(builds, ",")+`],`+
			`"summary":"The management socket answers before anyone has authenticated.",`+
			`"severity":"high","component":"libnl-3-200"}`)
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

// TestClosingAFindingByHandGoesThroughTheRouteAndIsRefusedWithoutTheRight
// reaches `resolve-finding`, the act that closes findings, through the router.
func TestClosingAFindingByHandGoesThroughTheRouteAndIsRefusedWithoutTheRight(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedWithEvidence(t)

		// A flaw somebody recorded, because a scan is the authority on what it
		// found: only a hand-recorded one is closed this way. Disclosed, so
		// that the refusal below is about the right to close rather than about
		// the right to see it at all.
		recorded := httpapitest.AsPerson(t, r, "triager", http.MethodPost, "/v1/products/mine/findings",
			`{"builds":[{"branch_or_tag":"master","variant":"broadcom"}],`+
				`"summary":"The management socket answers before anyone has authenticated.",`+
				`"severity":"high","component":"libnl-3-200","disclosed":true}`)
		if recorded.Code != http.StatusCreated {
			t.Fatalf("recording a flaw answered %d: %s", recorded.Code, recorded.Body.String())
		}
		var flaw struct {
			Identifier string `json:"identifier"`
		}
		if err := json.Unmarshal(recorded.Body.Bytes(), &flaw); err != nil {
			t.Fatal(err)
		}

		at := "/v1/products/mine/branches-and-tags/master/variants/broadcom/findings/" +
			flaw.Identifier + "/resolve"
		const body = `{"because":"The advisory was retracted."}`

		// Answered as a finding that is not there rather than as a refusal:
		// the per-product half of a requirement is resolved in the handler,
		// and it refuses the way every other read of one does.
		if got := httpapitest.AsPerson(t, r, "reader", http.MethodPost, at, body); got.Code != http.StatusNotFound {
			t.Errorf("somebody who may not triage closed a finding, answering %d", got.Code)
		}

		got := httpapitest.AsPerson(t, r, "triager", http.MethodPost, at, body)
		if got.Code != http.StatusOK {
			t.Fatalf("closing a finding answered %d: %s", got.Code, got.Body.String())
		}
		var closed struct {
			Closed int `json:"closed"`
		}
		if err := json.Unmarshal(got.Body.Bytes(), &closed); err != nil {
			t.Fatal(err)
		}
		if closed.Closed == 0 {
			t.Errorf("closing a finding reported %d closed: %s", closed.Closed, got.Body.String())
		}
	})
}

// TestNarrowingWhichBuildsAFlawAffectsClosesTheOnesDropped pins the success
// path of the write and both counts it publishes.
//
// The build-resolution loop decides which findings get closed as invalid, so
// a refusal alone does not pin the route.
func TestNarrowingWhichBuildsAFlawAffectsClosesTheOnesDropped(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedWithEvidence(t)
		r.ScannedAlso(t, "mellanox", "3.7.0")

		// Recorded against two builds, then narrowed to one.
		recorded := httpapitest.AsPerson(t, r, "triager", http.MethodPost, "/v1/products/mine/findings",
			`{"builds":[{"branch_or_tag":"master","variant":"broadcom"},`+
				`{"branch_or_tag":"master","variant":"mellanox"}],`+
				`"summary":"The management socket answers before anyone has authenticated.",`+
				`"severity":"high","component":"libnl-3-200","disclosed":true}`)
		if recorded.Code != http.StatusCreated {
			t.Fatalf("recording a flaw answered %d: %s", recorded.Code, recorded.Body.String())
		}
		var flaw struct {
			Identifier string `json:"identifier"`
		}
		if err := json.Unmarshal(recorded.Body.Bytes(), &flaw); err != nil {
			t.Fatal(err)
		}

		at := "/v1/products/mine/issues/" + flaw.Identifier + "/builds"
		got := httpapitest.AsPerson(t, r, "triager", http.MethodPut, at,
			`{"builds":[{"branch_or_tag":"master","variant":"broadcom"}],`+
				`"reason":"The mellanox build never shipped the component."}`)
		if got.Code != http.StatusOK {
			t.Fatalf("narrowing the builds answered %d: %s", got.Code, got.Body.String())
		}
		var affects struct {
			Added  int `json:"added"`
			Closed int `json:"closed"`
		}
		if err := json.Unmarshal(got.Body.Bytes(), &affects); err != nil {
			t.Fatal(err)
		}
		// Nothing added, and the dropped build's occurrences closed. The counts are
		// what a caller acts on.
		if affects.Added != 0 {
			t.Errorf("narrowing added %d builds, want none", affects.Added)
		}
		if affects.Closed == 0 {
			t.Errorf("narrowing closed %d, want the dropped build's occurrences", affects.Closed)
		}

		// Taking a build out with no reason is refused: closing a finding as
		// never-affected is a decision, and one with no reason is not.
		httpapitest.RefusedWith(t, httpapitest.AsPerson(t, r, "triager", http.MethodPut, at,
			`{"builds":[{"branch_or_tag":"master","variant":"mellanox"}]}`),
			http.StatusUnprocessableEntity)
	})
}
