// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package adminapi_test

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// seeded is what an act needs that the fixture does not already hold: an issue
// to name, and the identifier of a rule an earlier act made.
type seeded struct {
	issue           string
	rule            string
	suppressionRule string
	codeFinding     string
	flaw            string
	record          string
	window          string
	fix             string
}

// fill puts what has been seeded into a path, a body or an expected name.
func (s *seeded) fill(text string) string {
	text = strings.ReplaceAll(text, "{issue}", s.issue)
	text = strings.ReplaceAll(text, "{record}", s.record)
	text = strings.ReplaceAll(text, "{window}", s.window)
	text = strings.ReplaceAll(text, "{fix}", s.fix)
	text = strings.ReplaceAll(text, "{suppression-rule}", s.suppressionRule)
	text = strings.ReplaceAll(text, "{code finding}", s.codeFinding)
	text = strings.ReplaceAll(text, "{flaw}", s.flaw)
	return strings.ReplaceAll(text, "{rule}", s.rule)
}

// trailedAct is one registered write that must leave a row in the
// administrative trail, with what it takes to drive it and what the row has to
// say.
type trailedAct struct {
	// id is the operation this drives, which is what ties the table to the
	// registered routes rather than to a list somebody maintains.
	id   string
	what string
	// who makes it, empty for the administrator.
	who    string
	method string
	path   string
	body   string
	kind   string
	about  string
	// drive replaces the ordinary request, for the one act that is a file
	// upload rather than a JSON body.
	drive func(t *testing.T, r *httpapitest.Reach, seen *seeded) *httptest.ResponseRecorder
	// keep takes what the act answered, for an act below it that needs it.
	keep func(t *testing.T, seen *seeded, answered []byte)
}

// administrativeActs is every registered write that must leave a trail row.
//
// Ordered, because most of them act on what the one above made: a role is
// granted to somebody who was recorded, a rule routes to a team that was
// declared, a credential is withdrawn after it was minted.
//
// The identifiers are what tie this to the server rather than to a list: the
// walk below fails on a registered write that is in neither this table nor
// outsideTheTrail, so a new administrative route is classified rather than
// forgotten. That is the whole point of it. A list of acts somebody maintains
// by hand is a list that goes short, and the routes it goes short by are the
// ones recording nothing with the suite green.
var administrativeActs = []trailedAct{
	{
		id: "set-setting", what: "a setting", method: http.MethodPut,
		path: "/v1/settings/triage.minimum-severity", body: `{"value":"medium"}`,
		kind: "setting", about: "triage.minimum-severity",
	},
	{
		id: "record-person", what: "an account", method: http.MethodPost,
		path: "/v1/people", body: `{"identity":"newcomer"}`,
		kind: "account", about: "newcomer",
	},
	{
		id: "record-person", what: "a role granted", method: http.MethodPost,
		path: "/v1/people",
		body: `{"identity":"newcomer",` +
			`"holds":[{"product":"mine","role":"public-read"}]}`,
		kind: "role", about: "newcomer on mine",
	},
	{
		id: "withdraw-role", what: "a role withdrawn", method: http.MethodDelete,
		path: "/v1/people/newcomer/roles/mine/public-read",
		kind: "role", about: "newcomer on mine",
	},
	{
		id: "record-person", what: "a role granted across the estate",
		method: http.MethodPost, path: "/v1/people",
		body: `{"identity":"newcomer",` +
			`"holds":[{"role":"public-read","everywhere":true}]}`,
		kind: "role", about: "newcomer on every product",
	},
	{
		id: "withdraw-estate-role", what: "a role withdrawn across the estate",
		method: http.MethodDelete, path: "/v1/people/newcomer/roles/public-read",
		kind: "role", about: "newcomer on every product",
	},
	{
		id: "unbind-identifier", what: "how somebody signs in, unpinned",
		kind: "account", about: "newcomer",
		drive: func(t *testing.T, r *httpapitest.Reach, _ *seeded) *httptest.ResponseRecorder {
			// Pinned by a first sign-in, which leaves no row, so there is an
			// identifier to unbind. Where the acts before this left nobody
			// recorded under the name, nothing is pinned, and the act below
			// answers as it does for anybody unrecorded.
			_, _ = r.Rights.MatchProvider(t.Context(), "okta", "okta-newcomer", "newcomer")
			return httpapitest.AsPerson(t, r, "admin", http.MethodDelete, "/v1/people/newcomer/identifier", "")
		},
	},
	{
		// The one act that hands out a new way into the deployment, and the
		// one the trail recorded the withdrawal of without the grant.
		id: "create-key", what: "a pipeline credential minted", method: http.MethodPost,
		path: "/v1/keys", body: `{"name":"builder","product":"mine","branch_or_tag":"master"}`,
		kind: "credential", about: "builder",
	},
	{
		id: "revoke-key", what: "a pipeline credential withdrawn", method: http.MethodDelete,
		path: "/v1/keys/builder", kind: "credential", about: "builder",
	},
	{
		id: "mint-token", what: "somebody's own credential minted", method: http.MethodPost,
		path: "/v1/tokens", body: `{"name":"script","lifetime":"24h"}`,
		kind: "credential", about: "admin · script",
	},
	{
		id: "revoke-my-token", what: "somebody's own credential withdrawn",
		method: http.MethodDelete, path: "/v1/tokens/script",
		kind: "credential", about: "admin · script",
	},
	{
		// Minted by its owner so that the act below withdraws somebody
		// else's, which is the administrative one.
		id: "mint-token", what: "another person's credential minted", who: "reader",
		method: http.MethodPost, path: "/v1/tokens",
		body: `{"name":"theirs","lifetime":"24h"}`,
		kind: "credential", about: "reader · theirs",
	},
	{
		id: "revoke-anyones-token", what: "another person's credential withdrawn",
		method: http.MethodDelete, path: "/v1/people/reader/tokens/theirs",
		kind: "credential", about: "reader · theirs",
	},
	{
		id: "set-product-minimum-severity", what: "the line a product triages at",
		method: http.MethodPut, path: "/v1/products/mine/minimum-severity",
		body: `{"minimum_severity":"high"}`, kind: "setting", about: "minimum severity of mine",
	},
	{
		id: "set-product-publication", what: "whether a product's documents are published",
		method: http.MethodPut, path: "/v1/products/mine/publication",
		body: `{"publishes":true}`, kind: "setting", about: "publication of mine",
	},
	{
		id: "set-product-pair-thresholds", what: "when one pair's agreements are raised",
		method: http.MethodPut, path: "/v1/products/mine/pair-thresholds",
		body: `{"share":90,"approvers":4}`, kind: "setting", about: "pair thresholds of mine",
	},
	{
		id: "set-product-own-packages", what: "which packages a product builds itself",
		method: http.MethodPut, path: "/v1/products/mine/own-packages",
		body: `{"prefixes":["pkg:deb/sonic/"]}`, kind: "setting", about: "own packages of mine",
	},
	{
		id: "unset-product-own-packages", what: "which packages a product builds itself, unset",
		method: http.MethodDelete, path: "/v1/products/mine/own-packages",
		kind: "setting", about: "own packages of mine",
	},
	{
		id: "set-product-repositories", what: "where a product's source links open",
		method: http.MethodPut, path: "/v1/products/mine/repositories",
		body: `{"hosts":[{"remote":"github.com","web":"https://github.com","style":"github"}],"paths":[]}`,
		kind: "setting", about: "repositories of mine",
	},
	{
		id: "propose-suppression-rule", what: "a suppression rule", who: "security-testing-triager",
		method: http.MethodPost, path: "/v1/products/mine/suppression-rules",
		body: `{"prefix":"tests","reason":"used_in_tests","reasoning":"the tests do not ship"}`,
		kind: "suppression-rule", about: "mine · {suppression-rule}",
		keep: func(t *testing.T, seen *seeded, answered []byte) {
			var rule struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(answered, &rule); err != nil {
				t.Fatal(err)
			}
			seen.suppressionRule = strconv.FormatInt(rule.ID, 10)
		},
	},
	{
		id: "approve-suppression-rule", what: "a suppression rule approved", who: "security-testing-reviewer",
		method: http.MethodPost, path: "/v1/products/mine/suppression-rules/{suppression-rule}/approval", body: `{}`,
		kind: "suppression-rule", about: "mine · {suppression-rule}",
	},
	{
		id: "retire-suppression-rule", what: "a suppression rule retired", who: "security-testing-triager",
		method: http.MethodDelete, path: "/v1/products/mine/suppression-rules/{suppression-rule}",
		kind: "suppression-rule", about: "mine · {suppression-rule}",
	},
	{
		id: "set-product-end-of-life", what: "a support date", method: http.MethodPut,
		path: "/v1/products/mine/end-of-life", body: `{"on":"2027-01-01"}`,
		kind: "support", about: "mine",
	},
	{
		id: "set-branch-or-tag-end-of-life", what: "a release's support date",
		method: http.MethodPut, path: "/v1/products/mine/branches-and-tags/master/end-of-life",
		body: `{"on":"2027-01-01"}`, kind: "support", about: "mine master",
	},
	{
		id: "set-release-details", what: "when a release went out", method: http.MethodPut,
		path: "/v1/products/mine/branches-and-tags/master/release",
		body: `{"released_on":"2026-03-31"}`, kind: "release", about: "mine master",
	},
	{
		// Renamed, reclassified and retired in that order, on the variant
		// nothing else here is built as. Each is one row, so each is its own
		// act: a single request doing both leaves two and the newest is only
		// half of what it did.
		id: "amend-variant", what: "a variant renamed", method: http.MethodPatch,
		path: "/v1/products/mine/variants/lab-only", body: `{"name":"lab-bench"}`,
		kind: "catalog", about: "mine lab-only",
		drive: func(t *testing.T, r *httpapitest.Reach, seen *seeded) *httptest.ResponseRecorder {
			// Declared here rather than relied on, and on a variant nothing
			// is built as: the three acts below rename and then retire it,
			// and doing that to the one the world scanned would take the
			// build every act after this reads out from under them.
			// Declaring leaves no row of its own, so the newest row after
			// this is still the rename's.
			httpapitest.AsPerson(t, r, "admin", http.MethodPost, "/v1/products/mine/variants",
				`{"name":"lab-only","customer_facing":false}`)
			return httpapitest.AsPerson(t, r, "admin", http.MethodPatch,
				"/v1/products/mine/variants/lab-only", `{"name":"lab-bench"}`)
		},
	},
	{
		id: "amend-variant", what: "a variant's reach to customers",
		method: http.MethodPatch, path: "/v1/products/mine/variants/lab-bench",
		body: `{"customer_facing":true}`, kind: "catalog", about: "mine lab-bench",
	},
	{
		id: "retire-variant", what: "a variant retired", method: http.MethodDelete,
		path: "/v1/products/mine/variants/lab-bench",
		kind: "catalog", about: "mine lab-bench",
	},
	{
		// On a release and a product nothing else here reads, for the reason
		// the variant acts above use one nothing is built as.
		id: "amend-branch-or-tag", what: "a release renamed", method: http.MethodPatch,
		path: "/v1/products/spare/branches-and-tags/old-line", body: `{"name":"retired-line"}`,
		kind: "catalog", about: "spare old-line",
		drive: func(t *testing.T, r *httpapitest.Reach, seen *seeded) *httptest.ResponseRecorder {
			httpapitest.AsPerson(t, r, "admin", http.MethodPost, "/v1/products", `{"name":"spare"}`)
			httpapitest.AsPerson(t, r, "admin", http.MethodPost, "/v1/products/spare/branches-and-tags",
				`{"name":"old-line","kind":"branch"}`)
			return httpapitest.AsPerson(t, r, "admin", http.MethodPatch,
				"/v1/products/spare/branches-and-tags/old-line", `{"name":"retired-line"}`)
		},
	},
	{
		id: "retire-branch-or-tag", what: "a release retired", method: http.MethodDelete,
		path: "/v1/products/spare/branches-and-tags/retired-line",
		kind: "catalog", about: "spare retired-line",
	},
	{
		id: "amend-product", what: "a product renamed", method: http.MethodPatch,
		path: "/v1/products/spare", body: `{"name":"spare-parts"}`,
		kind: "catalog", about: "spare",
	},
	{
		id: "amend-product", what: "what a product is shown as",
		method: http.MethodPatch, path: "/v1/products/spare-parts",
		body: `{"display_name":"Spare Parts"}`,
		kind: "catalog", about: "spare-parts",
	},
	{
		id: "retire-product", what: "a product retired", method: http.MethodDelete,
		path: "/v1/products/spare-parts",
		kind: "catalog", about: "spare-parts",
	},
	{
		id: "record-team", what: "a team", method: http.MethodPost, path: "/v1/teams",
		body: `{"name":"kernel"}`, kind: "team", about: "kernel",
	},
	{
		// Declared with somebody on it, which is a second way onto a team and
		// is recorded like the first.
		id: "record-team", what: "a team declared with a member", method: http.MethodPost,
		path: "/v1/teams", body: `{"name":"kernel","members":["newcomer"]}`,
		kind: "team", about: "kernel · newcomer",
	},
	{
		id: "remove-from-team", what: "somebody taken off at declaration",
		method: http.MethodDelete, path: "/v1/teams/kernel/members/newcomer",
		kind: "team", about: "kernel · newcomer",
	},
	{
		id: "add-to-team", what: "somebody put on a team", method: http.MethodPut,
		path: "/v1/teams/kernel/members/newcomer", kind: "team", about: "kernel · newcomer",
	},
	{
		id: "remove-from-team", what: "somebody taken off a team", method: http.MethodDelete,
		path: "/v1/teams/kernel/members/newcomer", kind: "team", about: "kernel · newcomer",
	},
	{
		// An assignment rule is neither a grant nor a withdrawal and is not held against
		// a person, so it carries a kind of its own rather than being read as
		// a role change by anybody filtering the trail.
		id: "add-assignment-rule", what: "an assignment rule", who: "assigner",
		method: http.MethodPost, path: "/v1/products/mine/assignment-rules",
		body: `{"name":"kernel things","team":"kernel","beneath":"libnl-3-200"}`,
		kind: "assignment-rule", about: "mine · kernel things",
		keep: func(t *testing.T, seen *seeded, answered []byte) {
			var rule struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(answered, &rule); err != nil {
				t.Fatal(err)
			}
			seen.rule = strconv.FormatInt(rule.ID, 10)
		},
	},
	{
		id: "retire-assignment-rule", what: "an assignment rule retired", who: "assigner",
		method: http.MethodDelete, path: "/v1/products/mine/assignment-rules/{rule}",
		kind: "assignment-rule", about: "mine · {rule}",
	},
	{
		id: "retire-team", what: "a team retired", method: http.MethodDelete,
		path: "/v1/teams/kernel", kind: "team", about: "kernel",
	},
	{
		id: "add-outbound", what: "somewhere to send notifications", method: http.MethodPost,
		path: "/v1/outbound",
		body: `{"name":"ops","kind":"*","url":"https://hooks.example.test/t/abc",` +
			`"secret":"sixteen-characters-at-least"}`,
		kind: "setting", about: "outbound · ops · *",
	},
	{
		id: "retire-outbound", what: "a destination retired", method: http.MethodDelete,
		path: "/v1/outbound/ops/*", kind: "setting", about: "outbound · ops · *",
	},
	{
		id: "add-outbound", what: "a destination typed in capitals", method: http.MethodPost,
		path: "/v1/outbound",
		body: `{"name":"Pager","kind":"Assigned","url":"https://hooks.example.test/t/abc",` +
			`"secret":"sixteen-characters-at-least"}`,
		kind: "setting", about: "outbound · pager · assigned",
	},
	{
		// Retired in other capitals, and recorded under the same folded name
		// and kind, so a search for the destination finds both rows.
		id: "retire-outbound", what: "a destination retired in other capitals",
		method: http.MethodDelete, path: "/v1/outbound/PAGER/ASSIGNED", kind: "setting",
		about: "outbound · pager · assigned",
	},
	{
		id: "add-supplier-advisory-feed", what: "a supplier to read advisories from",
		method: http.MethodPost, path: "/v1/products/mine/supplier-advisory-feeds",
		body: `{"name":"ExampleLinux",` +
			`"url":"https://supplier.example.test/.well-known/csaf/provider-metadata.json"}`,
		kind: "setting", about: "supplier advisory feed · mine · ExampleLinux",
	},
	{
		id: "withdraw-supplier-advisory-feed", what: "a supplier no longer read",
		// Withdrawn in other capitals, which the match ignores; the row names
		// the supplier as it was added.
		method: http.MethodDelete, path: "/v1/products/mine/supplier-advisory-feeds/exampleLINUX",
		kind: "setting", about: "supplier advisory feed · mine · ExampleLinux",
	},
	{
		id: "trust-upstream", what: "an upstream trusted", kind: "upstream", about: "upstream · mine",
		drive: func(t *testing.T, r *httpapitest.Reach, _ *seeded) *httptest.ResponseRecorder {
			// An upstream to trust, over TLS, and a handler that trusts its
			// certificate.
			address, roots := httpapitest.UpstreamAt(t)
			trusting := r.Rebuilt(func(d *core.Deps) { d.UpstreamRoots = roots })
			return httpapitest.AsPerson(t, trusting, "admin", http.MethodPut, "/v1/products/mine/upstream",
				`{"url":"`+address+`"}`)
		},
	},
	{
		id: "decline-statement", what: "an upstream's statement declined", who: "triager",
		kind: "upstream", about: "statement · example upstream · cve-2026-0001 · zlib 1.2.11",
		drive: func(t *testing.T, r *httpapitest.Reach, _ *seeded) *httptest.ResponseRecorder {
			id := r.UpstreamStatement(t)
			return httpapitest.AsPerson(t, r, "triager", http.MethodPut,
				"/v1/statements/"+httpapitest.Itoa(id)+"/declined", "")
		},
	},
	{
		id: "restore-statement", what: "an upstream's statement restored", who: "triager",
		kind: "upstream", about: "statement · example upstream · cve-2026-0001 · zlib 1.2.11",
		drive: func(t *testing.T, r *httpapitest.Reach, _ *seeded) *httptest.ResponseRecorder {
			id := r.UpstreamStatement(t)
			return httpapitest.AsPerson(t, r, "triager", http.MethodDelete,
				"/v1/statements/"+httpapitest.Itoa(id)+"/declined", "")
		},
	},
	{
		id: "withdraw-upstream", what: "an upstream no longer trusted",
		method: http.MethodDelete, path: "/v1/products/mine/upstream",
		kind: "upstream", about: "upstream · mine",
	},
	{
		id: "add-collaborator", what: "somebody brought into a case", who: "private-triage",
		method: http.MethodPut,
		path:   "/v1/products/mine/issues/{issue}/collaborators/reader",
		kind:   "case", about: "mine · {issue} · reader",
	},
	{
		id: "remove-collaborator", what: "somebody taken off a case", who: "private-triage",
		method: http.MethodDelete,
		path:   "/v1/products/mine/issues/{issue}/collaborators/reader",
		kind:   "case", about: "mine · {issue} · reader",
	},
	{
		// A security-testing-only code finding made part of its flaw's case: who reads it changes.
		id: "include-code-finding-in-disclosure", what: "a code finding recorded as a flaw included in its flaw's disclosure", who: "code-finding-handler",
		kind: "case", about: "mine · {flaw} · clang-tidy/leak",
		drive: func(t *testing.T, r *httpapitest.Reach, seen *seeded) *httptest.ResponseRecorder {
			seen.codeFinding, seen.flaw = httpapitest.RecordedCodeFinding(t, r, false)
			return httpapitest.AsPerson(t, r, "code-finding-handler", http.MethodPut,
				seen.fill("/v1/products/mine/branches-and-tags/master/variants/broadcom/code-findings/{code finding}/flaw/disclosure"), "")
		},
	},
	{
		id: "exclude-code-finding-from-disclosure", what: "a code finding taken out of its flaw's disclosure", who: "code-finding-handler",
		method: http.MethodDelete,
		path:   "/v1/products/mine/branches-and-tags/master/variants/broadcom/code-findings/{code finding}/flaw/disclosure",
		kind:   "case", about: "mine · {flaw} · clang-tidy/leak",
	},
	{
		id: "add-code-finding-collaborator", what: "somebody granted a code finding recorded as a flaw", who: "code-finding-handler",
		method: http.MethodPut,
		path:   "/v1/products/mine/branches-and-tags/master/variants/broadcom/code-findings/{code finding}/collaborators/reader",
		kind:   "case", about: "mine · {flaw} · clang-tidy/leak · reader",
	},
	{
		id: "remove-code-finding-collaborator", what: "a code finding grant withdrawn", who: "code-finding-handler",
		method: http.MethodDelete,
		path:   "/v1/products/mine/branches-and-tags/master/variants/broadcom/code-findings/{code finding}/collaborators/reader",
		kind:   "case", about: "mine · {flaw} · clang-tidy/leak · reader",
	},
	{
		// The code finding is at security testing visibility again, so who reads it changes. With no grant
		// left standing, the one row is the flaw record's own.
		id: "undo-code-finding-flaw", what: "a code finding's flaw record undone", who: "code-finding-handler",
		method: http.MethodPost,
		path:   "/v1/products/mine/branches-and-tags/master/variants/broadcom/code-findings/{code finding}/flaw/withdrawal",
		body:   `{"because":"recorded as a flaw against the wrong component"}`,
		kind:   "case", about: "mine · {flaw} · clang-tidy/leak",
	},
	{
		// Deployment-wide and permanent: from here on a scan of any product
		// reporting that name resolves to this issue.
		id: "add-alias", what: "another name for an issue", who: "private-triage",
		method: http.MethodPut,
		// A GitHub advisory rather than a CVE, so the issue stays filed under
		// the name the acts after this one address it by.
		path: "/v1/products/mine/issues/{issue}/aliases/GHSA-5c4j-5f6m-7q8r",
		kind: "alias", about: "{issue}",
	},
	{
		// Removed as recording it was: it changes what a later scan means.
		// The name is recorded through the store, which writes no row, so
		// the one row counted is the removal's.
		id: "remove-alias", what: "a name recorded by hand taken off an issue", who: "private-triage",
		kind: "alias", about: "{issue}",
		drive: func(t *testing.T, r *httpapitest.Reach, seen *seeded) *httptest.ResponseRecorder {
			ctx := t.Context()
			const name = "GHSA-2c4j-5f6m-7q8r"
			issues := finding.NewVulnerabilities(r.DB.DB)
			issue, err := issues.ByName(ctx, seen.issue)
			if err != nil {
				t.Fatal(err)
			}
			who, err := r.Rights.Resolve(ctx, "private-triage")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := issues.AlsoKnownAs(ctx, who, issue, name); err != nil {
				t.Fatalf("recording the name to remove: %v", err)
			}
			return httpapitest.AsPerson(t, r, "private-triage", http.MethodDelete,
				seen.fill("/v1/products/mine/issues/{issue}/aliases/"+name), "")
		},
	},
	{
		id: "upload-vex-statements", what: "what a publisher says about a component",
		kind: "setting", about: "VEX statements from example",
		drive: func(t *testing.T, r *httpapitest.Reach, _ *seeded) *httptest.ResponseRecorder {
			return r.Vexed(t, "admin", "example",
				httpapitest.Said("not_affected", "vulnerable_code_not_present", ""))
		},
	},
	{
		// Named by the document rather than by the publisher, because that is
		// what a later upload of it replaces.
		id: "upload-supplier-advisory", what: "what a supplier published about their own product",
		kind: "setting", about: "Advisory EXSA-2026:1001 from Example Distribution",
		drive: func(t *testing.T, r *httpapitest.Reach, _ *seeded) *httptest.ResponseRecorder {
			return r.Advised(t, "admin", "exsa.json",
				httpapitest.SupplierAdvisory("EXSA-2026:1001", "fixed", "3.7.0"))
		},
	},
	{
		id: "end-sessions", what: "somebody cut off now", method: http.MethodDelete,
		path: "/v1/people/newcomer/sessions", kind: "account", about: "newcomer",
	},
	{
		// Recording that this product was exploited through an issue, and
		// clearing it again. Both decide what the triage record may say — a
		// decision that the issue does not apply is refused while one stands —
		// which is what puts them in the trail rather than in the decision
		// record beside the decisions.
		id: "record-incident", what: "this product exploited through an issue",
		who: "private-triage", method: http.MethodPost,
		path: "/v1/products/mine/issues/CVE-2026-9999/incidents",
		body: `{"known_at":"2026-09-20T14:00:00Z",` +
			`"grounds":"A customer sent packet captures of the management socket."}`,
		kind: "incident", about: "CVE-2026-9999 on mine",
		keep: func(t *testing.T, seen *seeded, answered []byte) {
			t.Helper()
			var kept struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(answered, &kept); err != nil {
				t.Fatal(err)
			}
			seen.record = strconv.FormatInt(kept.ID, 10)
		},
	},
	{
		// Naming the tag that carries the fix decides when a window counting
		// from the fix starts, which is the layer the record sits in.
		id: "name-fix-release", what: "a tag carrying the fix",
		who: "private-triage", method: http.MethodPost,
		kind: "incident", about: "CVE-2026-9999 on mine, fix release",
		drive: func(t *testing.T, r *httpapitest.Reach, seen *seeded) *httptest.ResponseRecorder {
			t.Helper()
			names := catalog.NewStore(r.DB.DB)
			product, err := names.ProductByName(t.Context(), "mine")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := names.DeclareBranchOrTag(t.Context(), product.ID, "v9.0.1", catalog.Tag, nil); err != nil {
				t.Fatal(err)
			}
			return httpapitest.AsPerson(t, r, "private-triage", http.MethodPost,
				seen.fill("/v1/incidents/{record}/fixes"), `{"release":"v9.0.1"}`)
		},
		keep: func(t *testing.T, seen *seeded, answered []byte) {
			t.Helper()
			var named struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(answered, &named); err != nil {
				t.Fatal(err)
			}
			seen.fix = strconv.FormatInt(named.ID, 10)
		},
	},
	{
		id: "withdraw-fix-release", what: "a tag carrying the fix withdrawn",
		who: "private-triage", method: http.MethodDelete,
		path: "/v1/incidents/{record}/fixes/{fix}",
		kind: "incident", about: "CVE-2026-9999 on mine, fix release",
	},
	{
		id: "clear-incident", what: "an incident cleared",
		who: "private-triage", method: http.MethodDelete,
		path: "/v1/incidents/{record}",
		body: `{"because":"The captures were of a different deployment."}`,
		kind: "incident", about: "CVE-2026-9999 on mine",
	},
	{
		// A window decides what every standing attack is watched against,
		// which is the layer a setting sits in.
		id: "declare-response-window", what: "a response window",
		method: http.MethodPost, path: "/v1/response-windows",
		body: `{"name":"Early warning","hours":24}`,
		kind: "setting", about: "Response window Early warning",
		keep: func(t *testing.T, seen *seeded, answered []byte) {
			t.Helper()
			var declared struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(answered, &declared); err != nil {
				t.Fatal(err)
			}
			seen.window = strconv.FormatInt(declared.ID, 10)
		},
	},
	{
		id: "change-response-window", what: "a response window changed",
		method: http.MethodPut, path: "/v1/response-windows/{window}",
		body: `{"name":"Early warning","hours":36}`,
		kind: "setting", about: "Response window Early warning",
	},
	{
		id: "retire-response-window", what: "a response window retired",
		method: http.MethodDelete, path: "/v1/response-windows/{window}",
		kind: "setting", about: "Response window Early warning",
	},
	{
		id: "deactivate-person", what: "somebody deactivated", method: http.MethodPut,
		path: "/v1/people/newcomer/deactivation", kind: "account", about: "newcomer",
	},
	{
		id: "reactivate-person", what: "somebody reactivated", method: http.MethodDelete,
		path: "/v1/people/newcomer/deactivation", kind: "account", about: "newcomer",
	},
}

// outsideTheTrail is every registered write that leaves no row, and why.
//
// The trail is the layer above the triage record rather than part of it: the
// settings, grants and dates that decide what the record says. So a decision
// about a finding is not one of these, and neither is an act whose actor and
// moment are already written on the thing it changed.
//
// A reason here is a decision, not a note. Absorbing a route that should be
// trailed is the failure this whole table exists to make visible, and the way
// it would happen is somebody adding a line rather than a call.
var outsideTheTrail = map[string]string{
	// Reads an upstream's description for somebody to confirm, and writes
	// nothing.
	"inspect-upstream": "writes nothing",
	// Answers a chart query, sent as a body because the query is a tree,
	// and writes nothing.
	"run-query": "writes nothing",
	// Answers several chart queries, sent as a body for the same reason.
	"run-queries": "writes nothing",
	// The decision record (REQ-22). Every one of these is a triage decision
	// or an argument about one, kept beside the decision it belongs to with
	// who made it and when.
	"agree-assessment":             "the decision record",
	"agree-to-disclosure-movement": "the decision record",
	"approve-decision":             "the decision record",
	"assess-issue":                 "the decision record",
	"assign-finding":               "the decision record",
	"assign-code-finding":          "the decision record",
	"assign-matching-findings":     "the decision record",
	"carry-decisions":              "the decision record",
	"comment-on-decision":          "the decision record",
	"decide":                       "the decision record",
	"decide-finding":               "the decision record",
	"decide-in-bulk":               "the decision record",
	"correct-by-source-paths":      "the decision record",
	"correct-by-name":              "the decision record",
	"decide-code-finding":          "the decision record",
	"record-code-finding-as-flaw":  "the flaw's own record, linked to the code finding; an inclusion it carries is trailed as include-code-finding-in-disclosure's is",
	"fix-code-finding":             "the decision record",
	"disclose-issue":               "the decision record",
	"edit-comment":                 "the decision record",
	"edit-issue-note":              "the decision record",
	"extend-disclosure":            "the decision record",
	"shorten-disclosure":           "the decision record",
	"note-on-issue":                "the decision record",
	"plan-upgrade":                 "the decision record",
	"point-decision-elsewhere":     "the decision record",
	"reaffirm-decision":            "the decision record",
	"reaffirm-many":                "the decision record",
	"reaffirm-finding-decision":    "the decision record",
	"add-advisory-issue":           "the decision record",
	"approve-advisory":             "the decision record",
	"drop-advisory-issue":          "the decision record",
	"mark-advisory-release":        "the decision record",
	"record-advisory-issued":       "the decision record",
	"retitle-advisory":             "the decision record",
	"record-finding":               "the decision record",
	"repromise-upgrade":            "the decision record",
	"resolve-finding":              "the decision record",
	"revise-decision":              "the decision record",
	"send-decision-back":           "the decision record",
	"start-advisory":               "the decision record",
	"set-affected-builds":          "the decision record",
	"split-decision":               "the decision record",
	"label-finding":                "the decision record",
	"undo-batch":                   "the decision record",
	"unlabel-finding":              "the decision record",
	"withdraw-assessment":          "the decision record",
	"withdraw-decision":            "the decision record",

	// Recorded on the thing it changed, with who and when. A second row in
	// the trail would be a copy that can disagree with it.
	"log-report-message":         "recorded on the report's correspondence, which names who logged it and when",
	"edit-report":                "recorded in the report's revisions, which name who replaced each and when",
	"note-on-report":             "recorded on the report's notes, which name who wrote each and when",
	"edit-report-note":           "recorded in the note's revisions, which keep what it said before",
	"assign-report":              "recorded in the report's holders, which name who gave it to whom and when",
	"record-report":              "recorded on the report, which names who wrote it down and when",
	"judge-report":               "recorded on the report, which names who judged it and when",
	"rule-reports":               "recorded on the ruling, which names who proposed it and when",
	"approve-report-ruling":      "recorded on the ruling, which names who approved it and when",
	"withdraw-report-ruling":     "recorded on the ruling, which names who withdrew it and when",
	"upload-report-attachment":   "recorded on the attachment, which names who uploaded it",
	"withdraw-advisory-approval": "recorded on the agreement, which names who took it back and when",
	"redact-attachment":          "recorded on the attachment",
	"upload-attachment":          "recorded on the attachment, which names who uploaded it",
	"upload-scan":                "recorded as the scan's provenance",
	"upload-analysis":            "recorded as the run's provenance",
	"record-published-vex":       "recorded as the issuance, which names who published it and when",
	"record-told-outside":        "recorded as the notice, which names who recorded it and when",

	// One person's own, and nothing anybody else reads changes.
	"acknowledge-all-notifications": "their own notifications",
	"acknowledge-notification":      "their own notifications",
	"forget-filter":                 "their own saved filters",
	"save-filter":                   "their own saved filters",
	"set-digest":                    "their own mail",
	"set-chat":                      "their own chat messages",
	"sign-out":                      "their own session",

	// The catalog says what exists. Declaring something new changes nothing
	// about what the record already says of what was there. Bringing back
	// something retired, or filling in what a tag was cut from, does leave a
	// row, which TestBringingBackWhatWasRetiredIsRecordedLikeRetiringIt and
	// TestFillingInWhatATagWasCutFromIsRecorded drive.
	"declare-product":       "the catalog",
	"declare-branch-or-tag": "the catalog",
	"declare-variant":       "the catalog",

	// Work moving, which is recorded where work is.
	"hand-back-assignments": "recorded in the assignment history",

	// Running the tool rather than changing it: a job that was set aside is
	// asked to run again, and nothing about what anybody may do moves.
	"retry-failed-job": "operating the queue",
}

// TestEveryRegisteredWriteIsEitherTrailedOrDeliberatelyNot walks the document
// the server builds and fails on a write that nobody has classified.
//
// This is the half that catches the next route rather than the last one. A
// literal list of acts walks nothing, and a write added beside it records
// nothing with the suite green.
func TestEveryRegisteredWriteIsEitherTrailedOrDeliberatelyNot(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		trailed := map[string]bool{}
		for _, act := range administrativeActs {
			trailed[act.id] = true
		}

		registered := map[string]bool{}
		for _, item := range r.API.OpenAPI().Paths {
			for _, operation := range []*huma.Operation{
				item.Post, item.Put, item.Patch, item.Delete,
			} {
				if operation == nil {
					continue
				}
				registered[operation.OperationID] = true
				switch {
				case trailed[operation.OperationID] && outsideTheTrail[operation.OperationID] != "":
					t.Errorf("%s is both driven as a trailed act and listed as outside the trail",
						operation.OperationID)
				case trailed[operation.OperationID], outsideTheTrail[operation.OperationID] != "":
				default:
					t.Errorf("%s %s (%s) is neither trailed nor deliberately outside the trail: "+
						"record it with core.Noted, or say in outsideTheTrail why it leaves no row",
						operation.Method, operation.Path, operation.OperationID)
				}
			}
		}

		// The other direction, so a route that is renamed or removed takes
		// its classification with it rather than leaving a line that reads as
		// coverage of something that is not there.
		for id := range trailed {
			if !registered[id] {
				t.Errorf("%s is driven as a trailed act and no longer registered", id)
			}
		}
		for id, why := range outsideTheTrail {
			if !registered[id] {
				t.Errorf("%s is listed as outside the trail (%s) and no longer registered", id, why)
			}
		}

		// A walk that reached nothing looks exactly like a walk that found
		// nothing wrong.
		if len(registered) < 70 {
			t.Errorf("only %d writes were reached, so this proves little", len(registered))
		}
	})
}

// TestEveryAdministrativeChangeIsRecorded drives each of them and reads the
// row back.
//
// Three of the things here silently rewrite what this tool reports — the
// deadline windows, the minimum severity, and a support date — so each records
// who moved it. For a tool whose whole output is evidence, anything less is the
// evidence being movable with nothing saying that anybody moved it.
//
// The classification above is what catches a route nobody thought about; this
// is what catches a call that was written and does not do what it says.
func TestEveryAdministrativeChangeIsRecorded(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedWithEvidence(t)
		seen := &seeded{issue: r.Embargoed(t)}

		for _, act := range administrativeActs {
			who := act.who
			if who == "" {
				who = "admin"
			}
			got := act.drive
			if got == nil {
				got = func(t *testing.T, r *httpapitest.Reach, seen *seeded) *httptest.ResponseRecorder {
					return httpapitest.AsPerson(t, r, who, act.method, seen.fill(act.path),
						seen.fill(act.body))
				}
			}
			// Counted before and after, not read off the top.
			//
			// Reading only the newest row lets an act pass with its own write
			// deleted wherever the act above it left a row saying the same
			// three things — which is true of unbinding a group, of
			// withdrawing one's own token, and of taking somebody off a team
			// twice.
			var before httpapitest.Changed
			httpapitest.Read(t, r, "admin", "/v1/administration/changes?limit=1", &before)

			answered := got(t, r, seen)
			if answered.Code >= 300 {
				t.Fatalf("%s (%s) answered %d: %s",
					act.what, act.id, answered.Code, answered.Body.String())
			}
			if act.keep != nil {
				act.keep(t, seen, answered.Body.Bytes())
			}

			var trail httpapitest.Changed
			httpapitest.Read(t, r, "admin", "/v1/administration/changes?limit=1", &trail)
			if trail.Total != before.Total+1 {
				t.Fatalf("%s (%s) left %d rows, want 1",
					act.what, act.id, trail.Total-before.Total)
			}
			if len(trail.Items) == 0 {
				t.Fatalf("%s (%s) left no record of who changed it", act.what, act.id)
			}
			newest := trail.Items[0]
			if newest.Kind != act.kind || newest.About != seen.fill(act.about) {
				t.Errorf("%s (%s) recorded %q/%q, want %q/%q", act.what, act.id,
					newest.Kind, newest.About, act.kind, seen.fill(act.about))
			}
			if newest.By != who {
				t.Errorf("%s (%s) was recorded against %q rather than whoever made it",
					act.what, act.id, newest.By)
			}
		}

		// The prior value is kept, because "who raised the floor to
		// critical" is half the question and the other half is what it was.
		if got := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/settings/triage.minimum-severity",
			`{"value":"critical"}`); got.Code >= 300 {
			t.Fatalf("raising the floor answered %d: %s", got.Code, got.Body.String())
		}
		var trail httpapitest.Changed
		httpapitest.Read(t, r, "admin", "/v1/administration/changes?kind=setting&limit=1", &trail)
		if len(trail.Items) == 0 || trail.Items[0].Was != "medium" ||
			trail.Items[0].Became != "critical" {
			t.Errorf("raising the floor recorded %+v, want medium becoming critical",
				trail.Items)
		}
		// And the first time it was set, nobody had: an absent before is not
		// the same as an empty one.
		httpapitest.Read(t, r, "admin", "/v1/administration/changes?kind=setting&limit=200", &trail)
		first := trail.Items[len(trail.Items)-1]
		if !first.Unset {
			t.Errorf("the first setting of a value reports a previous one: %+v", first)
		}
	})
}

// TestADeactivationIsRecordedEvenWhenTheRestOfTheActFails pins the order the
// note is written in.
//
// Deactivating somebody hands their work back after the deactivation has
// committed, and the hand-back can answer 500 with the deactivation already
// written. The note is written with the deactivation: recorded afterwards, a
// failure leaves a person who cannot sign in and nothing saying who stopped
// them, permanently, because the second attempt finds nothing to move and
// returns before reaching the note at all. The finding table is taken away
// for the first attempt, which fails the hand-back and nothing before it.
func TestADeactivationIsRecordedEvenWhenTheRestOfTheActFails(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		if got := httpapitest.AsPerson(t, r, "admin", http.MethodPost, "/v1/people",
			`{"identity":"leaver"}`); got.Code >= 300 {
			t.Fatalf("recording somebody answered %d: %s", got.Code, got.Body.String())
		}
		restore := dbtest.Hide(t, r.DB, "finding")
		got := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/people/leaver/deactivation", "")
		restore()
		if got.Code != http.StatusInternalServerError {
			t.Fatalf("a deactivation whose hand-back failed answered %d: %s", got.Code, got.Body.String())
		}
		leaver, err := r.Rights.ByIdentity(t.Context(), "leaver")
		if err != nil {
			t.Fatal(err)
		}
		if leaver.DeactivatedAt == nil {
			t.Fatal("the deactivation did not stand, so nothing here tests its record")
		}
		if n := deactivationsOf(t, r, "leaver"); n != 1 {
			t.Errorf("a deactivation whose hand-back failed recorded %d rows, want 1", n)
		}

		// Asking again finishes the hand-back, and moves nothing.
		if got := httpapitest.AsPerson(t, r, "admin", http.MethodPut,
			"/v1/people/leaver/deactivation", ""); got.Code != http.StatusOK {
			t.Fatalf("deactivating again answered %d: %s", got.Code, got.Body.String())
		}
		if n := deactivationsOf(t, r, "leaver"); n != 1 {
			t.Errorf("deactivating again recorded %d rows, want 1", n)
		}
	})
}

// A second deactivation moves nothing and records nothing: a row per attempt
// would say somebody was deactivated twice.
func TestDeactivatingTwiceRecordsOneRow(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		if got := httpapitest.AsPerson(t, r, "admin", http.MethodPost, "/v1/people",
			`{"identity":"leaver"}`); got.Code >= 300 {
			t.Fatalf("recording somebody answered %d: %s", got.Code, got.Body.String())
		}
		for range 2 {
			if got := httpapitest.AsPerson(t, r, "admin", http.MethodPut,
				"/v1/people/leaver/deactivation", ""); got.Code != http.StatusOK {
				t.Fatalf("deactivating answered %d: %s", got.Code, got.Body.String())
			}
		}
		if n := deactivationsOf(t, r, "leaver"); n != 1 {
			t.Errorf("deactivating twice recorded %d rows, want 1", n)
		}
	})
}

// deactivationsOf counts the trail's rows saying somebody was deactivated.
func deactivationsOf(t *testing.T, r *httpapitest.Reach, identity string) int {
	t.Helper()
	var trail httpapitest.Changed
	httpapitest.Read(t, r, "admin", "/v1/administration/changes?kind=account&limit=200", &trail)
	n := 0
	for _, row := range trail.Items {
		if row.About == identity && row.Became == "deactivated" {
			n++
		}
	}
	return n
}

func TestTheTrailIsAnAdministratorsToRead(t *testing.T) {
	// Which role reaches the endpoint, refused on the role alone, so two
	// engines.
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		for _, who := range []string{"triager", "private-triage", "approver"} {
			got := httpapitest.AsPerson(t, r, who, http.MethodGet, "/v1/administration/changes", "")
			if got.Code != http.StatusForbidden && got.Code != http.StatusNotFound {
				t.Errorf("%s read the administration trail, answering %d", who, got.Code)
			}
		}
	})
}

// TestAChangeThatCannotBeRecordedIsNotMade pins the act and its record as one
// transaction.
//
// Written after the change with its failure logged, the record lets a setting
// move with nothing saying who moved it — the state REQ-22 says the record
// exists to prevent, reachable without anybody attacking anything.
//
// The trail table is taken away for the length of the act, which is the one
// way to make the record fail without making the change fail first.
func TestAChangeThatCannotBeRecordedIsNotMade(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		if got := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/settings/triage.minimum-severity",
			`{"value":"medium"}`); got.Code >= 300 {
			t.Fatalf("setting the floor answered %d: %s", got.Code, got.Body.String())
		}

		restore := dbtest.Hide(t, r.DB, "admin_change")
		got := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/settings/triage.minimum-severity",
			`{"value":"critical"}`)
		restore()

		if got.Code < 500 {
			t.Errorf("a change nothing could record answered %d, want a refusal", got.Code)
		}
		// The whole of the point: the setting is what it was.
		var offered struct {
			Items []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"items"`
		}
		httpapitest.Read(t, r, "admin", "/v1/settings", &offered)
		for _, item := range offered.Items {
			if item.Name != "triage.minimum-severity" {
				continue
			}
			if item.Value != "medium" {
				t.Errorf("the floor is %q after a change nothing recorded, want medium",
					item.Value)
			}
			return
		}
		t.Error("the minimum severity is not among the settings offered")
	})
}

// TestTheTrailNamesWhoChangedSomethingByTheIdentityTheySignInUnder pins the
// address in `by`, on the screen and in the file, with the display name beside
// it. A caller matching the trail against a person matches on the identity,
// and a label in its place matches nobody.
func TestTheTrailNamesWhoChangedSomethingByTheIdentityTheySignInUnder(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		if got := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/settings/triage.minimum-severity",
			`{"value":"high"}`); got.Code >= 300 {
			t.Fatalf("raising the floor answered %d: %s", got.Code, got.Body.String())
		}

		var trail struct {
			Items []struct {
				By     string `json:"by"`
				ByName string `json:"by_name"`
			} `json:"items"`
		}
		httpapitest.Read(t, r, "admin", "/v1/administration/changes?kind=setting&limit=1", &trail)
		if len(trail.Items) != 1 || trail.Items[0].By != "admin" ||
			trail.Items[0].ByName != httpapitest.ShownAs("admin") {
			t.Errorf("the trail names who changed it as %+v, want the identity with the "+
				"display name beside it", trail.Items)
		}

		file := httpapitest.AsPerson(t, r, "admin", http.MethodGet,
			"/v1/administration/changes.csv?kind=setting", "")
		if file.Code != http.StatusOK {
			t.Fatalf("exporting answered %d: %s", file.Code, file.Body.String())
		}
		lines, err := csv.NewReader(strings.NewReader(file.Body.String())).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		body := httpapitest.RowsUnder(lines)
		by, label := httpapitest.IndexOf(body[0], "by"), httpapitest.IndexOf(body[0], "by_name")
		if by < 0 || label < 0 {
			t.Fatalf("the file has no by or by_name column: %v", body[0])
		}
		if len(body) < 2 {
			t.Fatal("the file holds no change")
		}
		if body[1][by] != "admin" || body[1][label] != httpapitest.ShownAs("admin") {
			t.Errorf("the file names who changed it as %q (%q), want the identity with "+
				"the display name beside it", body[1][by], body[1][label])
		}
	})
}

// TestTheAuditPermissionReadsTheDeploymentAndNoProduct pins both halves of
// what it grants.
//
// The record proving nobody moved the goalposts is readable by more than the
// people who can move them: an auditor reads every decision and also the
// deadline policy those decisions were measured against, who held which role
// when they were made, and whether any of it changed.
func TestTheAuditPermissionReadsTheDeploymentAndNoProduct(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedWithEvidence(t)

		// The deployment's own records, which is the whole of the grant.
		for _, path := range []string{
			"/v1/administration/changes", "/v1/administration/changes.csv",
			"/v1/settings", "/v1/people",
			"/v1/people/admin", "/v1/roles/bindings", "/v1/roles/mode",
		} {
			if got := httpapitest.AsPerson(t, r, "auditor", http.MethodGet, path, ""); got.Code != http.StatusOK {
				t.Errorf("an auditor reading %s answered %d: %s",
					path, got.Code, got.Body.String())
			}
		}

		// And no product: one the auditor holds nothing on answers as a name
		// nobody declared. A reader reads each path, so a refusal there is the
		// grant's and not the router's.
		for _, path := range []string{"/findings", "/branches-and-tags"} {
			held := "/v1/products/mine" + path
			if got := httpapitest.AsPerson(t, r, "reader", http.MethodGet, held, ""); got.Code != http.StatusOK {
				t.Fatalf("a reader reading %s answered %d, so it asks the auditor nothing: %s",
					held, got.Code, got.Body.String())
			}
			got := httpapitest.AsPerson(t, r, "auditor", http.MethodGet, held, "")
			undeclared := httpapitest.AsPerson(t, r, "auditor", http.MethodGet,
				"/v1/products/nobody-declared"+path, "")
			if got.Code != http.StatusNotFound ||
				strings.ReplaceAll(got.Body.String(), `\"mine\"`, `\"nobody-declared\"`) != undeclared.Body.String() {
				t.Errorf("an auditor reading %s answered %d, want the answer a name nobody "+
					"declared gets (%d): %s", held, got.Code, undeclared.Code, got.Body.String())
			}
		}

		// Nor anything that is not one of those records. What a worker
		// reported quotes what its job was about, and a destination's address
		// is the credential for two of the services it names — so neither is
		// read by the grant that reads the records.
		for _, path := range []string{"/v1/failed-jobs", "/v1/outbound"} {
			if got := httpapitest.AsPerson(t, r, "auditor", http.MethodGet, path, ""); got.Code != http.StatusForbidden {
				t.Errorf("an auditor reading %s answered %d, want 403: %s",
					path, got.Code, got.Body.String())
			}
		}

		// Every write over those same records stays with the administrator.
		for _, act := range []struct {
			method, path, body string
		}{
			{http.MethodPut, "/v1/settings/triage.minimum-severity", `{"value":"high"}`},
			{http.MethodPost, "/v1/people", `{"identity":"someone-else"}`},
		} {
			got := httpapitest.AsPerson(t, r, "auditor", act.method, act.path, act.body)
			if got.Code != http.StatusForbidden {
				t.Errorf("an auditor sending %s %s answered %d, want 403: %s",
					act.method, act.path, got.Code, got.Body.String())
			}
		}
	})
}

// TestBothThingsHeldOverTheDeploymentAreRecorded pins the record against the
// two grants it is read by.
//
// A request granting both records both; written as arms of one switch, the
// audit permission's arm would never run, and the one grant that opens the
// change log would be the change that log does not hold. The table above
// classifies by operation, and both of these are a field on a route already
// listed as trailed, so the table alone does not reach them.
func TestBothThingsHeldOverTheDeploymentAreRecorded(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		if got := httpapitest.AsPerson(t, r, "admin", http.MethodPost, "/v1/people",
			`{"identity":"ada"}`); got.Code >= 300 {
			t.Fatalf("recording somebody answered %d: %s", got.Code, got.Body.String())
		}
		// Both at once, against somebody who already exists, which is the
		// request that recorded one of the two.
		if got := httpapitest.AsPerson(t, r, "admin", http.MethodPost, "/v1/people",
			`{"identity":"ada","admin":true,"audits":true}`); got.Code >= 300 {
			t.Fatalf("granting both answered %d: %s", got.Code, got.Body.String())
		}

		var trail httpapitest.Changed
		httpapitest.Read(t, r, "admin", "/v1/administration/changes?kind=account&limit=200", &trail)
		for _, want := range []struct{ was, became string }{
			{"", "administrator"},
			{"", "auditor"},
		} {
			found := false
			for _, row := range trail.Items {
				if row.About == "ada" && row.Became == want.became && row.Unset == (want.was == "") {
					found = true
				}
			}
			if !found {
				t.Errorf("nothing records ada becoming %s: %+v", want.became, trail.Items)
			}
		}

		// And taking one back is recorded with what it was, which is the half
		// an access review reads.
		if got := httpapitest.AsPerson(t, r, "admin", http.MethodPost, "/v1/people",
			`{"identity":"ada","audits":false}`); got.Code >= 300 {
			t.Fatalf("withdrawing it answered %d: %s", got.Code, got.Body.String())
		}
		httpapitest.Read(t, r, "admin", "/v1/administration/changes?kind=account&limit=200", &trail)
		withdrawn := false
		for _, row := range trail.Items {
			if row.About == "ada" && row.Was == "auditor" && row.Cleared {
				withdrawn = true
			}
		}
		if !withdrawn {
			t.Errorf("nothing records ada ceasing to audit: %+v", trail.Items)
		}
	})
}

// TestNoActHandsItsRecordsFailureToTheCaller walks every trailed route with
// the trail table taken away.
//
// A recorder's error returned straight out of the closure hands the caller the
// driver's own message — the statement text, and for a connection failure the
// address and the user it tried. That is what `WentWrong` exists to stop, and
// a new trailed route written that way is what this catches.
//
// The table is taken away once for the whole walk, because nothing between
// two acts reads it. A rename on SQLite rewrites the whole schema: under the
// race detector on four cores, two renames per act take 15 s and the acts 1 s.
func TestNoActHandsItsRecordsFailureToTheCaller(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedWithEvidence(t)
		seen := &seeded{issue: r.Embargoed(t)}
		drive := func(act trailedAct) *httptest.ResponseRecorder {
			if act.drive != nil {
				return act.drive(t, r, seen)
			}
			who := act.who
			if who == "" {
				who = "admin"
			}
			return httpapitest.AsPerson(t, r, who, act.method, seen.fill(act.path), seen.fill(act.body))
		}

		// What an act names is made with the trail present. With it taken
		// away the act making a rule, an incident or a window is refused, and
		// every act after it names an empty identifier no route answers. Each
		// is made apart from what the walk makes, so the walk's own act meets
		// no conflict before it reaches its record.
		for _, act := range administrativeActs {
			if act.keep == nil {
				continue
			}
			act.drive = nil
			act.body = strings.NewReplacer("kernel", "seeded", "Early warning", "Seeded",
				`"prefix":"tests"`, `"prefix":"seeded"`).Replace(act.body)
			switch act.id {
			case "add-assignment-rule":
				if got := httpapitest.AsPerson(t, r, "admin", http.MethodPost, "/v1/teams",
					`{"name":"seeded"}`); got.Code >= 300 {
					t.Fatalf("seeding a team answered %d: %s", got.Code, got.Body.String())
				}
			case "record-incident":
				act.path = strings.ReplaceAll(act.path, "CVE-2026-9999", "{issue}")
			case "name-fix-release":
				names := catalog.NewStore(r.DB.DB)
				product, err := names.ProductByName(t.Context(), "mine")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := names.DeclareBranchOrTag(t.Context(), product.ID, "v9.0.0", catalog.Tag, nil); err != nil {
					t.Fatal(err)
				}
				act.path, act.body = "/v1/incidents/{record}/fixes", `{"release":"v9.0.0"}`
			}
			answered := drive(act)
			if answered.Code >= 300 {
				t.Fatalf("seeding %s (%s) answered %d: %s",
					act.what, act.id, answered.Code, answered.Body.String())
			}
			act.keep(t, seen, answered.Body.Bytes())
		}

		restore := dbtest.Hide(t, r.DB, "admin_change")
		examined := 0
		for _, act := range administrativeActs {
			got := drive(act)
			examined++
			if strings.HasPrefix(got.Body.String(), "404 page not found") {
				t.Errorf("%s (%s) answers as no route, so it reached no recorder",
					act.what, act.id)
			}

			// Whatever the act would otherwise have answered, what it must
			// not answer is anything a driver wrote. Checked by what a
			// failure reads like rather than by the status: some of these
			// refuse before they reach the recorder at all, which is fine.
			body := got.Body.String()
			for _, leaked := range []string{
				"admin_change", "SQL", "no such table", "syntax", "sqlite", "pq:", "Error 1",
			} {
				if strings.Contains(body, leaked) {
					t.Errorf("%s (%s) answered %d with the database's own words: %s",
						act.what, act.id, got.Code, body)
					break
				}
			}
		}
		restore()
		if examined == 0 {
			t.Fatal("no administrative act was driven, so this checked nothing")
		}
		t.Logf("drove %d administrative acts with the trail table taken away", examined)
	})
}

// TestACaseIsRecordedByTheNamesItResolvedTo pins what a record is composed
// from.
//
// Widening the column does not cover what actually lands in it: a path segment
// carries no length on any route here, and an issue is looked up through a
// normalization that keeps only its first 191 runes — so what resolved and
// what was typed are not the same string, and a record composed from what was
// typed is unbounded. The record is written inside the act, so that is the
// act refused rather than a row quietly missing.
//
// Shown with capitals, which is the small case of the same thing: the lookup
// folds them and the stored name does not have them.
func TestACaseIsRecordedByTheNamesItResolvedTo(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedWithEvidence(t)
		issue := r.Embargoed(t)
		typed := strings.ToLower(issue)
		if typed == issue {
			t.Fatalf("the fixture's issue %q is already folded, so this shows nothing", issue)
		}

		at := "/v1/products/mine/issues/" + url.PathEscape(typed) + "/collaborators/reader"
		if got := httpapitest.AsPerson(t, r, "private-triage", http.MethodPut, at, ""); got.Code >= 300 {
			t.Fatalf("bringing somebody in answered %d: %s", got.Code, got.Body.String())
		}

		var trail httpapitest.Changed
		httpapitest.Read(t, r, "admin", "/v1/administration/changes?kind=case&limit=50", &trail)
		if len(trail.Items) == 0 {
			t.Fatal("bringing somebody into a case recorded nothing")
		}
		newest := trail.Items[0]
		if want := "mine · " + issue + " · reader"; newest.About != want {
			t.Errorf("the record says %q, want %q — the names it resolved to", newest.About, want)
		}
	})
}

// The list of administrative changes and its file state a change's moment
// alike, in UTC. The conversion itself is pinned where a moment is formatted,
// against a time in another zone: the process zone cannot be moved under a
// running server without racing every goroutine that reads it.
func TestTheChangeListAndItsFileStateTheSameMoment(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		if got := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/settings/triage.minimum-severity",
			`{"value":"high"}`); got.Code >= 300 {
			t.Fatalf("raising the floor answered %d: %s", got.Code, got.Body.String())
		}
		var trail struct {
			Items []struct {
				At string `json:"at"`
			} `json:"items"`
		}
		httpapitest.Read(t, r, "admin", "/v1/administration/changes?kind=setting&limit=1", &trail)
		file := httpapitest.AsPerson(t, r, "admin", http.MethodGet,
			"/v1/administration/changes.csv?kind=setting", "")
		lines, err := csv.NewReader(strings.NewReader(file.Body.String())).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		body := httpapitest.RowsUnder(lines)
		at := httpapitest.IndexOf(body[0], "at")
		if at < 0 || len(body) < 2 || len(trail.Items) != 1 {
			t.Fatalf("no change to compare: list %+v, file %v", trail.Items, body)
		}
		if trail.Items[0].At != body[1][at] {
			t.Errorf("the list says %s and the file says %s", trail.Items[0].At, body[1][at])
		}
		if !strings.HasSuffix(trail.Items[0].At, "Z") {
			t.Errorf("the list states %s, which is not UTC", trail.Items[0].At)
		}
	})
}

// The list and the file state every change alike, column for column: who
// made it and their name, what it was about, both values, and whether an
// absent value was never set or was cleared.
func TestTheChangeListAndItsFileStateEveryChangeAlike(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		for _, value := range []string{`{"minimum_severity":"high"}`, `{"minimum_severity":""}`} {
			if got := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/products/mine/minimum-severity",
				value); got.Code >= 300 {
				t.Fatalf("setting the floor answered %d: %s", got.Code, got.Body.String())
			}
		}
		var list struct {
			Items []map[string]any `json:"items"`
		}
		httpapitest.Read(t, r, "admin", "/v1/administration/changes?limit=200", &list)
		file := httpapitest.AsPerson(t, r, "admin", http.MethodGet, "/v1/administration/changes.csv", "")
		lines, err := csv.NewReader(strings.NewReader(file.Body.String())).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		body := httpapitest.RowsUnder(lines)
		if len(body) < 3 || len(body)-1 != len(list.Items) {
			t.Fatalf("the list holds %d changes and the file %d rows", len(list.Items), len(body)-1)
		}
		header := body[0]
		for i, item := range list.Items {
			row := body[i+1]
			for column, name := range header {
				said := ""
				switch v := item[name].(type) {
				case string:
					said = v
				case bool:
					said = strconv.FormatBool(v)
				case nil:
					if name == "unset" || name == "cleared" {
						said = "false"
					}
				}
				if said != row[column] {
					t.Errorf("change %d: the list states %s as %q and the file as %q", i, name, said, row[column])
				}
			}
		}
	})
}

// A trail row and an answer name what a typed name resolved to, so one product,
// alias or key scope is spelled one way however a request spelled it.
func TestATrailRowNamesWhatATypedNameResolvedTo(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedWithEvidence(t)
		issue := r.Embargoed(t)
		newest := func(t *testing.T, kind string) (was, became string) {
			t.Helper()
			var trail httpapitest.Changed
			httpapitest.Read(t, r, "admin", "/v1/administration/changes?kind="+kind+"&limit=1", &trail)
			if len(trail.Items) == 0 {
				t.Fatalf("nothing of kind %s was recorded", kind)
			}
			return trail.Items[0].Was, trail.Items[0].Became
		}

		at := "/v1/products/mine/issues/" + url.PathEscape(issue) + "/aliases/ghsa-2c4j-5f6m-7q8r"
		if got := httpapitest.AsPerson(t, r, "private-triage", http.MethodPut, at, ""); got.Code >= 300 {
			t.Fatalf("recording the name answered %d: %s", got.Code, got.Body.String())
		}
		if _, became := newest(t, "alias"); became != "GHSA-2C4J-5F6M-7Q8R" {
			t.Errorf("recording a name typed in lower case records %q, the name as stored is GHSA-2C4J-5F6M-7Q8R", became)
		}
		if got := httpapitest.AsPerson(t, r, "private-triage", http.MethodDelete, at, ""); got.Code >= 300 {
			t.Fatalf("removing the name answered %d: %s", got.Code, got.Body.String())
		}
		if was, _ := newest(t, "alias"); was != "GHSA-2C4J-5F6M-7Q8R" {
			t.Errorf("removing a name typed in lower case records %q, the name as stored is GHSA-2C4J-5F6M-7Q8R", was)
		}

		got := httpapitest.AsPerson(t, r, "admin", http.MethodPost, "/v1/keys",
			`{"name":"spelled","product":"MINE","branch_or_tag":"Master"}`)
		if got.Code >= 300 {
			t.Fatalf("creating a key answered %d: %s", got.Code, got.Body.String())
		}
		var created struct {
			Item struct {
				Product     string `json:"product"`
				BranchOrTag string `json:"branch_or_tag"`
			} `json:"item"`
		}
		if err := json.Unmarshal(got.Body.Bytes(), &created); err != nil {
			t.Fatal(err)
		}
		if key := created.Item; key.Product != "mine" || key.BranchOrTag != "master" {
			t.Errorf("the key answers %+v, want the names declared: mine · master", created.Item)
		}
		if _, became := newest(t, "credential"); became != "mine · master" {
			t.Errorf("the key's scope is recorded as %q, want the names declared: mine · master", became)
		}

		got = httpapitest.AsPerson(t, r, "admin", http.MethodPost, "/v1/tokens",
			`{"name":"spelled","product":"MINE","lifetime":"24h"}`)
		if got.Code >= 300 {
			t.Fatalf("minting a token answered %d: %s", got.Code, got.Body.String())
		}
		var token struct {
			Product string `json:"product"`
		}
		if err := json.Unmarshal(got.Body.Bytes(), &token); err != nil {
			t.Fatal(err)
		}
		if token.Product != "mine" {
			t.Errorf("the token answers %q, want the name declared: mine", token.Product)
		}
		if _, became := newest(t, "credential"); became != "mine" {
			t.Errorf("the token's reach is recorded as %q, want the name declared: mine", became)
		}

		if got := httpapitest.AsPerson(t, r, "admin", http.MethodPost, "/v1/outbound",
			`{"name":"spelled","kind":"brought-in","url":"https://hooks.example.test/t/abc",`+
				`"secret":"sixteen-characters-at-least"}`); got.Code >= 300 {
			t.Fatalf("adding a destination answered %d: %s", got.Code, got.Body.String())
		}
		if got := httpapitest.AsPerson(t, r, "admin", http.MethodDelete,
			"/v1/outbound/spelled/Brought-In", ""); got.Code >= 300 {
			t.Fatalf("retiring a destination answered %d: %s", got.Code, got.Body.String())
		}
		var trail httpapitest.Changed
		httpapitest.Read(t, r, "admin", "/v1/administration/changes?kind=setting&limit=1", &trail)
		if len(trail.Items) == 0 || trail.Items[0].About != "outbound · spelled · brought-in" {
			t.Errorf("retiring a destination in other capitals recorded %+v, want it named as added", trail.Items)
		}
	})
}
