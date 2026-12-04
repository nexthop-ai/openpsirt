// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	csvlib "encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/finding/kind"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
	"github.com/nexthop-ai/openpsirt/internal/setting"
)

// queried is the estate every query test reads.
//
// In mine's broadcom build: libnl sits under the build and under a consumer,
// so each issue there is two findings; CVE-2026-0101 is high and fixed there,
// CVE-2026-0103 low and unscheduled there and at a component with no package
// identifier, and CVE-2026-0102 is critical, exploited, unfixed and
// undisclosed at a Go module. Mine's second build holds CVE-2026-0101 once
// more, and theirs holds it once. Two more criticals at the module are in no
// count: CVE-2026-0104 is closed, and CVE-2026-0105 is a code finding.
//
// So for a reader of both halves of mine: 7 findings, 4 issues at
// components, 3 issues and 3 components; for a reader of the disclosed half:
// 6, 3, 2 and 2.
func queried(t *testing.T, r *httpapitest.Reach) {
	t.Helper()
	consumer := httpapitest.SeededConsumer
	lib := httpapitest.SeededLib
	module := graph.Described{Purl: "pkg:golang/example.com/socket@v1.2.0", Name: "example.com/socket", Version: "v1.2.0"}
	vendored := graph.Described{Name: "vendored-zlib", Version: "1.3"}
	root := httpapitest.SeededRoot
	r.ScanAt(t, httpapitest.SeededBuild, "query-broadcom", graph.Snapshot{
		Root:       root,
		Components: []graph.Described{consumer, lib, module, vendored},
		Dependencies: []graph.Dependency{
			{Parent: root, Child: consumer}, {Parent: consumer, Child: lib}, {Parent: root, Child: lib},
			{Parent: root, Child: module}, {Parent: root, Child: vendored},
		},
	}, []finding.Reported{
		{Issue: finding.Named{Identifier: "CVE-2026-0101", Severity: "high"},
			Component: lib, FixState: finding.FixedUpstream, FixedIn: "3.9.0"},
		{Issue: finding.Named{Identifier: "CVE-2026-0102", Severity: "critical", Exploited: true},
			Component: module, FixState: finding.NoFix},
		{Issue: finding.Named{Identifier: "CVE-2026-0103", Severity: "low"},
			Component: lib, FixState: finding.Unscheduled},
		{Issue: finding.Named{Identifier: "CVE-2026-0103", Severity: "low"},
			Component: vendored, FixState: finding.Unscheduled},
		{Issue: finding.Named{Identifier: "CVE-2026-0104", Severity: "critical"},
			Component: module, FixState: finding.FixUnknown},
		{Issue: finding.Named{Identifier: "CVE-2026-0105", Severity: "critical"},
			Component: module, FixState: finding.FixUnknown},
	})

	cat := catalog.NewStore(r.DB.DB)
	mine, err := cat.ProductByName(t.Context(), "mine")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cat.DeclareVariant(t.Context(), mine.ID, "second", true); err != nil {
		t.Fatal(err)
	}
	alone := graph.Snapshot{
		Root: root, Components: []graph.Described{lib},
		Dependencies: []graph.Dependency{{Parent: root, Child: lib}},
	}
	once := []finding.Reported{{Issue: finding.Named{Identifier: "CVE-2026-0101", Severity: "high"},
		Component: lib, FixState: finding.FixedUpstream, FixedIn: "3.9.0"}}
	r.ScanAt(t, httpapitest.Build{Product: "mine", BranchOrTag: "master", Variant: "second"}, "query-second", alone, once)
	r.ScanAt(t, httpapitest.Build{Product: "theirs", BranchOrTag: "master", Variant: "mellanox"}, "query-theirs", alone, once)

	for _, each := range []struct {
		set        string
		value      any
		identifier string
	}{
		{`"visibility" = ?`, access.Private, "CVE-2026-0102"},
		{`"closed_at" = ?`, time.Now().UTC(), "CVE-2026-0104"},
		{`"kind" = ?`, kind.Analysis, "CVE-2026-0105"},
	} {
		if _, err := r.DB.DB.NewUpdate().Table("finding").
			Set(each.set, each.value).
			Where(`"vulnerability_id" IN (SELECT "id" FROM "vulnerability" WHERE "identifier" = ?)`, each.identifier).
			Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

// answer is a query's answer as the API sends it.
type answer struct {
	Columns []struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	} `json:"columns"`
	Rows      [][]any `json:"rows"`
	Truncated bool    `json:"truncated"`
	Notes     struct {
		Limit int `json:"limit"`
	} `json:"notes"`
}

// rowsAsText is an answer's rows with every value written as text, one row a
// line, for comparing whole answers.
func (a answer) rowsAsText() []string {
	out := make([]string, 0, len(a.Rows))
	for _, row := range a.Rows {
		cells := make([]string, 0, len(row))
		for _, v := range row {
			cells = append(cells, fmt.Sprint(v))
		}
		out = append(out, strings.Join(cells, " "))
	}
	return out
}

// ask runs a query as somebody and decodes the answer, failing on anything
// but a 200.
func ask(t *testing.T, r *httpapitest.Reach, who, body string) answer {
	t.Helper()
	got := httpapitest.AsPerson(t, r, who, http.MethodPost, "/v1/query", body)
	if got.Code != http.StatusOK {
		t.Fatalf("%s asked %s and got %d: %s", who, body, got.Code, got.Body.String())
	}
	var out answer
	if err := json.Unmarshal(got.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// exported fetches a query's answer as a file through the link a browser
// follows.
func exported(t *testing.T, r *httpapitest.Reach, who, format, body string) *httptest.ResponseRecorder {
	t.Helper()
	return httpapitest.AsPerson(t, r, who, http.MethodGet,
		"/v1/query."+format+"?query="+url.QueryEscape(body), "")
}

func TestAQueryCountsWhatIsOpenByEachMeasure(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		const totals = `{"measures":["findings","issues_at_components","issues","components"]}`
		for who, want := range map[string]string{
			"private": "7 4 3 3",
			"reader":  "6 3 2 2",
		} {
			got := ask(t, r, who, totals)
			if rows := got.rowsAsText(); !slices.Equal(rows, []string{want}) {
				t.Errorf("%s was answered %v, want %s", who, rows, want)
			}
			if len(got.Columns) != 4 || got.Columns[0].Name != "findings" || got.Columns[0].Kind != "count" {
				t.Errorf("%s was answered the columns %+v", who, got.Columns)
			}
		}
	})
}

func TestAQueryBreaksDownByEachField(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		for _, c := range []struct {
			body string
			want []string
		}{
			// Tied at three, the catalog's order of the bands decides.
			{`{"measures":["findings"],"by":["severity"]}`, []string{"high 3", "low 3", "critical 1"}},
			{`{"measures":["findings"],"by":["severity"],"sort":{"by":"severity"}}`,
				[]string{"critical 1", "high 3", "low 3"}},
			{`{"measures":["findings","issues"],"by":["ecosystem"]}`,
				[]string{"deb 5 2", "golang 1 1", "none 1 1"}},
			{`{"measures":["findings"],"by":["fix_state"],"sort":{"by":"fix_state"}}`,
				[]string{"fixed 3", "none 1", "unscheduled 3"}},
			{`{"measures":["findings"],"by":["exploited"]}`, []string{"false 6", "true 1"}},
			{`{"measures":["findings"],"by":["held"]}`, []string{"false 7"}},
			{`{"measures":["findings"],"by":["variant"],"where":[{"field":"product","values":["mine"]}]}`,
				[]string{"broadcom 6", "second 1"}},
			{`{"measures":["issues_at_components"],"by":["branch_or_tag","variant"],"where":[{"field":"product","values":["mine"]}]}`,
				[]string{"master broadcom 4", "master second 1"}},
			{`{"measures":["findings"],"by":["product"],"where":[{"field":"product","values":["mine","theirs"]}]}`,
				[]string{"mine 7"}},
			{`{"measures":["findings"],"by":["severity","exploited"]}`,
				[]string{"high false 3", "low false 3", "critical true 1"}},
		} {
			if got := ask(t, r, "private", c.body).rowsAsText(); !slices.Equal(got, c.want) {
				t.Errorf("%s answered %v, want %v", c.body, got, c.want)
			}
		}
	})
}

func TestAQueryKeepsWhatItsFiltersName(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		for body, want := range map[string]string{
			`{"measures":["findings"],"where":[{"field":"severity","values":["critical","high"]}]}`:     "4",
			`{"measures":["findings"],"where":[{"field":"ecosystem","values":["DEB"]}]}`:                "5",
			`{"measures":["findings"],"where":[{"field":"ecosystem","values":["none","golang"]}]}`:      "2",
			`{"measures":["findings"],"where":[{"field":"exploited","values":[true]}]}`:                 "1",
			`{"measures":["findings"],"where":[{"field":"held","values":[true]}]}`:                      "0",
			`{"measures":["findings"],"where":[{"field":"fix_state","values":["none","unscheduled"]}]}`: "4",
			`{"measures":["findings"],"where":[{"field":"fix_state","values":["fixed"]},` +
				`{"field":"severity","values":["low"]}]}`: "0",
			`{"measures":["findings"],"where":[{"field":"product","values":["MINE"]},{"field":"variant","values":["second"]}]}`:       "1",
			`{"measures":["findings"],"where":[{"field":"product","values":["mine"]},{"field":"branch_or_tag","values":["master"]}]}`: "7",
			`{"measures":["findings"],"where":[{"field":"product","values":["theirs","never-declared"]}]}`:                            "0",
		} {
			if got := ask(t, r, "private", body).rowsAsText(); !slices.Equal(got, []string{want}) {
				t.Errorf("%s answered %v, want %s", body, got, want)
			}
		}
	})
}

// Every count is narrowed to what the asker reads: an undisclosed finding is
// in no count, no aggregate and no file of somebody who reads only disclosed
// work, and a product somebody holds nothing on is in nothing of theirs.
// rate records a product's own rating of an issue.
func rate(t *testing.T, r *httpapitest.Reach, product, identifier, severity string) {
	t.Helper()
	if _, err := r.DB.DB.NewRaw(`INSERT INTO "issue_rating" ("vulnerability_id", "product_id", "severity")
		SELECT "v"."id", "p"."id", ? FROM "vulnerability" AS "v", "product" AS "p"
		WHERE "v"."identifier" = ? AND "p"."name" = ?`,
		severity, identifier, product).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// A product's own rating of an issue bands it there, and nowhere else.
func TestAQueryBandsByTheProductsOwnRating(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		rate(t, r, "mine", "CVE-2026-0101", "low")
		rate(t, r, "theirs", "CVE-2026-0103", "critical")
		for _, c := range []struct {
			who, body string
			want      []string
		}{
			{"private", `{"measures":["findings"],"by":["severity"],"sort":{"by":"severity"}}`,
				[]string{"critical 1", "low 6"}},
			{"estate-reader", `{"measures":["findings"],"by":["product","severity"]}`,
				[]string{"mine low 6", "theirs high 1"}},
		} {
			if got := ask(t, r, c.who, c.body).rowsAsText(); !slices.Equal(got, c.want) {
				t.Errorf("%s asked %s and was told %v, want %v", c.who, c.body, got, c.want)
			}
		}
	})
}

// Groups tied on the sort are ordered by each breakdown in turn, a closed
// field in its catalog's order. Medium before low is the reverse of the order
// of their words.
func TestAQueryBreaksATieInTheCatalogsOrder(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		rate(t, r, "mine", "CVE-2026-0101", "medium")
		got := ask(t, r, "private", `{"measures":["issues"],"by":["severity"]}`).rowsAsText()
		if want := []string{"critical 1", "medium 1", "low 1"}; !slices.Equal(got, want) {
			t.Errorf("three groups tied at one answered %v, want %v", got, want)
		}
	})
}

// Held is whether anybody, a person or a team, holds a finding; a flaw
// recorded here states no fix, and the chart and the list both call it
// unknown.
func TestAQueryCountsWhoHoldsAndWhatNobodySaid(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		ctx := t.Context()
		var person int64
		if err := r.DB.DB.NewRaw(`SELECT "party_id" FROM "person" WHERE "identity" = ?`, "private").
			Scan(ctx, &person); err != nil {
			t.Fatal(err)
		}
		if _, err := r.DB.DB.NewRaw(`INSERT INTO "party" ("kind") VALUES (?)`, "team").Exec(ctx); err != nil {
			t.Fatal(err)
		}
		var team int64
		if err := r.DB.DB.NewRaw(`SELECT MAX("id") FROM "party"`).Scan(ctx, &team); err != nil {
			t.Fatal(err)
		}
		for identifier, holder := range map[string]int64{"CVE-2026-0102": person, "CVE-2026-0103": team} {
			var one int64
			if err := r.DB.DB.NewRaw(`SELECT MIN("f"."id") FROM "finding" AS "f"
				JOIN "vulnerability" AS "v" ON "v"."id" = "f"."vulnerability_id" WHERE "v"."identifier" = ?`,
				identifier).Scan(ctx, &one); err != nil {
				t.Fatal(err)
			}
			if _, err := r.DB.DB.NewRaw(`UPDATE "finding" SET "assigned_to" = ? WHERE "id" = ?`,
				holder, one).Exec(ctx); err != nil {
				t.Fatal(err)
			}
		}
		const held = `{"measures":["findings"],"by":["held"],"sort":{"by":"held"}}`
		if got := ask(t, r, "private", held).rowsAsText(); !slices.Equal(got, []string{"false 5", "true 2"}) {
			t.Errorf("held answered %v, want false 5 and true 2", got)
		}

		recorded := httpapitest.AsPerson(t, r, "triager", http.MethodPost, "/v1/products/mine/findings",
			`{"builds":[{"branch_or_tag":"master","variant":"broadcom"}],`+
				`"summary":"The management socket answers before anyone has authenticated.",`+
				`"severity":"high","component":"libnl-3-200","disclosed":true}`)
		if recorded.Code != http.StatusCreated {
			t.Fatalf("recording a flaw answered %d: %s", recorded.Code, recorded.Body.String())
		}
		const unknown = `{"measures":["issues_at_components"],"where":[{"field":"fix_state","values":["unknown"]},{"field":"product","values":["mine"]}]}`
		charted := ask(t, r, "triager", unknown).rowsAsText()
		var page struct {
			Total int `json:"total"`
		}
		httpapitest.Read(t, r, "triager", "/v1/products/mine/findings?fix_state=unknown", &page)
		if !slices.Equal(charted, []string{"1"}) || page.Total != 1 {
			t.Errorf("a recorded flaw is unknown %v times on a chart and %d in the list, want 1 and 1", charted, page.Total)
		}

		// Widened to a second build, every row the flaw holds is unknown,
		// the ones it opened in the build added as much as the first.
		var flaw struct {
			Identifier string `json:"identifier"`
		}
		if err := json.Unmarshal(recorded.Body.Bytes(), &flaw); err != nil {
			t.Fatal(err)
		}
		widened := httpapitest.AsPerson(t, r, "triager", http.MethodPut,
			"/v1/products/mine/issues/"+flaw.Identifier+"/builds",
			`{"builds":[{"branch_or_tag":"master","variant":"broadcom"},{"branch_or_tag":"master","variant":"second"}]}`)
		if widened.Code != http.StatusOK || !strings.Contains(widened.Body.String(), `"added":1`) {
			t.Fatalf("widening the flaw answered %d: %s", widened.Code, widened.Body.String())
		}
		var open int
		if err := r.DB.DB.NewRaw(`SELECT COUNT(*) FROM "finding" WHERE "kind" = ? AND "closed_at" IS NULL`,
			kind.Entered).Scan(ctx, &open); err != nil {
			t.Fatal(err)
		}
		const rows = `{"measures":["findings"],"where":[{"field":"fix_state","values":["unknown"]},{"field":"product","values":["mine"]}]}`
		if got := ask(t, r, "triager", rows).rowsAsText(); open < 2 || !slices.Equal(got, []string{strconv.Itoa(open)}) {
			t.Errorf("a flaw in two builds holds %d open rows and %v of them are unknown", open, got)
		}
	})
}

// A branch filter stays inside the one product beside it, though another
// product the asker reads holds a branch of the same name.
func TestAQueryKeepsABranchInsideItsProduct(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		const body = `{"measures":["findings"],"where":[{"field":"product","values":["mine"]},` +
			`{"field":"branch_or_tag","values":["master"]}]}`
		if got := ask(t, r, "estate-reader", body).rowsAsText(); !slices.Equal(got, []string{"6"}) {
			t.Errorf("a branch beside one product answered %v, want 6", got)
		}
	})
}

func TestAQueryCountsOnlyWhatTheAskerMayRead(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		const total = `{"measures":["findings","issues"]}`
		const critical = `{"measures":["findings","issues"],"where":[{"field":"severity","values":["critical"]}]}`
		const byProduct = `{"measures":["findings"],"by":["product","severity"]}`
		// The module holds the one undisclosed issue alone, so leaving it out
		// changes nothing for a reader of disclosed work.
		const withoutModule = `{"measures":["findings","issues"],"where":[` +
			`{"field":"component","values":["example.com/socket"],"exclude":true}]}`
		for _, c := range []struct {
			who                    string
			total, critical, other string
			byProduct              []string
		}{
			{"private", "7 3", "1 1", "6 2", []string{"mine high 3", "mine low 3", "mine critical 1"}},
			{"admin-reader", "7 3", "1 1", "6 2", []string{"mine high 3", "mine low 3", "mine critical 1"}},
			{"reader", "6 2", "0 0", "6 2", []string{"mine high 3", "mine low 3"}},
			{"embargo-reader", "1 1", "1 1", "0 0", []string{"mine critical 1"}},
			{"outsider", "1 1", "0 0", "1 1", []string{"theirs high 1"}},
			{"estate-reader", "7 2", "0 0", "7 2", []string{"mine high 3", "mine low 3", "theirs high 1"}},
			// Administering reads nothing, and neither does security testing
			// reading alone.
			{"admin", "0 0", "0 0", "0 0", nil},
			{"security-testing-reader", "0 0", "0 0", "0 0", nil},
		} {
			if got := ask(t, r, c.who, total).rowsAsText(); !slices.Equal(got, []string{c.total}) {
				t.Errorf("%s was told the totals %v, want %s", c.who, got, c.total)
			}
			if got := ask(t, r, c.who, withoutModule).rowsAsText(); !slices.Equal(got, []string{c.other}) {
				t.Errorf("%s was told %v without the module, want %s", c.who, got, c.other)
			}
			if got := ask(t, r, c.who, critical).rowsAsText(); !slices.Equal(got, []string{c.critical}) {
				t.Errorf("%s was told the criticals %v, want %s", c.who, got, c.critical)
			}
			if got := ask(t, r, c.who, byProduct).rowsAsText(); !slices.Equal(got, c.byProduct) {
				t.Errorf("%s was told by product %v, want %v", c.who, got, c.byProduct)
			}
			file := exported(t, r, c.who, "csv", byProduct)
			if file.Code != http.StatusOK {
				t.Fatalf("%s asked for the file and got %d: %s", c.who, file.Code, file.Body.String())
			}
			records, err := csvlib.NewReader(strings.NewReader(file.Body.String())).ReadAll()
			if err != nil {
				t.Fatalf("%s was handed a file that does not read as CSV: %v", c.who, err)
			}
			var held []string
			for _, row := range httpapitest.RowsUnder(records)[1:] {
				held = append(held, strings.Join(row, " "))
			}
			if !slices.Equal(held, c.byProduct) {
				t.Errorf("%s was handed a file holding %v, want %v", c.who, held, c.byProduct)
			}
		}

		// A product somebody may not read holds nothing for them, answered
		// as one never declared in everything but the query it states, for a query and its file
		// alike, however it is narrowed or broken down.
		for _, rest := range []string{
			``,
			`,{"field":"branch_or_tag","values":["master"]}`,
			`,{"field":"variant","values":["mellanox"]}`,
		} {
			for _, by := range []string{`[]`, `["product"]`, `["severity"]`} {
				answers := map[string]string{}
				rows := map[string][]string{}
				for _, product := range []string{"theirs", "never-declared"} {
					body := `{"measures":["findings"],"by":` + by + `,"where":[{"field":"product","values":["` +
						product + `"]}` + rest + `]}`
					got := httpapitest.AsPerson(t, r, "reader", http.MethodPost, "/v1/query", body)
					file := exported(t, r, "reader", "csv", body)
					if got.Code != http.StatusOK || file.Code != http.StatusOK {
						t.Fatalf("%s answered %d and its file %d: %s", body, got.Code, file.Code, got.Body.String())
					}
					answers[product] = unasked(t, got.Body.String())
					records, err := csvlib.NewReader(strings.NewReader(file.Body.String())).ReadAll()
					if err != nil {
						t.Fatal(err)
					}
					for _, row := range httpapitest.RowsUnder(records) {
						rows[product] = append(rows[product], strings.Join(row, ","))
					}
				}
				if answers["theirs"] != answers["never-declared"] {
					t.Errorf("by %s%s, an unseen product answered\n%s\nand one never declared\n%s",
						by, rest, answers["theirs"], answers["never-declared"])
				}
				if !slices.Equal(rows["theirs"], rows["never-declared"]) {
					t.Errorf("by %s%s, an unseen product's file held %v and one never declared %v",
						by, rest, rows["theirs"], rows["never-declared"])
				}
			}
		}

		// Somebody granted nothing anywhere is refused at the door, as on
		// every read.
		if got := httpapitest.AsPerson(t, r, "nothing", http.MethodPost, "/v1/query", total); got.Code != http.StatusUnauthorized {
			t.Errorf("somebody granted nothing was answered %d: %s", got.Code, got.Body.String())
		}
		if got := exported(t, r, "nothing", "csv", total); got.Code != http.StatusUnauthorized {
			t.Errorf("somebody granted nothing was handed a file: %d: %s", got.Code, got.Body.String())
		}

		// Somebody who is not a person is refused, before anything is read.
		if got := r.AsKey(t, http.MethodPost, "/v1/query"); got != http.StatusForbidden {
			t.Errorf("a pipeline key asking a query answered %d", got)
		}
		if got := r.AsKey(t, http.MethodGet, "/v1/query.csv?query="+url.QueryEscape(total)); got != http.StatusForbidden {
			t.Errorf("a pipeline key asking for a file answered %d", got)
		}
		// Without a query, too: authorization comes before the link is read.
		if got := r.AsKey(t, http.MethodGet, "/v1/query.csv"); got != http.StatusForbidden {
			t.Errorf("a pipeline key asking for a file with no query answered %d", got)
		}
	})
}

func TestAQueryIsCutAtItsLimitAndSaysSo(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		got := ask(t, r, "private", `{"measures":["findings"],"by":["severity"],"limit":2}`)
		if rows := got.rowsAsText(); !slices.Equal(rows, []string{"high 3", "low 3"}) || !got.Truncated || got.Notes.Limit != 2 {
			t.Errorf("a limit of 2 answered %v, truncated %t, limit %d", rows, got.Truncated, got.Notes.Limit)
		}
		whole := ask(t, r, "private", `{"measures":["findings"],"by":["severity"],"limit":3}`)
		if whole.Truncated || len(whole.Rows) != 3 {
			t.Errorf("a limit of exactly the groups answered %d rows, truncated %t", len(whole.Rows), whole.Truncated)
		}

		// The deployment's cap is the limit where none is sent, and a limit
		// past it is refused.
		set := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/settings/"+setting.QueryGroups, `{"value":"2"}`)
		if set.Code >= 300 {
			t.Fatalf("setting the cap answered %d: %s", set.Code, set.Body.String())
		}
		capped := ask(t, r, "private", `{"measures":["findings"],"by":["severity"]}`)
		if !capped.Truncated || len(capped.Rows) != 2 || capped.Notes.Limit != 2 {
			t.Errorf("under a cap of 2 the answer held %d rows, truncated %t", len(capped.Rows), capped.Truncated)
		}
		over := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query",
			`{"measures":["findings"],"by":["severity"],"limit":3}`)
		if over.Code != http.StatusUnprocessableEntity {
			t.Errorf("a limit past the cap answered %d: %s", over.Code, over.Body.String())
		}

		file := exported(t, r, "private", "csv", `{"measures":["findings"],"by":["severity"]}`)
		if !strings.Contains(file.Body.String(), "yes, at 2 groups") {
			t.Errorf("a cut file did not say so:\n%s", file.Body.String())
		}
	})
}

func TestAQueryFileHoldsTheAnswer(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		const body = `{"measures":["findings","issues"],"by":["severity","exploited"]}`
		file := exported(t, r, "private", "csv", body)
		if file.Code != http.StatusOK {
			t.Fatalf("the file answered %d: %s", file.Code, file.Body.String())
		}
		records, err := csvlib.NewReader(strings.NewReader(file.Body.String())).ReadAll()
		if err != nil {
			t.Fatalf("the file does not read as CSV: %v\n%s", err, file.Body.String())
		}
		rows := httpapitest.RowsUnder(records)
		want := [][]string{
			{"severity", "exploited", "findings", "issues"},
			{"high", "false", "3", "1"}, {"low", "false", "3", "1"}, {"critical", "true", "1", "1"},
		}
		if !slices.EqualFunc(rows, want, slices.Equal) {
			t.Errorf("the file holds %v, want %v", rows, want)
		}
		if !strings.Contains(file.Body.String(), `""measures"":[""findings"",""issues""]`) {
			t.Errorf("the file does not state its query:\n%s", file.Body.String())
		}

		file = exported(t, r, "private", "json", body)
		var held struct {
			Items []map[string]string `json:"items"`
		}
		if err := json.Unmarshal(file.Body.Bytes(), &held); err != nil {
			t.Fatalf("the JSON file does not read: %v\n%s", err, file.Body.String())
		}
		if len(held.Items) != 3 || held.Items[2]["severity"] != "critical" || held.Items[2]["findings"] != "1" {
			t.Errorf("the JSON file holds %v", held.Items)
		}
	})
}

// Every malformed query is refused, saying what was wrong. A name the
// catalog does not hold is refused whatever it looks like, so SQL in a name
// never reaches a statement.
func TestAQueryEveryShapeOfMistakeIsRefused(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		for body, says := range map[string]string{
			`{}`:                                   "names no measure",
			`{"measures":[]}`:                      "names no measure",
			`{"measures":["vulnerabilities"]}`:     "no measure is called",
			`{"measures":["findings","findings"]}`: "named twice",
			`{"measures":["findings; DROP TABLE \"finding\""]}`:                                                                     "no measure is called",
			`{"measures":["COUNT(*)"]}`:                                                                                             "no measure is called",
			`{"measures":["findings"],"by":["\"f\".\"visibility\""]}`:                                                               "no breakdown is called",
			`{"measures":["findings"],"by":["visibility"]}`:                                                                         "no breakdown is called",
			`{"measures":["findings"],"by":["severity","severity"]}`:                                                                "named twice",
			`{"measures":["findings"],"by":["severity","ecosystem","fix_state","held"]}`:                                            "at most 3",
			`{"measures":["findings"],"by":["branch_or_tag"]}`:                                                                      "needs exactly one product",
			`{"measures":["findings"],"by":["product","variant"]}`:                                                                  "needs exactly one product",
			`{"measures":["findings"],"by":["variant"],"where":[{"field":"product","values":["mine","theirs"]}]}`:                   "needs exactly one product",
			`{"measures":["findings"],"where":[{"field":"branch_or_tag","values":["master"]}]}`:                                     "needs exactly one product",
			`{"measures":["findings"],"where":[{"field":"product","values":["mine","theirs"]},{"field":"variant","values":["x"]}]}`: "needs exactly one product",
			`{"measures":["findings"],"product":"mine"}`:                                                                            `product is a filter: send {\"field\":\"product\",\"values\":[…]} in where`,
			`{"measures":["findings"],"branch_or_tag":"master"}`:                                                                    `branch_or_tag is a filter: send {\"field\":\"branch_or_tag\",\"values\":[…]} in where`,
			`{"measures":["findings"],"variant":["x"]}`:                                                                             `variant is a filter: send {\"field\":\"variant\",\"values\":[…]} in where`,
			`{"measures":["findings"],"where":[{"field":"visibility","values":["private"]}]}`:                                       "no filter is called",
			`{"measures":["findings"],"where":[{"field":"1=1 OR \"f\".\"kind\"","values":["x"]}]}`:                                  "no filter is called",
			`{"measures":["findings"],"where":[{"field":"severity","values":[]}]}`:                                                  "names no value",
			`{"measures":["findings"],"where":[{"field":"severity","values":["urgent"]}]}`:                                          "is not a value of severity: send one of critical",
			`{"measures":["findings"],"where":[{"field":"severity","values":["high') OR ('1'='1"]}]}`:                               "is not a value of severity",
			`{"measures":["findings"],"where":[{"field":"severity","values":[4]}]}`:                                                 "takes text",
			`{"measures":["findings"],"where":[{"field":"severity","values":["high","HIGH"]}]}`:                                     "twice",
			`{"measures":["findings"],"where":[{"field":"exploited","values":["true"]}]}`:                                           "takes true or false",
			`{"measures":["findings"],"where":[{"field":"ecosystem","values":["deb'/*"]}]}`:                                         "is not a package type",
			`{"measures":["findings"],"where":[{"field":"severity","values":["high"]},{"field":"severity","values":["low"]}]}`:      "filtered twice",
			`{"measures":["findings"],"sort":{"by":"severity"}}`:                                                                    "none of its breakdowns or measures",
			`{"measures":["findings"],"sort":{"by":"\"m_findings\""}}`:                                                              "none of its breakdowns or measures",
			`{"measures":["findings"],"limit":0}`:                                                                                   "the limit is 0",
			`{"measures":["findings"],"limit":-1}`:                                                                                  "the limit is -1",
			`{"measures":["findings"],"limit":501}`:                                                                                 "the limit is 501",
			// An unknown product beside a malformed query is refused as
			// malformed: no name is resolved on its own.
			`{"measures":["vulnerabilities"],"where":[{"field":"product","values":["never-declared"]}]}`: "no measure is called",
		} {
			for form, got := range map[string]*httptest.ResponseRecorder{
				"query": httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", body),
				"file":  exported(t, r, "private", "csv", body),
			} {
				if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), says) {
					t.Errorf("a %s of %s answered %d, wanted 422 saying %q: %s", form, body, got.Code, says, got.Body.String())
				}
			}
		}

		// A link carries the query as text, so what a body's decoding refuses
		// is refused here in words.
		long := `{"measures":["findings"],"where":[{"field":"ecosystem","values":["` +
			strings.Repeat("a", 4096) + `"]}]}`
		for link, says := range map[string]string{
			"/v1/query.csv":        "the link carries no query",
			"/v1/query.csv?query=": "the link carries no query",
			"/v1/query.csv?query=" + url.QueryEscape(`{"measures":`):                          "is not a query",
			"/v1/query.csv?query=" + url.QueryEscape(`["findings"]`):                          "is not a query",
			"/v1/query.csv?query=" + url.QueryEscape(`{"measures":["findings"],"table":"f"}`): "is not a query",
			"/v1/query.csv?query=" + url.QueryEscape(`{"measures":["findings"]}{}`):           "more than one value",
			"/v1/query.csv?query=" + url.QueryEscape(long):                                    "past the 4096 a link carries",
		} {
			got := httpapitest.AsPerson(t, r, "private", http.MethodGet, link, "")
			if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), says) {
				t.Errorf("%.60s answered %d, wanted 422 saying %q: %s", link, got.Code, says, got.Body.String())
			}
		}

		// Too many values in one condition, against the cap.
		values := make([]string, 51)
		for i := range values {
			values[i] = fmt.Sprintf(`"type%d"`, i)
		}
		got := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query",
			`{"measures":["findings"],"where":[{"field":"ecosystem","values":[`+strings.Join(values, ",")+`]}]}`)
		if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), "at most 50") {
			t.Errorf("51 values answered %d: %s", got.Code, got.Body.String())
		}
	})
}

func TestTheQueryCatalogListsWhatAQueryMayName(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		var cat struct {
			Measures []struct {
				Name       string   `json:"name"`
				Breakdowns []string `json:"breakdowns"`
			} `json:"measures"`
			Fields []struct {
				Name   string   `json:"name"`
				Kind   string   `json:"kind"`
				Values []string `json:"values"`
				Filter bool     `json:"filter"`
			} `json:"fields"`
			Limits struct {
				Groups       int `json:"groups"`
				FilterValues int `json:"filter_values"`
				Breakdowns   int `json:"breakdowns"`
			} `json:"limits"`
		}
		httpapitest.Read(t, r, "reader", "/v1/query/catalog", &cat)
		if len(cat.Measures) == 0 || len(cat.Fields) == 0 {
			t.Fatalf("the catalog lists nothing: %+v", cat)
		}
		if cat.Limits != (struct {
			Groups       int `json:"groups"`
			FilterValues int `json:"filter_values"`
			Breakdowns   int `json:"breakdowns"`
		}{setting.DefaultQueryGroups, setting.DefaultQueryFilterValues, setting.DefaultQueryBreakdowns}) {
			t.Errorf("the catalog states the bounds %+v", cat.Limits)
		}
		for _, f := range cat.Fields {
			if f.Name == "severity" && !slices.Equal(f.Values, finding.Bands()) {
				t.Errorf("severity takes %v", f.Values)
			}
		}
		if got := r.AsKey(t, http.MethodGet, "/v1/query/catalog"); got != http.StatusForbidden {
			t.Errorf("a pipeline key reading the catalog answered %d", got)
		}
	})
}

// The worked examples in the chart query design document and the published
// guide, each with the answer they show, as JSON and as text.
func TestTheDocumentedQueriesAnswerAsDocumented(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		for _, c := range []struct {
			body    string
			text    string
			columns []string
			rows    []string
			limit   int
		}{
			{`{"measures": ["findings"], "by": ["severity"]}`,
				"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity",
				[]string{"severity text", "findings count"}, []string{"high 3", "low 3", "critical 1"}, 500},
			{`{"measures": ["issues"], "by": ["ecosystem", "fix_state"],
			  "where": [{"field": "severity", "values": ["critical", "high"]},
			    {"field": "product", "values": ["mine"]}, {"field": "branch_or_tag", "values": ["master"]}],
			  "sort": {"by": "issues", "descending": true}, "limit": 10}`,
				`SELECT ecosystem, fix_state, COUNT(DISTINCT issue)
FROM open_findings
WHERE severity IN ('critical', 'high') AND product = 'mine' AND branch_or_tag = 'master'
GROUP BY ecosystem, fix_state
ORDER BY COUNT(DISTINCT issue) DESC
LIMIT 10`,
				[]string{"ecosystem text", "fix_state text", "issues count"},
				[]string{"deb fixed 1", "golang none 1"}, 10},
			{`{"measures": ["components"], "by": ["product"], "where": [{"field": "exploited", "values": [true]}]}`,
				"SELECT product, COUNT(DISTINCT component) FROM open_findings WHERE exploited = TRUE GROUP BY product",
				[]string{"product text", "components count"}, []string{"mine 1"}, 500},
		} {
			got := ask(t, r, "private", c.body)
			var columns []string
			for _, col := range got.Columns {
				columns = append(columns, col.Name+" "+col.Kind)
			}
			if !slices.Equal(columns, c.columns) || !slices.Equal(got.rowsAsText(), c.rows) ||
				got.Truncated || got.Notes.Limit != c.limit {
				t.Errorf("%s answered columns %v, rows %v, truncated %t, limit %d", c.body,
					columns, got.rowsAsText(), got.Truncated, got.Notes.Limit)
			}

			// The text answers byte for byte as the JSON, and so do their
			// files' rows.
			asJSON := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", c.body)
			asText := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", textBody(c.text))
			if asText.Code != http.StatusOK || asText.Body.String() != asJSON.Body.String() {
				t.Errorf("%s answered %d\n%s\nand as JSON\n%s", c.text, asText.Code, asText.Body.String(), asJSON.Body.String())
			}
			if got, want := fileRows(t, exportedText(t, r, "private", "csv", c.text)),
				fileRows(t, exported(t, r, "private", "csv", c.body)); !slices.Equal(got, want) {
				t.Errorf("%s was filed as %v, and as JSON %v", c.text, got, want)
			}
		}

		// The text examples over time and by release answer as their trees
		// do, as a query and as a file.
		for text, body := range map[string]string{
			`SELECT as_of, severity, fix_released, COUNT(*)
FROM backlog
WHERE product = 'mine' AND severity IN ('critical', 'high') AND dismissed = FALSE
EVERY as_of DAY SINCE DATE '2026-01-05'
GROUP BY severity, fix_released`: `{"from": "backlog", "measures": ["issues_at_components"], "by": ["severity", "fix_released"],
			  "where": [{"field": "product", "values": ["mine"]}, {"field": "severity", "values": ["critical", "high"]},
			    {"field": "dismissed", "values": [false]}],
			  "every": {"column": "as_of", "unit": "day", "since": "2026-01-05"}}`,
			"SELECT moved_at, move, COUNT(*) FROM moves WHERE product = 'mine' EVERY moved_at WEEK LAST 12 WEEKS GROUP BY move": `{"from": "moves", "measures": ["moves"], "by": ["move"],
			  "where": [{"field": "product", "values": ["mine"]}], "every": {"column": "moved_at", "unit": "week", "last": 12}}`,
			"SELECT built_at, severity, COUNT(*) FROM backlog WHERE product = 'mine' EVERY built_at WEEK GROUP BY severity": `{"from": "backlog", "measures": ["issues_at_components"], "by": ["severity"],
			  "where": [{"field": "product", "values": ["mine"]}], "every": {"column": "built_at", "unit": "week"}}`,
			"SELECT release, COUNT(*) FROM open_findings WHERE product = 'mine' GROUP BY release ORDER BY release DESC LIMIT 12": `{"measures": ["findings"], "by": ["release"],
			  "where": [{"field": "product", "values": ["mine"]}], "sort": {"by": "release", "descending": true}, "limit": 12}`,
			"SELECT opened_at, severity, COUNT(*) FROM open_findings EVERY opened_at WEEK LAST 12 WEEKS GROUP BY severity": `{"measures": ["findings"], "by": ["severity"],
			  "every": {"column": "opened_at", "unit": "week", "last": 12}}`,
			"SELECT severity, COUNT(*) FROM open_findings WHERE product = 'mine' AND component NOT IN ('linux') GROUP BY severity": `{"measures": ["findings"], "by": ["severity"],
			  "where": [{"field": "product", "values": ["mine"]}, {"field": "component", "values": ["linux"], "exclude": true}]}`,
			"SELECT as_of, COUNT(*) FROM backlog WHERE product = 'mine' AND component NOT IN ('linux', 'linux-libc-dev') EVERY as_of WEEK LAST 12 WEEKS": `{"from": "backlog", "measures": ["issues_at_components"],
			  "where": [{"field": "product", "values": ["mine"]}, {"field": "component", "values": ["linux", "linux-libc-dev"], "exclude": true}],
			  "every": {"column": "as_of", "unit": "week", "last": 12}}`,
		} {
			asJSON := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", body)
			asText := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", textBody(text))
			if asJSON.Code != http.StatusOK || asText.Code != http.StatusOK || asText.Body.String() != asJSON.Body.String() {
				t.Errorf("%s answered %d\n%s\nand as JSON %d\n%s", text, asText.Code, asText.Body.String(),
					asJSON.Code, asJSON.Body.String())
			}
			if got, want := fileRows(t, exportedText(t, r, "private", "csv", text)),
				fileRows(t, exported(t, r, "private", "csv", body)); !slices.Equal(got, want) {
				t.Errorf("%s was filed as %v, and as JSON %v", text, got, want)
			}
		}
	})
}
