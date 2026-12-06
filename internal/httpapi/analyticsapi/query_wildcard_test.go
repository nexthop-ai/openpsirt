// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// overTime is backlog and moves asked over three days for product mine, each
// with a %s for further conditions, by the measure each counts.
var overTime = map[string]string{
	"issues_at_components": `{"from":"backlog","measures":["issues_at_components"],` +
		`"every":{"column":"as_of","unit":"day","last":3},"where":[{"field":"product","values":["mine"]}%s]}`,
	"moves": `{"from":"moves","measures":["moves"],` +
		`"every":{"column":"moved_at","unit":"day","last":3},"where":[{"field":"product","values":["mine"]}%s]}`,
}

// chosenNames is the packages an answer over time says it chose.
func chosenNames(a overAnswer) []string {
	var out []string
	for _, c := range a.Notes.Chosen {
		out = append(out, c.Package)
	}
	return out
}

// A name or a package identifier ending in * keeps what the whole names it
// starts keep, and leaves out the rest, now and over time, in the tree and in
// the text alike; chosen names what it matched.
func TestAWildcardKeepsAndLeavesOutEveryNameItStarts(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		for _, c := range []struct{ wild, whole string }{
			{`"LIBNL-*"`, `"libnl-3-200"`},
			{`"libnl-3-*","example.com/*"`, `"libnl-3-200","example.com/socket"`},
			{`"vendored*"`, `"vendored-zlib"`},
		} {
			for _, who := range []string{"private", "reader"} {
				for _, exclude := range []bool{false, true} {
					wild := counted(t, ask(t, r, who, `{"measures":["findings"],"where":[`+
						condition("component", c.wild, exclude)+`]}`))
					whole := counted(t, ask(t, r, who, `{"measures":["findings"],"where":[`+
						condition("component", c.whole, exclude)+`]}`))
					if !slices.Equal(wild, whole) {
						t.Errorf("as %s, open now, %s left out %v counted %v and %s %v", who, c.wild, exclude,
							wild, c.whole, whole)
					}
				}
			}
		}
		for _, c := range []struct {
			field, wild, whole string
			chosen             []string
		}{
			{"component", `"libnl*"`, `"libnl-3-200"`, []string{"pkg:deb/debian/libnl-3-200"}},
			{"component", `"Vendored-*","example.*"`, `"vendored-zlib","example.com/socket"`,
				[]string{"pkg:golang/example.com/socket", "vendored-zlib"}},
			{"purl", `"pkg:deb/debian/LIBNL*"`, `"pkg:deb/debian/libnl-3-200"`, []string{"pkg:deb/debian/libnl-3-200"}},
			{"purl", `"pkg:golang/example.com/sock*"`, `"pkg:golang/example.com/socket"`,
				[]string{"pkg:golang/example.com/socket"}},
		} {
			for measure, query := range overTime {
				for _, who := range []string{"private", "reader"} {
					total := askOver(t, r, who, fmt.Sprintf(query, "")).lastOf(t, measure)
					for _, exclude := range []bool{false, true} {
						wild := askOver(t, r, who, fmt.Sprintf(query, ","+condition(c.field, c.wild, exclude)))
						whole := askOver(t, r, who, fmt.Sprintf(query, ","+condition(c.field, c.whole, exclude)))
						if wild.lastOf(t, measure) != whole.lastOf(t, measure) {
							t.Errorf("%s as %s: %s %s left out %v counted %d and %s %d", measure, who, c.field, c.wild,
								exclude, wild.lastOf(t, measure), c.whole, whole.lastOf(t, measure))
						}
						if who == "private" && !exclude && !slices.Equal(chosenNames(wild), c.chosen) {
							t.Errorf("%s %s chose %v, want %v", c.field, c.wild, chosenNames(wild), c.chosen)
						}
					}
					kept := askOver(t, r, who, fmt.Sprintf(query, ","+condition(c.field, c.wild, false))).lastOf(t, measure)
					left := askOver(t, r, who, fmt.Sprintf(query, ","+condition(c.field, c.wild, true))).lastOf(t, measure)
					if kept == 0 && who == "private" || kept+left != total {
						t.Errorf("%s as %s: %s %s kept %d and left out %d of %d", measure, who, c.field, c.wild,
							kept, left, total)
					}
				}
			}
		}
		for text, tree := range map[string]string{
			"SELECT severity, COUNT(*) FROM open_findings WHERE component NOT IN ('libnl*') GROUP BY severity": `{` +
				`"measures":["findings"],"by":["severity"],"where":[{"field":"component","values":["libnl*"],"exclude":true}]}`,
			"SELECT as_of, COUNT(*) FROM backlog WHERE product = 'mine' AND purl IN ('pkg:deb/debian/libnl*') " +
				"EVERY as_of DAY LAST 2 DAYS": `{"from":"backlog","measures":["issues_at_components"],"where":[` +
				`{"field":"product","values":["mine"]},{"field":"purl","values":["pkg:deb/debian/libnl*"]}],` +
				`"every":{"column":"as_of","unit":"day","last":2}}`,
		} {
			asText := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", textBody(text))
			asTree := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", tree)
			if asText.Code != http.StatusOK || asText.Body.String() != asTree.Body.String() {
				t.Errorf("%s answered %d\n%s\nand as a tree\n%s", text, asText.Code, asText.Body.String(),
					asTree.Body.String())
			}
		}
	})
}

// A %, _, # or backslash before the * matches itself: a name holding another
// character there is neither kept nor left out by it, now and over time.
func TestAWildcardMatchesWhatLikeTreatsAsSpecialAsItself(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		root := httpapitest.SeededRoot
		var named []graph.Described
		var reported []finding.Reported
		for i, name := range []string{"pct%one", "pctxone", "und_one", "undxone", "hsh#one", "hshxone",
			`bsl\one`, "bslxone"} {
			c := graph.Described{Name: name, Version: "1.0"}
			named = append(named, c)
			reported = append(reported, finding.Reported{
				Issue:     finding.Named{Identifier: fmt.Sprintf("CVE-2026-02%02d", i), Severity: "high"},
				Component: c, FixState: finding.FixUnknown,
			})
		}
		var edges []graph.Dependency
		for _, c := range named {
			edges = append(edges, graph.Dependency{Parent: root, Child: c})
		}
		r.ScanAt(t, httpapitest.SeededBuild, "query-wild", graph.Snapshot{Root: root, Components: named,
			Dependencies: edges}, reported)
		for _, start := range []string{"pct%", "und_", "hsh#", `bsl\`} {
			value := `"` + strings.ReplaceAll(start, `\`, `\\`) + `*"`
			all := counted(t, ask(t, r, "private", `{"measures":["findings"]}`))[0]
			kept := counted(t, ask(t, r, "private", `{"measures":["findings"],"where":[`+
				condition("component", value, false)+`]}`))[0]
			left := counted(t, ask(t, r, "private", `{"measures":["findings"],"where":[`+
				condition("component", value, true)+`]}`))[0]
			if kept != 1 || left != all-1 {
				t.Errorf("open now, %s* kept %d and left out %d of %d, want 1 kept", start, kept, left, all)
			}
			query := overTime["issues_at_components"]
			over := askOver(t, r, "private", fmt.Sprintf(query, ","+condition("component", value, false)))
			if got := over.lastOf(t, "issues_at_components"); got != 1 || len(over.Notes.Chosen) != 1 {
				t.Errorf("over time, %s* kept %d, choosing %v, want 1", start, got, chosenNames(over))
			}
		}
	})
}

// A wildcard reads only what the asker reads: a component held only in a
// product the reader cannot read is never counted or named as chosen, and a
// name stated only there leaves nothing out, now and over time; a reader of
// that product sees both.
func TestAWildcardNeverMatchesAComponentTheReaderCannotRead(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		root := httpapitest.SeededRoot
		hidden := graph.Described{Purl: "pkg:deb/debian/hidden-pkg@1.0", Name: "hidden-pkg", Version: "1.0"}
		lib := httpapitest.SeededLib
		r.ScanAt(t, httpapitest.Build{Product: "theirs", BranchOrTag: "master", Variant: "mellanox"}, "query-hidden",
			graph.Snapshot{Root: root, Components: []graph.Described{lib, hidden},
				Dependencies: []graph.Dependency{{Parent: root, Child: lib}, {Parent: root, Child: hidden}}},
			[]finding.Reported{
				{Issue: finding.Named{Identifier: "CVE-2026-0101", Severity: "high"},
					Component: lib, FixState: finding.FixedUpstream, FixedIn: "3.9.0"},
				{Issue: finding.Named{Identifier: "CVE-2026-0301", Severity: "high"},
					Component: hidden, FixState: finding.FixUnknown},
			})
		const over = `{"from":"backlog","measures":["issues_at_components"],` +
			`"every":{"column":"as_of","unit":"day","last":3},"where":[{"field":"product","values":["theirs"]}%s]}`
		for who, want := range map[string]int{"reader": 0, "outsider": 1} {
			now := counted(t, ask(t, r, who, `{"measures":["findings"],"where":[`+
				condition("component", `"hidden*"`, false)+`]}`))[0]
			if now != want {
				t.Errorf("as %s, hidden* kept %d open now, want %d", who, now, want)
			}
			for _, c := range []string{condition("component", `"hidden*"`, false),
				condition("purl", `"pkg:deb/debian/hid*"`, false)} {
				got := askOver(t, r, who, fmt.Sprintf(over, ","+c))
				named := chosenNames(got)
				if want == 0 && (len(named) != 0 || got.lastOf(t, "issues_at_components") > 0) {
					t.Errorf("as %s, %s counted %d and chose %v", who, c, got.lastOf(t, "issues_at_components"), named)
				}
				if want == 1 && !slices.Equal(named, []string{"pkg:deb/debian/hidden-pkg"}) {
					t.Errorf("as %s, %s chose %v", who, c, named)
				}
			}
		}

		// The seeded library stated under another name in theirs alone.
		if _, err := r.DB.DB.NewUpdate().Table("graph_node").
			Set(`"name_folded" = ?`, "stated-in-theirs").
			Where(`"build_id" IN (SELECT "b"."id" FROM "build" AS "b"`+
				` JOIN "branch_or_tag" AS "s" ON "s"."id" = "b"."branch_or_tag_id"`+
				` JOIN "product" AS "p" ON "p"."id" = "s"."product_id" WHERE "p"."name" = ?)`, "theirs").
			Where(`"name_folded" = ?`, graph.Folded(httpapitest.SeededLib.Name)).
			Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		left := `{"measures":["findings"],"where":[` + condition("component", `"stated-in*"`, true) + `]}`
		const backlog = `{"from":"backlog","measures":["issues_at_components"],` +
			`"every":{"column":"as_of","unit":"day","last":3}%s}`
		overLeft := fmt.Sprintf(backlog, `,"where":[`+condition("component", `"stated-in*"`, true)+`]`)
		for who, want := range map[string]int{"reader": 0, "outsider": 1} {
			all := counted(t, ask(t, r, who, `{"measures":["findings"]}`))[0]
			if got := all - counted(t, ask(t, r, who, left))[0]; got != want {
				t.Errorf("a start stated in theirs left %d of %s's %d out, want %d", got, who, all, want)
			}
			all = askOver(t, r, who, fmt.Sprintf(backlog, "")).lastOf(t, "issues_at_components")
			if got := all - askOver(t, r, who, overLeft).lastOf(t, "issues_at_components"); got != want {
				t.Errorf("over time, a start stated in theirs left %d of %s's %d out, want %d", got, who, all, want)
			}
		}
	})
}

// A * anywhere but at the end, a start too short to mean one family, and a
// * on a field taking none are refused, saying what to send, in the tree and
// in the text alike.
func TestAWildcardIsRefusedWhereItIsNoStartOfANameOrPackage(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		const backlog = "SELECT COUNT(*) FROM backlog WHERE product = 'mine' AND %s EVERY as_of DAY"
		for body, says := range map[string]string{
			`{"measures":["findings"],"where":[{"field":"component","values":["*"]}]}`:                                               "three or more",
			`{"measures":["findings"],"where":[{"field":"component","values":["li*"],"exclude":true}]}`:                              "three or more",
			textBody("SELECT COUNT(*) FROM open_findings WHERE component IN ('lin*ux')"):                                             "other than at its end",
			textBody("SELECT COUNT(*) FROM open_findings WHERE component = '*linux'"):                                                "other than at its end",
			textBody(fmt.Sprintf(backlog, "component NOT IN ('linux**')")):                                                           "other than at its end",
			textBody(fmt.Sprintf(backlog, "purl IN ('pkg:*')")):                                                                      "no start of a package identifier",
			textBody(fmt.Sprintf(backlog, "purl IN ('pkg:deb*')")):                                                                   "no start of a package identifier",
			textBody(fmt.Sprintf(backlog, "purl NOT IN ('pkg:deb/debian/linux@6*')")):                                                "no start of a package identifier",
			textBody(fmt.Sprintf(backlog, "purl NOT IN ('pkg:deb/debian/curl@*')")):                                                  "no start of a package identifier",
			textBody(fmt.Sprintf(backlog, "purl IN ('pkg:deb/*/linux*')")):                                                           "other than at its end",
			textBody("SELECT COUNT(*) FROM code_findings WHERE component = 'linux*' EVERY as_of DAY LAST 2 DAYS"):                    "takes no *",
			textBody("SELECT release, COUNT(*) FROM code_releases WHERE product = 'mine' AND component = 'linux*' GROUP BY release"): "takes no *",
		} {
			got := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", body)
			if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), says) {
				t.Errorf("%s answered %d: %s; want it to say %q", body, got.Code, got.Body.String(), says)
			}
		}
	})
}
