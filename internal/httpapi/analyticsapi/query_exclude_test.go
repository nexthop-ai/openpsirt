// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// counted is an answer's one row of counts as whole numbers.
func counted(t *testing.T, a answer) []int {
	t.Helper()
	if len(a.Rows) != 1 {
		t.Fatalf("answered %v, want one row", a.Rows)
	}
	out := make([]int, 0, len(a.Rows[0]))
	for _, v := range a.Rows[0] {
		n, ok := v.(float64)
		if !ok {
			t.Fatalf("%v is no count", v)
		}
		out = append(out, int(n))
	}
	return out
}

// condition is one filter as JSON, keeping its values or leaving them out.
func condition(field, values string, exclude bool) string {
	if exclude {
		return `{"field":"` + field + `","values":[` + values + `],"exclude":true}`
	}
	return `{"field":"` + field + `","values":[` + values + `]}`
}

// The estate is queried's: libnl and a module with a package identifier, and
// vendored-zlib with none, whose ecosystem is none. A value left out keeps
// every finding the same value kept does not, a finding with no identifier
// included, so the two add up to the total on every field, read now and by
// the day each opened. Findings are counted, since a distinct count over two
// parts does not add up to the whole.
func TestAValueLeftOutCountsTheTotalLessTheValueKept(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		const mine = `{"field":"product","values":["mine"]}`
		cases := []struct {
			field, values string
			beside        string
			kept          int
		}{
			{"component", `"libnl-3-200"`, "", 5},
			{"component", `"LIBNL-3-200","vendored-zlib"`, "", 6},
			{"ecosystem", `"none"`, "", 1},
			{"ecosystem", `"deb"`, "", 5},
			{"fix_state", `"fixed"`, "", 3},
			{"severity", `"low","critical"`, "", 4},
			{"product", `"mine"`, "", 7},
			{"variant", `"second"`, mine, 1},
			{"branch_or_tag", `"master"`, mine, 7},
		}
		for _, c := range cases {
			for _, shape := range []string{
				`{"measures":["findings"]%s}`,
				`{"measures":["findings"],"every":{"column":"opened_at","unit":"day","last":1}%s}`,
			} {
				where := func(rest string) string {
					var parts []string
					if c.beside != "" {
						parts = append(parts, c.beside)
					}
					if rest != "" {
						parts = append(parts, rest)
					}
					if len(parts) == 0 {
						return ""
					}
					return `,"where":[` + strings.Join(parts, ",") + `]`
				}
				for _, who := range []string{"private", "reader"} {
					total := lastCounts(t, r, who, fmt.Sprintf(shape, where("")))
					kept := lastCounts(t, r, who, fmt.Sprintf(shape, where(condition(c.field, c.values, false))))
					left := lastCounts(t, r, who, fmt.Sprintf(shape, where(condition(c.field, c.values, true))))
					for i := range total {
						if kept[i]+left[i] != total[i] {
							t.Errorf("as %s, %s %s kept %v and left out %v of %v", who, c.field, c.values, kept, left, total)
							break
						}
					}
					if who == "private" && !strings.Contains(shape, "every") && kept[0] != c.kept {
						t.Errorf("%s %s kept %d findings, want %d", c.field, c.values, kept[0], c.kept)
					}
				}
			}
		}
	})
}

// lastCounts is the counts of an answer's one row, or of its last period.
func lastCounts(t *testing.T, r *httpapitest.Reach, who, body string) []int {
	t.Helper()
	got := ask(t, r, who, body)
	if len(got.Rows) == 0 {
		t.Fatalf("%s answered no rows", body)
	}
	last := got.Rows[len(got.Rows)-1]
	var out []int
	for i, column := range got.Columns {
		if column.Kind == "count" {
			out = append(out, int(last[i].(float64)))
		}
	}
	return out
}

// Over time, a component, a package identifier prefix or an ecosystem left out
// keeps what the same values kept do not; the component with no identifier is
// chosen by no prefix and no ecosystem, so leaving one out keeps it.
func TestAPackageLeftOutOverTimeCountsTheTotalLessThePackageKept(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		const backlog = `{"from":"backlog","measures":["issues_at_components"],` +
			`"every":{"column":"as_of","unit":"day","last":3},"where":[{"field":"product","values":["mine"]}%s]}`
		const moves = `{"from":"moves","measures":["moves"],` +
			`"every":{"column":"moved_at","unit":"day","last":3},"where":[{"field":"product","values":["mine"]}%s]}`
		for _, c := range []struct {
			field, values string
			// kept and left are what the private reader counts on the last day.
			kept, left int
		}{
			{"component", `"libnl-3-200"`, 2, 2},
			{"component", `"libnl-3-200","Vendored-Zlib"`, 3, 1},
			{"purl", `"pkg:deb/debian/"`, 2, 2},
			{"purl", `"pkg:deb/debian/libnl-3-200","pkg:golang/"`, 3, 1},
			{"ecosystem", `"deb"`, 2, 2},
			{"ecosystem", `"deb","golang"`, 3, 1},
		} {
			for _, query := range []string{backlog, moves} {
				measure := "issues_at_components"
				if query == moves {
					measure = "moves"
				}
				for _, who := range []string{"private", "reader"} {
					total := askOver(t, r, who, fmt.Sprintf(query, "")).lastOf(t, measure)
					kept := askOver(t, r, who, fmt.Sprintf(query, ","+condition(c.field, c.values, false))).lastOf(t, measure)
					left := askOver(t, r, who, fmt.Sprintf(query, ","+condition(c.field, c.values, true))).lastOf(t, measure)
					if kept+left != total {
						t.Errorf("%s as %s: %s %s kept %d and left out %d of %d", measure, who, c.field, c.values,
							kept, left, total)
					}
					if who == "private" && query == backlog && (kept != c.kept || left != c.left) {
						t.Errorf("%s %s kept %d and left out %d, want %d and %d", c.field, c.values, kept, left,
							c.kept, c.left)
					}
				}
			}
		}

		// A count's own condition leaving bands out counts what the same
		// bands kept do not.
		got := askOver(t, r, "private", `{"text":"SELECT COUNT(*) AS open, `+
			`COUNT(*) FILTER (WHERE severity IN ('low')) AS low, `+
			`COUNT(*) FILTER (WHERE severity NOT IN ('low')) AS worse `+
			`FROM backlog WHERE product = 'mine' EVERY as_of DAY LAST 3 DAYS"}`)
		if open, low, worse := got.lastOf(t, "open"), got.lastOf(t, "low"), got.lastOf(t, "worse"); low+worse != open ||
			low == 0 || worse == 0 {
			t.Errorf("of %d open, %d are low and %d are not", open, low, worse)
		}

		// Moves left out count what the same moves kept do not.
		for _, values := range []string{`"baseline"`, `"baseline","new"`} {
			total := askOver(t, r, "private", fmt.Sprintf(moves, "")).lastOf(t, "moves")
			kept := askOver(t, r, "private", fmt.Sprintf(moves, ","+condition("move", values, false))).lastOf(t, "moves")
			left := askOver(t, r, "private", fmt.Sprintf(moves, ","+condition("move", values, true))).lastOf(t, "moves")
			if kept == 0 || kept+left != total {
				t.Errorf("moves %s kept %d and left out %d of %d", values, kept, left, total)
			}
		}

		// A package chosen by leaving others out names none of them.
		left := askOver(t, r, "private", fmt.Sprintf(backlog, ","+condition("component", `"libnl-3-200"`, true)))
		if len(left.Notes.Chosen) != 0 {
			t.Errorf("leaving a component out named the packages %v as chosen", left.Notes.Chosen)
		}
	})
}

// A value left out that the reader cannot see leaves out nothing the reader
// reads: an issue held only undisclosed, now and over time, and a product the
// reader cannot read, answered as one never declared.
func TestAValueLeftOutThatTheReaderCannotSeeChangesNothing(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		module := condition("component", `"example.com/socket"`, true)
		for _, shape := range []string{
			`{"measures":["findings","issues_at_components","issues","components"],"by":["severity"]%s}`,
			`{"from":"backlog","measures":["issues_at_components"],"by":["severity"],` +
				`"every":{"column":"as_of","unit":"day","last":3}%s}`,
		} {
			all := httpapitest.AsPerson(t, r, "reader", http.MethodPost, "/v1/query", fmt.Sprintf(shape, ""))
			without := httpapitest.AsPerson(t, r, "reader", http.MethodPost, "/v1/query",
				fmt.Sprintf(shape, `,"where":[`+module+`]`))
			if all.Code != http.StatusOK || without.Code != http.StatusOK {
				t.Fatalf("answered %d and %d: %s", all.Code, without.Code, without.Body.String())
			}
			if unasked(t, all.Body.String()) != unasked(t, without.Body.String()) {
				t.Errorf("leaving out a component the reader sees nothing of changed\n%s\ninto\n%s",
					all.Body.String(), without.Body.String())
			}
		}
		answers := map[string]string{}
		for _, product := range []string{"theirs", "never-declared"} {
			body := `{"measures":["findings"],"by":["product","severity"],"where":[` +
				condition("product", `"`+product+`"`, true) + `]}`
			got := httpapitest.AsPerson(t, r, "reader", http.MethodPost, "/v1/query", body)
			if got.Code != http.StatusOK {
				t.Fatalf("%s answered %d: %s", body, got.Code, got.Body.String())
			}
			answers[product] = unasked(t, got.Body.String())
		}
		if answers["theirs"] != answers["never-declared"] {
			t.Errorf("leaving out an unseen product answered\n%s\nand one never declared\n%s",
				answers["theirs"], answers["never-declared"])
		}
	})
}

// A name a build stated is matched only in the products the reader reads, so
// a name stated in an unread product leaves nothing out of the reader's
// answer, and leaves the component out for a reader of that product, now and
// over time.
func TestANameStatedInAnUnreadProductLeavesNothingOut(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		if _, err := r.DB.DB.NewUpdate().Table("graph_node").
			Set(`"name_folded" = ?`, "stated-in-theirs").
			Where(`"build_id" IN (SELECT "b"."id" FROM "build" AS "b"`+
				` JOIN "branch_or_tag" AS "s" ON "s"."id" = "b"."branch_or_tag_id"`+
				` JOIN "product" AS "p" ON "p"."id" = "s"."product_id" WHERE "p"."name" = ?)`, "theirs").
			Where(`"name_folded" = ?`, graph.Folded(httpapitest.SeededLib.Name)).
			Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		left := `{"measures":["findings"],"where":[` + condition("component", `"stated-in-theirs"`, true) + `]}`
		for who, want := range map[string]int{"reader": 0, "outsider": 1} {
			all := counted(t, ask(t, r, who, `{"measures":["findings"]}`))[0]
			if got := all - counted(t, ask(t, r, who, left))[0]; got != want {
				t.Errorf("a name stated in theirs left %d of %s's %d out, want %d", got, who, all, want)
			}
		}
		const backlog = `{"from":"backlog","measures":["issues_at_components"],` +
			`"every":{"column":"as_of","unit":"day","last":3}%s}`
		over := fmt.Sprintf(backlog, `,"where":[`+condition("component", `"stated-in-theirs"`, true)+`]`)
		for who, want := range map[string]int{"reader": 0, "outsider": 1} {
			all := askOver(t, r, who, fmt.Sprintf(backlog, "")).lastOf(t, "issues_at_components")
			if got := all - askOver(t, r, who, over).lastOf(t, "issues_at_components"); got != want {
				t.Errorf("over time, a name stated in theirs left %d of %s's %d out, want %d", got, who, all, want)
			}
		}
	})
}

// Leaving releases out keeps the product's other tags, never a branch: a
// release is a tag.
func TestAReleaseLeftOutKeepsTheOtherTagsAlone(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		r.ScannedTag(t, "v1", "3.7.0")
		r.ScannedTag(t, "v2", "3.8.0")
		count := func(where string) int {
			return counted(t, ask(t, r, "private", `{"measures":["findings"],"where":[`+
				`{"field":"product","values":["mine"]}`+where+`]}`))[0]
		}
		tags, kept, left := count(`,{"field":"release","values":["v1","v2"]}`),
			count(","+condition("release", `"v1"`, false)), count(","+condition("release", `"v1"`, true))
		if all := count(""); all <= tags {
			t.Fatalf("the master branch holds nothing beside the tags: %d in all, %d on tags", all, tags)
		}
		if kept != 1 || left != 1 || kept+left != tags {
			t.Errorf("v1 kept %d and left out %d of the %d on tags", kept, left, tags)
		}
	})
}

// A filter that cannot leave values out is refused, saying what to send, in
// the tree and in the text alike.
func TestALeftOutValueIsRefusedWhereTheFieldOnlyKeeps(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		for body, says := range map[string]string{
			`{"measures":["findings"],"where":[{"field":"held","values":[true],"exclude":true}]}`: "send held = FALSE",
			`{"text":"SELECT COUNT(*) FROM open_findings WHERE exploited NOT IN (FALSE)"}`:        "send exploited = TRUE",
			`{"text":"SELECT COUNT(*) FROM backlog WHERE severity NOT IN ('low') EVERY as_of DAY"}`: "send severity IN " +
				"('critical', 'high', 'medium')",
			`{"text":"SELECT COUNT(*) FROM backlog WHERE product NOT IN ('mine') EVERY as_of DAY"}`: "send the one " +
				"product kept",
			`{"text":"SELECT COUNT(*) FROM backlog WHERE ecosystem NOT IN ('none') EVERY as_of DAY"}`: "chosen by " +
				"component or beneath",
			`{"text":"SELECT COUNT(*) FROM open_findings WHERE product NOT IN ('mine') AND variant = 'x'"}`: "needs " +
				"exactly one product",
		} {
			got := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", body)
			if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), says) {
				t.Errorf("%s answered %d: %s; want it to say %q", body, got.Code, got.Body.String(), says)
			}
		}
	})
}

// The text and the tree of one query answer alike, the tree stating the
// values left out as sent.
func TestALeftOutValueAnswersAlikeAsTextAndAsTree(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		for text, tree := range map[string]string{
			"SELECT ecosystem, COUNT(*) FROM open_findings WHERE component NOT IN ('libnl-3-200', 'x') " +
				"GROUP BY ecosystem": `{"measures":["findings"],"by":["ecosystem"],"where":[` +
				`{"field":"component","values":["libnl-3-200","x"],"exclude":true}]}`,
			"SELECT as_of, COUNT(*) FILTER (WHERE severity NOT IN ('low')) AS worse FROM backlog " +
				"WHERE purl NOT IN ('pkg:golang/') EVERY as_of DAY LAST 2 DAYS": `{"from":"backlog",` +
				`"measures":[{"measure":"issues_at_components","where":[{"field":"severity","values":["low"],` +
				`"exclude":true}],"as":"worse"}],"where":[{"field":"purl","values":["pkg:golang/"],"exclude":true}],` +
				`"every":{"column":"as_of","unit":"day","last":2}}`,
		} {
			asText := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", textBody(text))
			asTree := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", tree)
			if asText.Code != http.StatusOK || asText.Body.String() != asTree.Body.String() {
				t.Errorf("%s answered %d\n%s\nand as a tree\n%s", text, asText.Code, asText.Body.String(),
					asTree.Body.String())
			}
			if !strings.Contains(asText.Body.String(), `"exclude":true`) {
				t.Errorf("%s stated its query without what it leaves out: %s", text, asText.Body.String())
			}
		}
	})
}
