// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	csvlib "encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
	"github.com/nexthop-ai/openpsirt/internal/setting"
)

// textBody is a body sending a query as text.
func textBody(text string) string {
	body, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		panic(err)
	}
	return string(body)
}

// unasked is an answer without the query it states. The query is the asker's
// own words, naming the product asked of, so two answers to two products are
// compared on everything else.
func unasked(t *testing.T, body string) string {
	t.Helper()
	var answer map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		return body
	}
	delete(answer, "query")
	out, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// exportedText fetches a query written as text as a file, through the link a
// browser follows.
func exportedText(t *testing.T, r *httpapitest.Reach, who, format, text string) *httptest.ResponseRecorder {
	t.Helper()
	return httpapitest.AsPerson(t, r, who, http.MethodGet, "/v1/query."+format+"?text="+url.QueryEscape(text), "")
}

// fileRows is a CSV file's rows under its statements, one row a line.
func fileRows(t *testing.T, file *httptest.ResponseRecorder) []string {
	t.Helper()
	if file.Code != http.StatusOK {
		t.Fatalf("the file answered %d: %s", file.Code, file.Body.String())
	}
	records, err := csvlib.NewReader(strings.NewReader(file.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("the file does not read as CSV: %v\n%s", err, file.Body.String())
	}
	var out []string
	for _, row := range httpapitest.RowsUnder(records) {
		out = append(out, strings.Join(row, " "))
	}
	return out
}

func TestAQueryAsTextCountsOnlyWhatTheAskerMayRead(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		const total = "SELECT COUNT(*), COUNT(DISTINCT issue) FROM open_findings"
		const critical = "SELECT COUNT(*), COUNT(DISTINCT issue) FROM open_findings WHERE severity = 'critical'"
		const byProduct = "SELECT product, severity, COUNT(*) FROM open_findings GROUP BY product, severity"
		for _, c := range []struct {
			who             string
			total, critical string
			byProduct       []string
		}{
			{"private", "7 3", "1 1", []string{"mine high 3", "mine low 3", "mine critical 1"}},
			{"admin-reader", "7 3", "1 1", []string{"mine high 3", "mine low 3", "mine critical 1"}},
			{"reader", "6 2", "0 0", []string{"mine high 3", "mine low 3"}},
			{"embargo-reader", "1 1", "1 1", []string{"mine critical 1"}},
			{"outsider", "1 1", "0 0", []string{"theirs high 1"}},
			{"estate-reader", "7 2", "0 0", []string{"mine high 3", "mine low 3", "theirs high 1"}},
			{"admin", "0 0", "0 0", nil},
			{"security-testing-reader", "0 0", "0 0", nil},
		} {
			if got := ask(t, r, c.who, textBody(total)).rowsAsText(); !slices.Equal(got, []string{c.total}) {
				t.Errorf("%s was told the totals %v, want %s", c.who, got, c.total)
			}
			if got := ask(t, r, c.who, textBody(critical)).rowsAsText(); !slices.Equal(got, []string{c.critical}) {
				t.Errorf("%s was told the criticals %v, want %s", c.who, got, c.critical)
			}
			if got := ask(t, r, c.who, textBody(byProduct)).rowsAsText(); !slices.Equal(got, c.byProduct) {
				t.Errorf("%s was told by product %v, want %v", c.who, got, c.byProduct)
			}
			if got := fileRows(t, exportedText(t, r, c.who, "csv", byProduct)); !slices.Equal(got[1:], c.byProduct) {
				t.Errorf("%s was handed a file holding %v, want %v", c.who, got[1:], c.byProduct)
			}
		}

		// A product somebody may not read answers as one never declared in
		// everything but the query it states, alone and beside a branch or a
		// variant.
		for _, rest := range []string{"", " AND branch_or_tag = 'master'", " AND variant IN ('mellanox')"} {
			for _, by := range []string{"", "product", "severity"} {
				answers := map[string]string{}
				rows := map[string][]string{}
				for _, product := range []string{"theirs", "never-declared"} {
					text := "SELECT COUNT(*) FROM open_findings WHERE product = '" + product + "'" + rest
					if by != "" {
						text = "SELECT " + by + ", COUNT(*) FROM open_findings WHERE product = '" + product + "'" +
							rest + " GROUP BY " + by
					}
					answers[product] = unasked(t, httpapitest.AsPerson(t, r, "reader", http.MethodPost, "/v1/query", textBody(text)).Body.String())
					rows[product] = fileRows(t, exportedText(t, r, "reader", "csv", text))
				}
				if answers["theirs"] != answers["never-declared"] {
					t.Errorf("by %q%s, an unseen product answered\n%s\nand one never declared\n%s",
						by, rest, answers["theirs"], answers["never-declared"])
				}
				if !slices.Equal(rows["theirs"], rows["never-declared"]) {
					t.Errorf("by %q%s, an unseen product's file held %v and one never declared %v",
						by, rest, rows["theirs"], rows["never-declared"])
				}
			}
		}

		// Text is read only once the asker is authorized: text the grammar
		// refuses is answered as the door answers, never as a parse error.
		const broken = "SELECT * FROM other_table OR"
		if got := httpapitest.AsPerson(t, r, "nothing", http.MethodPost, "/v1/query", textBody(broken)); got.Code != http.StatusUnauthorized {
			t.Errorf("somebody granted nothing sending text was answered %d: %s", got.Code, got.Body.String())
		}
		if got := exportedText(t, r, "nothing", "csv", broken); got.Code != http.StatusUnauthorized {
			t.Errorf("somebody granted nothing following a text link was answered %d: %s", got.Code, got.Body.String())
		}
		if got := r.AsKey(t, http.MethodGet, "/v1/query.csv?text="+url.QueryEscape(broken)); got != http.StatusForbidden {
			t.Errorf("a pipeline key following a text link answered %d", got)
		}
		if got := r.AsKey(t, http.MethodGet, "/v1/query.csv?query=%7B"); got != http.StatusForbidden {
			t.Errorf("a pipeline key following a malformed JSON link answered %d", got)
		}
	})
}

// Text the grammar or the checker refuses is answered 422, as a body and as
// a link, naming where and what to send instead.
func TestAQueryAsTextIsRefusedSayingWhere(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		for text, says := range map[string]string{
			"": "the query text is refused at character 1: expected SELECT",
			"SELECT COUNT(*) FROM open_findings WHERE severity = 'high' OR held = TRUE": "at character 60: OR is not offered",
			"SELECT COUNT(*) FROM open_findings WHERE product = 'mine":                  "at character 52: the string opened here is not closed",
			"SELECT COUNT(*) FROM open_findings; DROP TABLE finding":                    "at character 37: a second statement is not offered",
			"SELECT severity, COUNT(*) FROM open_findings":                              "at character 8: severity is selected and not grouped by",
			// Names are looked up by the checker, after the text is read.
			"SELECT colour, COUNT(*) FROM open_findings GROUP BY colour":                             `no breakdown is called \"colour\"`,
			"SELECT COUNT(*) FROM open_findings WHERE visibility = 'private'":                        `no filter is called \"visibility\"`,
			"SELECT branch_or_tag, COUNT(*) FROM open_findings GROUP BY branch_or_tag":               "needs exactly one product",
			"SELECT COUNT(*) FROM open_findings WHERE product IN ('a', 'b') AND variant = 'x'":       "needs exactly one product",
			"SELECT COUNT(*) FROM open_findings WHERE exploited = 'true'":                            "takes true or false",
			"SELECT COUNT(*) FROM open_findings WHERE severity = TRUE":                               "takes text",
			"SELECT COUNT(*) FROM open_findings WHERE severity = 'urgent'":                           "is not a value of severity",
			"SELECT COUNT(*) FROM open_findings WHERE severity = 'high' AND severity = 'low'":        "filtered twice",
			"SELECT COUNT(*), COUNT(*) FROM open_findings":                                           "named twice",
			"SELECT COUNT(*) FROM open_findings LIMIT 0":                                             "the limit is 0",
			"SELECT COUNT(*) FROM open_findings LIMIT 501":                                           "the limit is 501",
			"SELECT COUNT(*) FROM open_findings WHERE product = '" + strings.Repeat("a", 4096) + "'": "the query text is refused: it is 4149 characters, past the bound of 4096",
		} {
			for form, got := range map[string]*httptest.ResponseRecorder{
				"query": httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", textBody(text)),
				"file":  exportedText(t, r, "private", "csv", text),
			} {
				if form == "file" && text == "" {
					continue
				}
				if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), says) {
					t.Errorf("a %s of %.70q answered %d, wanted 422 saying %q: %s", form, text, got.Code, says, got.Body.String())
				}
			}
		}

		// A NUL character is refused before the text is read, as in every
		// input.
		const nul = "SELECT COUNT(*) FROM open_findings WHERE product = 'a\x00b'"
		for form, got := range map[string]*httptest.ResponseRecorder{
			"query": httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", textBody(nul)),
			"file":  exportedText(t, r, "private", "csv", nul),
		} {
			if got.Code != http.StatusBadRequest || !strings.Contains(got.Body.String(), "holds a NUL character") {
				t.Errorf("a %s holding a NUL answered %d: %s", form, got.Code, got.Body.String())
			}
		}

		for _, c := range []struct {
			method, path, body, says string
		}{
			{http.MethodPost, "/v1/query", `{"text":"SELECT COUNT(*) FROM open_findings","measures":["findings"]}`,
				"both as text and as members"},
			{http.MethodPost, "/v1/query", `{"text":"SELECT COUNT(*) FROM open_findings","limit":1}`,
				"both as text and as members"},
			{http.MethodPost, "/v1/query", `{"text":5}`, "expected string"},
			{http.MethodGet, "/v1/query.csv", "", "the link carries no query"},
			{http.MethodGet, "/v1/query.csv?text=&query=", "", "the link carries no query"},
			{http.MethodGet, "/v1/query.csv?text=x&query=%7B%7D", "", "both as query and as text"},
			{http.MethodGet, "/v1/query.csv?query=" + url.QueryEscape(`{"text":"SELECT COUNT(*) FROM open_findings OR"}`), "",
				"at character 36: OR is not offered"},
		} {
			got := httpapitest.AsPerson(t, r, "private", c.method, c.path, c.body)
			if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), c.says) {
				t.Errorf("%s %s %s answered %d, wanted 422 saying %q: %s", c.method, c.path, c.body, got.Code, c.says, got.Body.String())
			}
		}
	})
}

// Text without LIMIT asks for every group, as SQL answers, so it is refused
// where more match than an answer holds; with a LIMIT, a cut answer is the
// one asked for.
func TestAQueryAsTextIsCutOnlyByItsLimit(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		const whole = "SELECT severity, COUNT(*) FROM open_findings GROUP BY severity"
		got := ask(t, r, "private", textBody(whole))
		if got.Truncated || len(got.Rows) != 3 {
			t.Errorf("every group answered %d rows, truncated %t", len(got.Rows), got.Truncated)
		}

		set := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/settings/"+setting.QueryGroups, `{"value":"3"}`)
		if set.Code >= 300 {
			t.Fatalf("setting the cap answered %d: %s", set.Code, set.Body.String())
		}
		if got := ask(t, r, "private", textBody(whole)); got.Truncated || len(got.Rows) != 3 || got.Notes.Limit != 3 {
			t.Errorf("exactly the cap's groups answered %d rows, truncated %t, limit %d", len(got.Rows), got.Truncated, got.Notes.Limit)
		}

		set = httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/settings/"+setting.QueryGroups, `{"value":"2"}`)
		if set.Code >= 300 {
			t.Fatalf("setting the cap answered %d: %s", set.Code, set.Body.String())
		}
		for form, got := range map[string]*httptest.ResponseRecorder{
			"query": httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", textBody(whole)),
			"file":  exportedText(t, r, "private", "csv", whole),
		} {
			if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), "matches more than 2 groups") ||
				!strings.Contains(got.Body.String(), "add LIMIT 2 or fewer") {
				t.Errorf("a %s past the cap with no LIMIT answered %d: %s", form, got.Code, got.Body.String())
			}
		}

		cut := ask(t, r, "private", textBody(whole+" LIMIT 2"))
		if rows := cut.rowsAsText(); !slices.Equal(rows, []string{"high 3", "low 3"}) || !cut.Truncated || cut.Notes.Limit != 2 {
			t.Errorf("LIMIT 2 answered %v, truncated %t, limit %d", rows, cut.Truncated, cut.Notes.Limit)
		}
		file := exportedText(t, r, "private", "csv", whole+" LIMIT 2")
		if !strings.Contains(file.Body.String(), "yes, at 2 groups") {
			t.Errorf("a cut file did not say so:\n%s", file.Body.String())
		}
	})
}

// A file of a query sent as text states the tree it was checked as and the
// text sent.
func TestAQueryAsTextFileStatesItsQuery(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		const text = "select severity, count(*) from open_findings where held = false group by severity limit 5"
		file := exportedText(t, r, "private", "csv", text)
		if got := fileRows(t, file); !slices.Equal(got, []string{"severity findings", "high 3", "low 3", "critical 1"}) {
			t.Errorf("the file holds %v", got)
		}
		records, err := csvlib.NewReader(strings.NewReader(file.Body.String())).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		stated := map[string]string{}
		for _, row := range records {
			if len(row) >= 2 {
				stated[row[0]] = row[1]
			}
		}
		if want := `{"measures":["findings"],"by":["severity"],"where":[{"field":"held","values":[false]}],"limit":5}`; stated["# query"] != want {
			t.Errorf("the file states the query %s, want %s", stated["# query"], want)
		}
		if stated["# text"] != text {
			t.Errorf("the file states the text %q", stated["# text"])
		}

		// A query sent as JSON states no text.
		if strings.Contains(exported(t, r, "private", "csv", `{"measures":["findings"]}`).Body.String(), "# text,") {
			t.Error("a file of a JSON query states a text")
		}
	})
}

// An answer states the query it answered as members, so text sent alone comes
// back as the tree it wrote, and a tree sent as members comes back as sent.
func TestAnAnswerStatesItsQueryAsMembers(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		const tree = `{"from":"backlog","every":{"column":"as_of","unit":"day","last":30},` +
			`"measures":["issues_at_components"],"by":["severity"],` +
			`"where":[{"field":"product","values":["mine"]},{"field":"dismissed","values":[false]}]}`
		for _, body := range []string{
			tree,
			textBody("SELECT as_of, severity, COUNT(*) FROM backlog WHERE product = 'mine' AND dismissed = FALSE " +
				"EVERY as_of DAY LAST 30 DAYS GROUP BY severity"),
		} {
			got := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", body)
			if got.Code != http.StatusOK {
				t.Fatalf("%s answered %d: %s", body, got.Code, got.Body.String())
			}
			var stated struct {
				Query json.RawMessage `json:"query"`
			}
			if err := json.Unmarshal(got.Body.Bytes(), &stated); err != nil {
				t.Fatal(err)
			}
			if string(stated.Query) != tree {
				t.Errorf("%s stated its query as\n%s\nwant\n%s", body, stated.Query, tree)
			}
		}

		const opened = "SELECT severity, COUNT(*) FROM open_findings WHERE held IN (TRUE, FALSE) GROUP BY severity " +
			"ORDER BY severity DESC LIMIT 2"
		got := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", textBody(opened))
		const want = `"query":{"measures":["findings"],"by":["severity"],` +
			`"where":[{"field":"held","values":[true,false]}],"sort":{"by":"severity","descending":true},"limit":2}`
		if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), want) {
			t.Errorf("%s answered %d: %s", opened, got.Code, got.Body.String())
		}
	})
}

// builderExamples is the chart builder's starter charts, read by the
// interface and by this test alike.
const builderExamples = "../../../web/src/ui/builderExamples.json"

func TestEveryChartBuilderExampleRunsAsItsTree(t *testing.T) {
	raw, err := os.ReadFile(builderExamples)
	if err != nil {
		t.Fatal(err)
	}
	var examples []struct {
		Name   string `json:"name"`
		Layers []struct {
			Tree json.RawMessage `json:"tree"`
			Text string          `json:"text"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(raw, &examples); err != nil {
		t.Fatal(err)
	}
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queried(t, r)
		ran := 0
		for _, example := range examples {
			for _, layer := range example.Layers {
				got := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", textBody(layer.Text))
				if got.Code != http.StatusOK {
					t.Errorf("%s: %s answered %d: %s", example.Name, layer.Text, got.Code, got.Body.String())
					continue
				}
				ran++
				var stated struct {
					Query any `json:"query"`
				}
				var want any
				if err := json.Unmarshal(got.Body.Bytes(), &stated); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(layer.Tree, &want); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(stated.Query, want) {
					t.Errorf("%s: %s stated its query as %v, want %v", example.Name, layer.Text, stated.Query, want)
				}
			}
		}
		if ran == 0 {
			t.Fatal("no example ran, so this checked nothing")
		}
	})
}
