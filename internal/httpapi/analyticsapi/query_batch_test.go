// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package analyticsapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
	"github.com/nexthop-ai/openpsirt/internal/setting"
)

// batchAnswer is the answers to queries asked together, each answer kept as
// the JSON it was sent as.
type batchAnswer struct {
	Answers []struct {
		Status int             `json:"status"`
		Answer json.RawMessage `json:"answer"`
		Detail string          `json:"detail"`
	} `json:"answers"`
	Most int `json:"most"`
}

// askTogether sends queries together as somebody, failing on anything but a
// 200 for the request.
func askTogether(t *testing.T, r *httpapitest.Reach, who string, queries ...string) batchAnswer {
	t.Helper()
	got := httpapitest.AsPerson(t, r, who, http.MethodPost, "/v1/queries",
		`{"queries":[`+strings.Join(queries, ",")+`]}`)
	if got.Code != http.StatusOK {
		t.Fatalf("%s asked %d queries together and got %d: %s", who, len(queries), got.Code, got.Body.String())
	}
	var out batchAnswer
	if err := json.Unmarshal(got.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Answers) != len(queries) {
		t.Fatalf("%d queries were answered with %d answers", len(queries), len(out.Answers))
	}
	return out
}

// sameJSON is whether two answers hold the same values, beside the schema
// a response body names itself by.
func sameJSON(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y map[string]any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	delete(x, "$schema")
	delete(y, "$schema")
	ax, _ := json.Marshal(x)
	by, _ := json.Marshal(y)
	return string(ax) == string(by)
}

// togetherQueries are queries a screen sends together: a backlog and its
// moves over one product, one of them splitting by fix_released so the
// burndown carries the floor for both; a projection toward the floor; the
// same pair by build date; what is open now; one written as members; and one
// refused.
var togetherQueries = []string{
	`{"text":"SELECT as_of, COUNT(*) AS open FROM backlog WHERE product = 'mine' AND dismissed = FALSE EVERY as_of DAY LAST 14 DAYS"}`,
	`{"text":"SELECT moved_at, move, COUNT(*) FROM moves WHERE product = 'mine' EVERY moved_at DAY LAST 14 DAYS GROUP BY move"}`,
	`{"text":"SELECT as_of, fix_released, COUNT(*) FROM backlog WHERE product = 'mine' EVERY as_of DAY LAST 14 DAYS GROUP BY fix_released"}`,
	`{"text":"SELECT as_of, COUNT(*) AS open, COUNT(*) FILTER (WHERE fix_released = FALSE) AS no_fix_yet FROM backlog WHERE product = 'mine' AND dismissed = FALSE EVERY as_of DAY LAST 14 DAYS PROJECT open TOWARD no_fix_yet, 0"}`,
	`{"text":"SELECT built_at, COUNT(*) FROM backlog WHERE product = 'mine' EVERY built_at WEEK LAST 4 WEEKS"}`,
	`{"text":"SELECT built_at, move, COUNT(*) FROM moves WHERE product = 'mine' EVERY built_at WEEK LAST 4 WEEKS GROUP BY move"}`,
	`{"text":"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity"}`,
	`{"measures":["issues"],"by":["fix_state"],"where":[{"field":"product","values":["mine"]}]}`,
	`{"text":"SELECT severity FROM open_findings OR"}`,
}

func TestQueriesAskedTogetherAnswerAsEachAskedAlone(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		openedTenDaysBack(t, r)
		together := askTogether(t, r, "private", togetherQueries...)
		for i, q := range togetherQueries {
			alone := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", q)
			got := together.Answers[i]
			if got.Status != alone.Code {
				t.Errorf("%s answered %d asked together and %d alone: %s", q, got.Status, alone.Code, got.Detail)
				continue
			}
			if alone.Code != http.StatusOK {
				var refused struct {
					Detail string `json:"detail"`
				}
				if err := json.Unmarshal(alone.Body.Bytes(), &refused); err != nil {
					t.Fatal(err)
				}
				if got.Detail != refused.Detail || got.Answer != nil {
					t.Errorf("%s was refused together with %q and alone with %q", q, got.Detail, refused.Detail)
				}
				continue
			}
			if !sameJSON(t, got.Answer, alone.Body.Bytes()) {
				t.Errorf("%s answered differently together:\n%s\nand alone:\n%s", q, got.Answer, alone.Body.String())
			}
		}
	})
}

// statements counts what a handler sends to the database while counting is
// on.
type statements struct {
	on    atomic.Bool
	count atomic.Int64
}

func (*statements) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context { return ctx }

func (s *statements) AfterQuery(_ context.Context, e *bun.QueryEvent) {
	if s.on.Load() && strings.Contains(e.Query, `"finding"`) {
		s.count.Add(1)
	}
}

// reading is how many statements reading findings a request sends.
func (s *statements) reading(t *testing.T, r *httpapitest.Reach, path, body string) int64 {
	t.Helper()
	s.count.Store(0)
	s.on.Store(true)
	got := httpapitest.AsPerson(t, r, "private", http.MethodPost, path, body)
	s.on.Store(false)
	if got.Code != http.StatusOK {
		t.Fatalf("%s answered %d: %s", body, got.Code, got.Body.String())
	}
	return s.count.Load()
}

func TestQueriesAskedTogetherWorkOutWhatTheyShareOnce(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		openedTenDaysBack(t, r)
		counted := &statements{}
		hooked := *r.DB
		hooked.DB = r.DB.WithQueryHook(counted)
		over := r.Over(&hooked)
		for _, pair := range [][2]string{
			// A backlog and its moves read one burndown, and the one splitting
			// by fix_released makes it carry the floor for both.
			{togetherQueries[0], togetherQueries[1]},
			{togetherQueries[2], togetherQueries[1]},
			// A backlog and its moves by build date read one trend.
			{togetherQueries[4], togetherQueries[5]},
		} {
			// A backlog alone reads only what is open at its first period's
			// end; asked beside its moves it reads what they read alone.
			alone := counted.reading(t, over, "/v1/query", pair[1])
			both := counted.reading(t, over, "/v1/queries", `{"queries":[`+pair[0]+`,`+pair[1]+`]}`)
			if alone == 0 || both != alone {
				t.Errorf("%s read findings in %d statements alone and %d with %s, want the same",
					pair[1], alone, both, pair[0])
			}
		}
	})
}

func TestQueriesPastTheCapAreEachRefused(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		set := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/settings/"+setting.QueryBatch, `{"value":"2"}`)
		if set.Code != http.StatusNoContent {
			t.Fatalf("setting the cap answered %d: %s", set.Code, set.Body.String())
		}
		q := `{"text":"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity"}`
		got := askTogether(t, r, "private", q, q, q)
		if got.Most != 2 || got.Answers[0].Status != http.StatusOK || got.Answers[1].Status != http.StatusOK ||
			got.Answers[2].Status != http.StatusUnprocessableEntity || got.Answers[2].Answer != nil ||
			!strings.Contains(got.Answers[2].Detail, "more than "+strconv.Itoa(2)+" queries") {
			t.Errorf("three queries past a cap of two answered %+v", got)
		}
	})
}

func TestARequestWithNoQueryIsRefused(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		for _, body := range []string{`{"queries":[]}`, `{"queries":null}`, `{}`} {
			got := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/queries", body)
			if got.Code != http.StatusUnprocessableEntity {
				t.Errorf("%s answered %d: %s", body, got.Code, got.Body.String())
			}
		}
	})
}

func TestARequestPastTheMostAnyRequestHoldsIsRefused(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		queries := make([]string, setting.MostQueryBatch+1)
		for i := range queries {
			queries[i] = `{"text":"SELECT severity, COUNT(*) FROM open_findings GROUP BY severity"}`
		}
		got := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/queries",
			`{"queries":[`+strings.Join(queries, ",")+`]}`)
		httpapitest.RefusedWith(t, got, http.StatusUnprocessableEntity)
		set := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/settings/"+setting.QueryBatch,
			`{"value":"`+strconv.Itoa(setting.MostQueryBatch+1)+`"}`)
		httpapitest.RefusedWith(t, set, http.StatusUnprocessableEntity)
	})
}

// A backlog asked alone reads only the moments open at its first period's
// end. Asked beside its moves, both read the whole burndown, and each answers
// as it does alone: CVE-2026-9999 opened forty days back and left inside the
// first week, a move the narrower read never holds.
func TestABacklogAndItsMovesAskedTogetherEachAnswerAsAlone(t *testing.T) {
	backlog := `{"text":"SELECT as_of, severity, COUNT(*) FROM backlog WHERE product = 'mine' EVERY as_of WEEK LAST 4 WEEKS GROUP BY severity"}`
	moves := `{"text":"SELECT moved_at, move, COUNT(*) FROM moves WHERE product = 'mine' EVERY moved_at WEEK LAST 4 WEEKS GROUP BY move"}`
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		r.ScannedTwoIssues(t)
		ctx := t.Context()
		if _, err := r.DB.DB.NewUpdate().Table("finding").
			Set(`"opened_at" = ?`, time.Now().UTC().AddDate(0, 0, -40)).
			Where("1 = 1").Exec(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := r.DB.DB.NewUpdate().Table("finding").
			Set(`"closed_at" = ?`, time.Now().UTC().AddDate(0, 0, -26)).
			Set(`"closed_because" = ?`, finding.Unexplained).
			Where(`"vulnerability_id" IN (SELECT "id" FROM "vulnerability" WHERE "identifier" = ?)`, "CVE-2026-9999").
			Exec(ctx); err != nil {
			t.Fatal(err)
		}
		together := askTogether(t, r, "private", backlog, moves)
		for i, q := range []string{backlog, moves} {
			alone := httpapitest.AsPerson(t, r, "private", http.MethodPost, "/v1/query", q)
			if alone.Code != http.StatusOK || together.Answers[i].Status != http.StatusOK {
				t.Fatalf("%s answered %d alone and %d together", q, alone.Code, together.Answers[i].Status)
			}
			if !sameJSON(t, together.Answers[i].Answer, alone.Body.Bytes()) {
				t.Errorf("%s answered differently together:\n%s\nand alone:\n%s", q, together.Answers[i].Answer,
					alone.Body.String())
			}
		}
		if !strings.Contains(string(together.Answers[1].Answer), `"left_not_done",1]`) {
			t.Errorf("the moves hold no departure, so nothing here needed the whole burndown: %s",
				together.Answers[1].Answer)
		}
	})
}
