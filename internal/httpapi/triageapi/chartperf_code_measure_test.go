// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build measure

// What the code finding charts cost over the security testing figures' hub,
// request by request: the requests in the JSON file CHARTPERF_REQUESTS, those
// on a screen named release- after the branch is read as a release.
package triageapi_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

type cpCodeRequest struct {
	Screen string          `json:"screen"`
	Name   string          `json:"name"`
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

func TestChartPerfCode(t *testing.T) {
	raw, err := os.ReadFile(os.Getenv("CHARTPERF_REQUESTS"))
	if err != nil {
		t.Skip(err)
	}
	var reqs []cpCodeRequest
	if err := json.Unmarshal(raw, &reqs); err != nil {
		t.Fatal(err)
	}
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		figuresSeeded(t, r)
		run := func(release bool) {
			for _, q := range reqs {
				if strings.HasPrefix(q.Screen, "release-") != release {
					continue
				}
				var took []time.Duration
				var code int
				var body string
				for i := range 6 {
					began := time.Now()
					got := httpapitest.AsPerson(t, r, "code-finding-handler", q.Method, q.Path, string(q.Body))
					if i > 0 {
						took = append(took, time.Since(began))
					}
					code, body = got.Code, got.Body.String()
				}
				slices.Sort(took)
				sum := sha256.Sum256([]byte(body))
				fmt.Printf("RESULT\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%s\n", r.DB.Server.Engine, q.Screen, q.Name,
					took[len(took)/2].Milliseconds(), took[0].Milliseconds(), took[len(took)-1].Milliseconds(),
					code, len(body), hex.EncodeToString(sum[:4]))
				if out := os.Getenv("CHARTPERF_OUT"); out != "" {
					_ = os.MkdirAll(out, 0o755)
					_ = os.WriteFile(out+"/"+string(r.DB.Server.Engine)+"-"+strings.NewReplacer("/", "_", " ", "_").Replace(q.Screen+"__"+q.Name)+".json", []byte(body), 0o644)
				}
				if code != 200 {
					fmt.Printf("ERROR\t%s\t%s\n", q.Name, body[:min(len(body), 400)])
				}
			}
		}
		run(false)
		if _, err := r.DB.DB.NewUpdate().TableExpr(`"branch_or_tag"`).Set(`"kind" = 'tag'`).
			Where(`"name" = 'master'`).Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		run(true)
	})
}
