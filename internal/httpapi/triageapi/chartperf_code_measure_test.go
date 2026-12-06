// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build measure

// What the code finding charts cost over the security testing figures' hub,
// request by request (design-docs/analytics-measurements.md § Charts against
// v0.15.0): the requests of testdata/code-chart-requests.json, or of the file
// OPENPSIRT_TEST_CHARTS_REQUESTS names, those on a screen named release- after
// the branch is read as a release, with {today} written as today. Each is sent
// once unmeasured and five times
// measured, and the median is printed beside the answer's size and digest.
package triageapi_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

type cpCodeRequest struct {
	Screen string          `json:"screen"`
	Name   string          `json:"name"`
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

func TestMeasureTheCodeFindingCharts(t *testing.T) {
	file := "testdata/code-chart-requests.json"
	if named := os.Getenv("OPENPSIRT_TEST_CHARTS_REQUESTS"); named != "" {
		file = named
	}
	raw, err := os.ReadFile(file) //nolint:gosec // the measurement's own request file, named by whoever runs it
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.ReplaceAll(string(raw), "{today}", time.Now().UTC().Format(time.DateOnly)))
	var reqs []cpCodeRequest
	if err := json.Unmarshal(raw, &reqs); err != nil {
		t.Fatal(err)
	}
	if len(reqs) == 0 {
		t.Fatalf("%s holds no request, so this measures nothing", file)
	}
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		figuresSeeded(t, r)
		// Planner statistics as a deployment holds them once its scans are
		// in: a fresh hub planned as if each table held one row, and the
		// same request took 46 ms or 1 s on PostgreSQL by whether autovacuum
		// had run.
		dbtest.Analyze(t, r.DB)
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
				if out := os.Getenv("OPENPSIRT_TEST_CHARTS_OUT"); out != "" {
					name := string(r.DB.Server.Engine) + "-" +
						strings.NewReplacer("/", "_", " ", "_").Replace(q.Screen+"__"+q.Name) + ".json"
					if err := os.MkdirAll(out, 0o750); err != nil { //nolint:gosec // a directory whoever runs the measurement names
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(out, name), []byte(body), 0o600); err != nil { //nolint:gosec // in a directory whoever runs the measurement names
						t.Fatal(err)
					}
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
