// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build measure

// What every chart a screen draws costs over the estate, request by request
// through the handler (design-docs/analytics-measurements.md § Charts against
// v0.15.0). OPENPSIRT_TEST_CHARTS_URL names a database of its own; with
// OPENPSIRT_TEST_CHARTS_SEED set to 1 the estate is migrated and seeded into
// it first. Each request of testdata/chart-requests.json, or of the file
// OPENPSIRT_TEST_CHARTS_REQUESTS names, is sent once unmeasured and five times
// measured, and the median is printed beside the answer's size and digest; a
// screen's requests are then sent together. OPENPSIRT_TEST_CHARTS_ONLY keeps
// the requests whose screen or name holds it, and OPENPSIRT_TEST_CHARTS_OUT
// names a directory each answer is written to.
package httpapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/attach"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/currency"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/database/migrate"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	world "github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/core"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/publisher"
	"github.com/nexthop-ai/openpsirt/internal/queue"
	"github.com/nexthop-ai/openpsirt/internal/sbom/sbomtest"
	"github.com/nexthop-ai/openpsirt/internal/triage"
)

const (
	cpBuilds         = 22
	cpLarge          = 3
	cpLargeOpen      = 190_000
	cpLargeClosed    = 1_360_000
	cpSmallOpen      = 62_000
	cpSmallClosed    = 118_000
	cpComponents     = 1000
	cpKernelOpen     = 4000
	cpKernelShare    = 25
	cpIssues         = 20_000
	cpFixed          = 2000
	cpOccurrences    = 7
	cpGenerations    = 30
	cpTags           = 3
	cpReaderIdentity = "chartperf-reader"
	cpTestHeader     = "X-Test-User"
)

func cpDivisor(t *testing.T) int {
	held := os.Getenv("OPENPSIRT_TEST_ESTATE_DIVISOR")
	if held == "" {
		return 10
	}
	n, err := strconv.Atoi(held)
	if err != nil || n <= 0 {
		t.Fatal("bad divisor")
	}
	return n
}

func cpScrambled(n int) int { return int(uint64(n) * 2654435761 % (1 << 32) >> 8) } //nolint:gosec // n is a small non-negative index

// cpSeed is the estate of internal/finding/estate_scale_test.go, plus
// cpTags tags of the branch, each a small build of the customer variant
// released a month apart.
func cpSeed(t *testing.T, db *database.DB) {
	ctx := t.Context()
	divisor := cpDivisor(t)
	doc := sbomtest.FullSizeImage(t)
	w := world.New(t, db)
	store := finding.NewStore(db.DB)
	cat := catalog.NewStore(db.DB)
	now := time.Now().UTC().Truncate(time.Microsecond)
	day := 24 * time.Hour
	seeded := time.Now()

	builds := []*catalog.Build{w.Build}
	for b := 1; b < cpBuilds; b++ {
		variant := w.DeclareVariant(w.Product, fmt.Sprintf("variant-%02d", b), true)
		builds = append(builds, w.BuildFor(w.Branch, variant))
	}
	for i := range cpTags {
		tag := w.DeclareBranchOrTag(w.Product, fmt.Sprintf("v1.%d", i), catalog.Tag, &w.Branch.ID)
		on := now.AddDate(0, 0, -30*(cpTags-i))
		if err := cat.SetReleasedOn(ctx, tag.ID, &on); err != nil {
			t.Fatal(err)
		}
		builds = append(builds, w.BuildFor(tag, w.Customer))
	}
	snap := doc.Snapshot(graph.Described{Name: "sonic", Version: "1.0"})
	older := func(c graph.Described) graph.Described {
		if c.Purl == "" {
			return c
		}
		was := c
		was.Version = "0." + c.Version
		was.Purl = strings.Replace(c.Purl, "@"+c.Version, "@"+was.Version, 1)
		if was.UpstreamVersion != "" {
			was.UpstreamVersion = "0." + was.UpstreamVersion
		}
		return was
	}
	earlier := graph.Snapshot{Root: snap.Root}
	for _, c := range snap.Components {
		earlier.Components = append(earlier.Components, older(c))
	}
	for _, d := range snap.Dependencies {
		earlier.Dependencies = append(earlier.Dependencies,
			graph.Dependency{Parent: older(d.Parent), Child: older(d.Child), Kind: d.Kind})
	}
	uploads := ingest.NewStore(db.DB)
	for b, build := range builds {
		for i, held := range []graph.Snapshot{earlier, snap} {
			scan, _, err := uploads.Record(ctx, ingest.Arriving{
				BuildID: build.ID, ContentHash: fmt.Sprintf("estate-%d-%d", b, i),
				BuiltAt: now.Add(-time.Duration(b+1+(1-i)*300) * day), ParserVersion: "measure",
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := world.ApplyGraph(ctx, db.DB, build.ID, scan.ID, held); err != nil {
				t.Fatal(err)
			}
			if err := uploads.Made(ctx, scan.ID, len(held.Components), len(held.Components), ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	purls := map[string]int64{}
	{
		var all []struct {
			ID   int64  `bun:"id"`
			Purl string `bun:"purl"`
		}
		if err := db.DB.NewSelect().TableExpr(`"component" AS "c"`).ColumnExpr(`"c"."id", "c"."purl"`).
			Where(`"c"."purl" <> ''`).Scan(ctx, &all); err != nil {
			t.Fatal(err)
		}
		for _, c := range all {
			purls[c.Purl] = c.ID
		}
	}
	wasID := map[string]int64{}
	for _, c := range snap.Components {
		if c.Purl != "" {
			wasID[c.Purl] = purls[older(c).Purl]
		}
	}
	type comp struct {
		ID       int64  `bun:"id"`
		Identity string `bun:"identity"`
		Name     string `bun:"name"`
		Purl     string `bun:"purl"`
	}
	var components []comp
	if err := db.DB.NewSelect().TableExpr(`"component" AS "c"`).
		ColumnExpr(`"c"."id", "c"."identity", "c"."name", "c"."purl"`).
		Where(`"c"."purl" <> ''`).OrderExpr(`"c"."id"`).
		Scan(ctx, &components); err != nil {
		t.Fatal(err)
	}
	held := map[string]bool{}
	for _, c := range snap.Components {
		held[c.Purl] = true
	}
	components = slices.DeleteFunc(components, func(c comp) bool { return !held[c.Purl] })
	kernelAt := slices.IndexFunc(components, func(c comp) bool { return strings.Contains(c.Purl, "/linux-image-") })
	if kernelAt < 0 || len(components) < cpComponents+1 {
		t.Fatalf("image holds %d packages, kernel at %d", len(components), kernelAt)
	}
	kernel := components[kernelAt]
	components = slices.Delete(components, kernelAt, kernelAt+1)
	consumers := components[cpComponents:]
	components = components[:cpComponents]
	occurrence := func(f *finding.Finding, c, k int, was bool) {
		one := components[c]
		f.ComponentID = one.ID
		if was {
			f.ComponentID = wasID[one.Purl]
		}
		if k == 0 {
			f.OccurrenceIdentity = one.Identity
			return
		}
		through := consumers[(c*cpOccurrences+k)%len(consumers)]
		hashed := sha256.Sum256([]byte(one.Identity + "/" + through.Identity))
		f.ConsumerID, f.OccurrenceIdentity = &through.ID, hex.EncodeToString(hashed[:])
	}

	kernelIssues := cpKernelOpen / divisor
	var names []finding.Named
	fixedIssues := cpFixed / divisor
	for i := range kernelIssues + cpIssues/divisor + fixedIssues {
		names = append(names, finding.Named{Identifier: fmt.Sprintf("CVE-2030-%06d", i),
			Severity: []string{"critical", "high", "medium", "low"}[cpScrambled(i)%4]})
	}
	interned, err := finding.NewVulnerabilities(db.DB).Intern(ctx, names)
	if err != nil {
		t.Fatal(err)
	}
	issueIDs := make([]int64, len(names))
	for i, n := range names {
		issueIDs[i] = interned[n.Identifier]
	}
	for i, id := range issueIDs {
		if cpScrambled(i)%10 == 0 {
			continue
		}
		if _, err := db.DB.NewUpdate().Table("vulnerability").
			Set(`"published_at" = ?`, now.Add(-time.Duration(620+cpScrambled(i)%365)*day)).
			Set(`"dates_asked_at" = ?`, now).
			Where(`"id" = ?`, id).Exec(ctx); err != nil {
			t.Fatal(err)
		}
	}
	others := len(issueIDs) - kernelIssues - fixedIssues
	closures := []finding.Closure{finding.Upgraded, finding.Upgraded, finding.Upgraded, finding.Upgraded,
		finding.Upgraded, finding.Removed, finding.Removed, finding.Revised, finding.Superseded,
		finding.Unexplained}
	total, open := 0, 0
	for b, build := range builds {
		o, closed := cpSmallOpen/divisor, cpSmallClosed/divisor
		if b < cpLarge {
			o, closed = cpLargeOpen/divisor, cpLargeClosed/divisor
		}
		runs := make([]int64, cpGenerations+1)
		for g := range runs {
			run, err := store.Begin(ctx, finding.Run{BuildID: build.ID, Scanner: "measure", RanHere: true})
			if err != nil {
				t.Fatal(err)
			}
			runs[g] = run.ID
		}
		night := func(k int) time.Time {
			return now.Add(-time.Duration(k)*day - time.Duration(b)*time.Minute -
				time.Duration(cpScrambled(k*31+b)%600)*time.Second)
		}
		var rows []finding.Finding
		flush := func() {
			if err := database.InBatches(ctx, db.DB, rows); err != nil {
				t.Fatal(err)
			}
			total += len(rows)
			rows = rows[:0]
		}
		add := func(f finding.Finding) {
			f.BuildID, f.Kind, f.Visibility = build.ID, finding.Vulnerable, access.Public
			rows = append(rows, f)
			if len(rows) == 20_000 {
				flush()
			}
		}
		pieces := (o - kernelIssues) / cpOccurrences
		for n := range kernelIssues + pieces {
			f := finding.Finding{OpenedRunID: &runs[cpGenerations]}
			f.OpenedAt = night(1 + cpScrambled(n+b)%300)
			due := f.OpenedAt.Add(time.Duration(30+cpScrambled(n)%60) * day)
			f.DueAt = &due
			if n%3 != 0 {
				f.FixState, f.FixedIn = finding.FixedUpstream, "9.9"
			}
			if n < kernelIssues {
				f.VulnerabilityID, f.ComponentID, f.OccurrenceIdentity = issueIDs[n], kernel.ID, kernel.Identity
				add(f)
				open++
				continue
			}
			m := n - kernelIssues
			f.VulnerabilityID = issueIDs[kernelIssues+(m/cpComponents+cpScrambled(m%cpComponents))%others]
			for k := range cpOccurrences {
				occurrence(&f, m%cpComponents, k, false)
				add(f)
				open++
			}
		}
		closedPieces := closed / cpKernelShare * (cpKernelShare - 1) / cpOccurrences
		for n := range closed/cpKernelShare + closedPieces {
			g := n % cpGenerations
			f := finding.Finding{OpenedRunID: &runs[g], ClosedRunID: &runs[g+1]}
			k := n / cpGenerations
			o := 20*(cpGenerations-g) + cpScrambled(n)%5
			opened, closedAt := night(o), night(max(1, o-1-cpScrambled(n+1)%42))
			f.OpenedAt, f.ClosedAt = opened, &closedAt
			f.ClosedBecause = closures[cpScrambled(n+3)%len(closures)]
			if n%4 != 0 {
				due := opened.Add(time.Duration(30+cpScrambled(n)%60) * day)
				f.DueAt = &due
			}
			if n < closed/cpKernelShare {
				f.VulnerabilityID = issueIDs[(k+g)%kernelIssues]
				f.ComponentID, f.OccurrenceIdentity = kernel.ID, kernel.Identity
				if g < cpGenerations-2 {
					f.ComponentID = wasID[kernel.Purl]
				}
				add(f)
				continue
			}
			c := k % cpComponents
			f.VulnerabilityID = issueIDs[kernelIssues+(k/cpComponents+7*g+cpScrambled(c))%others]
			if g >= cpGenerations-2 && n%5 == 0 {
				f.VulnerabilityID = issueIDs[kernelIssues+others+cpScrambled(n)%fixedIssues]
			}
			for j := range cpOccurrences {
				occurrence(&f, c, j, g < cpGenerations-2)
				add(f)
			}
		}
		for _, run := range runs {
			if err := store.Finish(ctx, run, "0", "0", "", nil); err != nil {
				t.Fatal(err)
			}
		}
		flush()
	}

	rights := access.NewStore(db.DB)
	triager, err := rights.Ensure(ctx, "estate-triager", "A triager", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	asTriager := access.NewPerson(triager.ID, "estate-triager", false,
		map[int64][]access.Role{w.Product.ID: {access.PublicTriage, access.PrivateTriage}}, 0)
	done, err := triage.NewStore(db.DB).PlanUpgrade(ctx, asTriager, triage.Upgrade{
		ProductID: w.Product.ID, Component: kernel.Name, To: "9.9",
		By: now.AddDate(0, 0, 30), Builds: []int64{w.Build.ID},
		Reasoning: "Measuring the estate beside a kernel decision.",
	})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := rights.Ensure(ctx, cpReaderIdentity, "A reader", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rights.Claim(ctx, reader.ID, cpReaderIdentity); err != nil {
		t.Fatal(err)
	}
	for _, role := range []access.Role{access.PublicRead, access.PrivateRead, access.SecurityTestingRead} {
		if err := rights.GrantRole(ctx, reader.ID, w.Product.ID, role); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%s: divisor %d, %d builds, %d findings, %d open, %d issues, %d decision occurrences; seeded in %s",
		db.Server.Engine, divisor, len(builds), total, open, len(issueIDs), done.Occurrences,
		time.Since(seeded).Round(time.Second))
	dbtest.SettleStatistics(t, db)
}

type cpRequest struct {
	Screen string          `json:"screen"`
	Name   string          `json:"name"`
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// cpRequests is the requests of the file OPENPSIRT_TEST_CHARTS_REQUESTS names,
// or of the file given where it names none, with {today}, {today-7},
// {today-30} and {today-90} written as those days.
func cpRequests(t *testing.T, file string) []cpRequest {
	t.Helper()
	if named := os.Getenv("OPENPSIRT_TEST_CHARTS_REQUESTS"); named != "" {
		file = named
	}
	raw, err := os.ReadFile(file) //nolint:gosec // the measurement's own request file, named by whoever runs it
	if err != nil {
		t.Fatal(err)
	}
	today := time.Now().UTC()
	text := strings.NewReplacer(
		"{today}", today.Format(time.DateOnly),
		"{today-7}", today.AddDate(0, 0, -7).Format(time.DateOnly),
		"{today-30}", today.AddDate(0, 0, -30).Format(time.DateOnly),
		"{today-90}", today.AddDate(0, 0, -90).Format(time.DateOnly),
	).Replace(string(raw))
	var reqs []cpRequest
	if err := json.Unmarshal([]byte(text), &reqs); err != nil {
		t.Fatal(err)
	}
	if len(reqs) == 0 {
		t.Fatalf("%s holds no request, so this measures nothing", file)
	}
	return reqs
}

func cpHandler(t *testing.T, db *database.DB) http.Handler {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	rights := access.NewStore(db.DB)
	files, err := attach.NewFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sources, err := access.ParseSources("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	as := publisher.Named{Name: "Example Networks", Namespace: "https://example.test", Prefix: "EXNET"}
	deps := core.Deps{
		DB: db, Queue: queue.New(db, queue.DefaultOptions()), Files: files,
		Access:    access.NewResolver(rights, access.Trust{Header: cpTestHeader, From: sources}),
		Publisher: as, Ours: currency.Ourselves(as.Namespace, nil), Logger: quiet,
	}
	built := httpapi.Build(nil, deps)
	return built.Serving(deps)
}

func cpDo(h http.Handler, r cpRequest, ctx context.Context) (int, []byte) {
	var body io.Reader
	if len(r.Body) > 0 {
		body = strings.NewReader(string(r.Body))
	}
	req := httptest.NewRequest(r.Method, r.Path, body).WithContext(ctx)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(cpTestHeader, cpReaderIdentity)
	req.Header.Set("Origin", "http://"+req.Host)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func cpMedian(d []time.Duration) time.Duration {
	s := slices.Clone(d)
	slices.Sort(s)
	return s[len(s)/2]
}

func TestMeasureTheChartRequests(t *testing.T) {
	url := os.Getenv("OPENPSIRT_TEST_CHARTS_URL")
	if url == "" {
		t.Skip("OPENPSIRT_TEST_CHARTS_URL names no database of the measurement's own")
	}
	db := dbtest.Open(t, url)
	if os.Getenv("OPENPSIRT_TEST_CHARTS_SEED") == "1" {
		if err := migrate.Up(t.Context(), db, slog.New(slog.NewTextHandler(io.Discard, nil)), 0); err != nil {
			t.Fatal(err)
		}
		cpSeed(t, db)
		dbtest.Analyze(t, db)
	}
	reqs := cpRequests(t, "testdata/chart-requests.json")
	if only := os.Getenv("OPENPSIRT_TEST_CHARTS_ONLY"); only != "" {
		reqs = slices.DeleteFunc(reqs, func(r cpRequest) bool {
			return !strings.Contains(r.Screen+"/"+r.Name, only)
		})
	}
	out := os.Getenv("OPENPSIRT_TEST_CHARTS_OUT")
	if out != "" {
		if err := os.MkdirAll(out, 0o750); err != nil { //nolint:gosec // a directory whoever runs the measurement names
			t.Fatal(err)
		}
	}
	const runs = 5
	h := cpHandler(t, db)
	engine := db.Server.Engine
	var screens []string
	byScreen := map[string][]cpRequest{}
	for _, r := range reqs {
		if _, ok := byScreen[r.Screen]; !ok {
			screens = append(screens, r.Screen)
		}
		byScreen[r.Screen] = append(byScreen[r.Screen], r)
	}
	for _, screen := range screens {
		for _, r := range byScreen[screen] {
			var took []time.Duration
			var code int
			var body []byte
			for i := range runs + 1 {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
				began := time.Now()
				code, body = cpDo(h, r, ctx)
				el := time.Since(began)
				cancel()
				if i > 0 {
					took = append(took, el)
				}
				if el > 2*time.Minute {
					took = append(took, el)
					break
				}
			}
			slices.Sort(took)
			if out != "" {
				name := strings.NewReplacer("/", "_", " ", "_").Replace(screen + "__" + r.Name)
				_ = os.WriteFile(filepath.Join(out, name+".json"), body, 0o600) //nolint:gosec // in a directory whoever runs the measurement names
			}
			sum := sha256.Sum256(body)
			fmt.Printf("RESULT\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%s\n", engine, screen, r.Name,
				cpMedian(took).Milliseconds(), took[0].Milliseconds(), took[len(took)-1].Milliseconds(),
				code, len(body), hex.EncodeToString(sum[:4]))
			if code != http.StatusOK {
				fmt.Printf("ERROR\t%s\t%s\t%s\n", screen, r.Name, string(body[:min(len(body), 400)]))
			}
		}
		if len(byScreen[screen]) < 2 {
			continue
		}
		var took []time.Duration
		for i := range runs + 1 {
			began := time.Now()
			var wg sync.WaitGroup
			for _, r := range byScreen[screen] {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
					defer cancel()
					cpDo(h, r, ctx)
				}()
			}
			wg.Wait()
			if i > 0 {
				took = append(took, time.Since(began))
			}
		}
		slices.Sort(took)
		fmt.Printf("SCREEN\t%s\t%s\t%d\t%d\t%d\n", engine, screen,
			cpMedian(took).Milliseconds(), took[0].Milliseconds(), took[len(took)-1].Milliseconds())
	}
}
