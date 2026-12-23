// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package scansapi_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/scansapi"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/queue"
	"github.com/nexthop-ai/openpsirt/internal/sbom"
)

func TestASenderReadsBackWhatBecameOfWhatItSent(t *testing.T) {
	// An upload is answered before its documents are read, so the acceptance
	// says nothing about whether they parsed. Without this the only party who
	// can fix a producer emitting unreadable files sees a success every night.
	httpapitest.EachIngest(t, queue.DefaultOptions(), func(t *testing.T, f *httpapitest.IngestFixture) {
		if code, _ := f.Send(t, httpapitest.Upload(t, f.Path, httpapitest.Inventory(httpapitest.Nowish(), "libc6"))); code != http.StatusAccepted {
			t.Fatalf("upload returned %d", code)
		}

		code, out := httpapitest.Receipts(t, f, f.Key, f.Path)
		if code != http.StatusOK {
			t.Fatalf("reading receipts returned %d", code)
		}
		if out.Body.Total != 1 || len(out.Body.Items) != 1 {
			t.Fatalf("got %d receipts (total %d), want 1", len(out.Body.Items), out.Body.Total)
		}
		if got := out.Body.Items[0].State; string(got) != string(ingest.Reading) {
			t.Errorf("before the work ran the state is %q, want %q", got, ingest.Reading)
		}

		// Once it has been read there is nothing left to say about parsing,
		// and what remains is the vulnerability scan.
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		reader := ingest.NewReader(f.DB, f.Queue, sbom.Limits{}, quiet, "test")
		if _, err := reader.Once(t.Context()); err != nil {
			t.Fatalf("reading: %v", err)
		}
		_, out = httpapitest.Receipts(t, f, f.Key, f.Path)
		if got := out.Body.Items[0].State; string(got) != string(ingest.Scanning) {
			t.Errorf("after reading the state is %q, want %q", got, ingest.Scanning)
		}
		if out.Body.Items[0].Failure != "" {
			t.Errorf("a scan that read cleanly reports %q", out.Body.Items[0].Failure)
		}
	})
}

func TestAnUnreadableUploadSaysSoToWhoeverSentIt(t *testing.T) {
	// The producer's own text back at them. A file this deployment cannot use
	// is the producer's to fix, so it is reported rather than logged away.
	twoIngest(t, queue.DefaultOptions(), func(t *testing.T, f *httpapitest.IngestFixture) {
		// Well-formed enough to be taken, and unusable: a component with no
		// name cannot be identified, so it cannot be tracked.
		nameless := `{
		  "bomFormat": "CycloneDX", "specVersion": "1.6",
		  "metadata": {"timestamp": "` + httpapitest.Nowish().Format(time.RFC3339) + `",
		    "component": {"bom-ref": "root", "name": "sonic-broadcom.bin", "version": "1.0"}},
		  "components": [{"bom-ref": "a", "version": "2.41"}],
		  "dependencies": [{"ref": "root", "dependsOn": ["a"]}]
		}`
		if code, _ := f.Send(t, httpapitest.Upload(t, f.Path, nameless)); code != http.StatusAccepted {
			t.Fatalf("upload returned %d", code)
		}

		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		reader := ingest.NewReader(f.DB, f.Queue, sbom.Limits{}, quiet, "test")
		// The read fails; that is the point. What matters is what it leaves
		// behind for the sender to read.
		_, _ = reader.Once(t.Context())

		_, out := httpapitest.Receipts(t, f, f.Key, f.Path)
		if len(out.Body.Items) != 1 {
			t.Fatalf("got %d receipts, want 1", len(out.Body.Items))
		}
		if got := out.Body.Items[0].State; string(got) != string(ingest.Refused) {
			t.Fatalf("state is %q, want %q", got, ingest.Refused)
		}
		if out.Body.Items[0].Failure == "" {
			t.Error("a refusal that does not say why leaves the sender no better off")
		}
	})
}

func TestAKeyIsToldOfEveryUploadOnABuildItMayUploadTo(t *testing.T) {
	// Two keys on one build, or a key rotated part way through a retry, send
	// the same build, and the second is answered with the first one's scan.
	// Each reads every receipt of the build, and the count matches the list.
	httpapitest.EachIngest(t, queue.DefaultOptions(), func(t *testing.T, f *httpapitest.IngestFixture) {
		ctx := t.Context()
		rights := access.NewStore(f.DB.DB)
		product, err := catalog.NewStore(f.DB.DB).ProductByName(ctx, "sonic")
		if err != nil {
			t.Fatal(err)
		}
		_, other, err := rights.NewKey(ctx, "nightly-other", access.Scope{ProductID: product.ID})
		if err != nil {
			t.Fatal(err)
		}

		first := httpapitest.Inventory(httpapitest.Nowish(), "libc6")
		code, sent := f.Send(t, httpapitest.Upload(t, f.Path, first))
		if code != http.StatusAccepted {
			t.Fatalf("first upload returned %d", code)
		}
		req := httpapitest.Upload(t, f.Path, httpapitest.Inventory(httpapitest.Nowish().Add(time.Minute), "zlib1g"))
		req.Header.Set("Authorization", "Bearer "+other)
		rec := httptest.NewRecorder()
		f.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("second upload returned %d: %s", rec.Code, rec.Body.String())
		}

		for _, who := range []struct {
			name   string
			secret string
		}{{"nightly", f.Key}, {"nightly-other", other}} {
			_, out := httpapitest.Receipts(t, f, who.secret, f.Path)
			if len(out.Body.Items) != 2 || out.Body.Total != 2 {
				t.Errorf("%s was shown %d uploads of %d, want both on the build",
					who.name, len(out.Body.Items), out.Body.Total)
			}
		}

		// The first upload's bytes again, from the other key: answered with
		// the first upload's scan, which the other key reads back.
		again := httpapitest.Upload(t, f.Path, first)
		again.Header.Set("Authorization", "Bearer "+other)
		resent := httptest.NewRecorder()
		f.Handler.ServeHTTP(resent, again)
		var held scansapi.UploadResult
		if err := json.Unmarshal(resent.Body.Bytes(), &held); err != nil || resent.Code >= 300 {
			t.Fatalf("re-sending answered %d: %s", resent.Code, resent.Body.String())
		}
		if held.ScanID != sent.ScanID {
			t.Fatalf("re-sending was answered with scan %d, want %d", held.ScanID, sent.ScanID)
		}
		_, out := httpapitest.Receipts(t, f, other, f.Path)
		found := false
		for _, each := range out.Body.Items {
			found = found || each.ScanID == held.ScanID
		}
		if !found {
			t.Errorf("the scan a re-send was answered with is not among the sender's receipts")
		}
	})
}

func TestAPinnedKeyReadsNoWiderThanItSends(t *testing.T) {
	// A key's scope is a set of constraints, and every one present must match.
	// Reading back is authorized the same way sending is, or a key pinned to
	// one variant would report on every other.
	httpapitest.EachIngest(t, queue.DefaultOptions(), func(t *testing.T, f *httpapitest.IngestFixture) {
		ctx := t.Context()
		cat := catalog.NewStore(f.DB.DB)
		product, err := cat.ProductByName(ctx, "sonic")
		if err != nil {
			t.Fatal(err)
		}
		mellanox, err := cat.DeclareVariant(ctx, product.ID, "mellanox", true)
		if err != nil {
			t.Fatal(err)
		}
		rights := access.NewStore(f.DB.DB)
		_, pinned, err := rights.NewKey(ctx, "mellanox-only",
			access.Scope{ProductID: product.ID, VariantID: &mellanox.ID})
		if err != nil {
			t.Fatal(err)
		}

		if code, _ := f.Send(t, httpapitest.Upload(t, f.Path, httpapitest.Inventory(httpapitest.Nowish(), "libc6"))); code != http.StatusAccepted {
			t.Fatalf("upload returned %d", code)
		}
		if code, _ := httpapitest.Receipts(t, f, pinned, f.Path); code != http.StatusForbidden {
			t.Errorf("a key pinned to another variant read these receipts: %d", code)
		}

		// The same pin, in the direction it was written for. A mismatch is
		// refused rather than redirected: filing one variant's inventory under
		// another's name is worse than a failed build, because the build goes
		// green and two variants are then both wrong.
		req := httpapitest.Upload(t, f.Path, httpapitest.Inventory(httpapitest.Nowish().Add(time.Minute), "zlib1g"))
		req.Header.Set("Authorization", "Bearer "+pinned)
		rec := httptest.NewRecorder()
		f.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("a key pinned to another variant filed against this one: %d", rec.Code)
		}
		if _, out := httpapitest.Receipts(t, f, f.Key, f.Path); out.Body.Total != 1 {
			t.Errorf("%d scans were filed against this variant, want the one that was authorized",
				out.Body.Total)
		}
	})
}

func TestAReceiptSaysWhatArrivedAfterTheContentsAreGone(t *testing.T) {
	// A branch build's contents are let go once they have been read,
	// because the next night supersedes them. What arrived is still
	// answerable: what kind of document, how large, and what its bytes
	// hashed to.
	//
	// The hash is the point. A re-parse means asking the build to send the
	// file again, and without something to compare against the second copy
	// is taken on trust — so a receipt that does not record what it read
	// leaves the producer no way to prove they are sending the same file.
	httpapitest.EachIngest(t, queue.DefaultOptions(), func(t *testing.T, f *httpapitest.IngestFixture) {
		if code, _ := f.Send(t, httpapitest.Upload(t, f.Path,
			httpapitest.Inventory(httpapitest.Nowish(), "libc6"), suppression, suppression)); code != http.StatusAccepted {
			t.Fatal("the upload was not taken")
		}

		// Before it is read, everything is held.
		_, out := httpapitest.Receipts(t, f, f.Key, f.Path)
		if len(out.Body.Items) != 1 {
			t.Fatalf("got %d receipts, want 1", len(out.Body.Items))
		}
		sent := out.Body.Items[0].Sent
		if len(sent) != 3 {
			t.Fatalf("the upload reads back as %d documents, want 3 (an inventory and two "+
				"suppressions)", len(sent))
		}
		for _, doc := range sent {
			if !doc.Held {
				t.Errorf("a %s document is reported let go before anything read it", doc.Kind)
			}
		}

		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		reader := ingest.NewReader(f.DB, f.Queue, sbom.Limits{}, quiet, "test")
		if _, err := reader.Once(t.Context()); err != nil {
			t.Fatalf("reading: %v", err)
		}

		_, out = httpapitest.Receipts(t, f, f.Key, f.Path)
		after := out.Body.Items[0].Sent
		if len(after) != len(sent) {
			t.Fatalf("after reading, the upload reads back as %d documents, want %d",
				len(after), len(sent))
		}
		for i, doc := range after {
			if doc.Held {
				t.Errorf("a %s document of a branch build is still held after it was read", doc.Kind)
			}
			if doc.Hash == "" || doc.Hash != sent[i].Hash {
				t.Errorf("the %s document hashes to %q, want %q", doc.Kind, doc.Hash, sent[i].Hash)
			}
			if doc.SizeBytes != sent[i].SizeBytes || doc.SizeBytes == 0 {
				t.Errorf("the %s document reads back as %d bytes, want %d",
					doc.Kind, doc.SizeBytes, sent[i].SizeBytes)
			}
		}
	})
}

func TestAReceiptSaysHowMuchOfAnInventoryWasPlaced(t *testing.T) {
	// The pair is what says whether an inventory is a graph or a list. A
	// document that places none of its components produces findings that are
	// each correct and cannot answer "why is this here" about any of them —
	// and until this was on the receipt, the only record of it was a log line
	// somebody would have to go and find.
	//
	// One unplaced component is ordinary and a producer emitting none of the
	// edges is not. Only the ratio tells them apart.
	httpapitest.EachIngest(t, queue.DefaultOptions(), func(t *testing.T, f *httpapitest.IngestFixture) {
		// Two components and one edge between them, so something is placed and
		// something is not: a flat list and a full graph both read as "fine"
		// against a single number.
		flat := `{
		  "bomFormat": "CycloneDX", "specVersion": "1.6",
		  "metadata": {"timestamp": "` + httpapitest.Nowish().Format(time.RFC3339) + `",
		    "component": {"bom-ref": "root", "name": "sonic-broadcom", "version": "1.0"}},
		  "components": [
		    {"bom-ref": "a", "name": "placed-under-root", "version": "1.0",
		     "purl": "pkg:deb/debian/placed-under-root@1.0"},
		    {"bom-ref": "b", "name": "placed-nowhere", "version": "2.0",
		     "purl": "pkg:deb/debian/placed-nowhere@2.0"}
		  ],
		  "dependencies": [{"ref": "root", "dependsOn": ["a"]}]
		}`
		if code, _ := f.Send(t, httpapitest.Upload(t, f.Path, flat)); code != http.StatusAccepted {
			t.Fatal("the upload was not taken")
		}

		// Before it is read, nothing is claimed about it: an upload is bytes,
		// and how much of it is placed is an answer the parser produces.
		_, out := httpapitest.Receipts(t, f, f.Key, f.Path)
		if len(out.Body.Items) != 1 {
			t.Fatalf("got %d receipts, want 1", len(out.Body.Items))
		}
		if out.Body.Items[0].Components != nil || out.Body.Items[0].Placed != nil {
			t.Errorf("an upload nothing has read already claims what it is made of: %+v",
				out.Body.Items[0])
		}

		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		reader := ingest.NewReader(f.DB, f.Queue, sbom.Limits{}, quiet, "test")
		if _, err := reader.Once(t.Context()); err != nil {
			t.Fatalf("reading: %v", err)
		}

		_, out = httpapitest.Receipts(t, f, f.Key, f.Path)
		got := out.Body.Items[0]
		if got.Components == nil || got.Placed == nil {
			t.Fatalf("after reading, the receipt says nothing about what it was made of: %+v", got)
		}
		if *got.Components != 2 {
			t.Errorf("the inventory reads as %d components, want 2", *got.Components)
		}
		if *got.Placed != 1 {
			t.Errorf("%d components read as placed, want the one an edge leads to", *got.Placed)
		}
	})
}

// A run covers a build rather than an upload, so where one answers several the
// counts are reported against the newest of them. What the rest of the rows
// say about those counts is nothing — which has to read differently from a run
// that opened nothing, or an upload nothing was ever read from reads as a scan
// that found the build clean.
func TestCountsAreReportedOnceAndAZeroIsStillAnAnswer(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		ctx := t.Context()
		names := catalog.NewStore(r.DB.DB)
		located, err := names.Locate(ctx, "mine", "master", "broadcom")
		if err != nil {
			t.Fatal(err)
		}
		build, err := names.BuildFor(ctx, located.BranchOrTagID, located.VariantID)
		if err != nil {
			t.Fatal(err)
		}

		uploads := ingest.NewStore(r.DB.DB)
		built := time.Now().UTC().Add(-6 * time.Hour)
		sent := 0
		// An upload as the endpoint leaves one: recorded, and its read marked
		// done, because an upload still in the queue reads as being read
		// whatever the runs around it did.
		file := func(t *testing.T, at time.Time) int64 {
			t.Helper()
			sent++
			scan, outcome, err := uploads.Record(ctx, ingest.Arriving{
				BuildID: build.ID, ContentHash: strconv.Itoa(sent),
				BuiltAt: at, ParserVersion: "test",
			})
			if err != nil || outcome != ingest.Accept {
				t.Fatalf("record upload %d: %v %v", sent, outcome, err)
			}
			if _, err := r.DB.DB.NewUpdate().Model((*ingest.Scan)(nil)).
				Set(`"received_at" = ?`, at).Where(`"id" = ?`, scan.ID).
				Exec(ctx); err != nil {
				t.Fatal(err)
			}
			done := map[string]any{
				"kind": queue.Parse, "reference": strconv.FormatInt(scan.ID, 10),
				"state": queue.Done, "attempts": 1, "max_attempts": 5,
				"run_after": at, "created_at": at, "updated_at": at,
			}
			if _, err := r.DB.DB.NewInsert().Model(&done).TableExpr("\"job\"").
				Exec(ctx); err != nil {
				t.Fatal(err)
			}
			return scan.ID
		}

		product := graph.Described{Purl: "pkg:deb/debian/mine@1.0", Name: "mine", Version: "1.0"}
		library := graph.Described{
			Purl: "pkg:deb/debian/libnl-3-200@3.7.0", Name: "libnl-3-200", Version: "3.7.0",
		}
		// A run over what the newest upload described, finding the one issue.
		// A component no inventory placed opens no finding, so the graph is
		// applied from the upload the run is about.
		findings := finding.NewStore(r.DB.DB)
		scan := func(t *testing.T, from int64, at time.Time) {
			t.Helper()
			if _, err := fixture.ApplyGraph(ctx, r.DB.DB, build.ID, from, graph.Snapshot{
				Root:         product,
				Components:   []graph.Described{library},
				Dependencies: []graph.Dependency{{Parent: product, Child: library}},
			}); err != nil {
				t.Fatal(err)
			}
			run, err := findings.Begin(ctx, finding.Run{
				BuildID: build.ID, Scanner: "grype", RanHere: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := findings.Apply(ctx, build.ID, run.ID, []finding.Reported{{
				Issue:     finding.Named{Identifier: "CVE-2026-9999", Severity: "high"},
				Component: library,
			}}); err != nil {
				t.Fatal(err)
			}
			if err := findings.Finish(ctx, run.ID, "0.112.0", "2026-08-28", "", nil); err != nil {
				t.Fatal(err)
			}
			// The moment it ran, which decides the upload it answers and
			// the one its numbers are reported against.
			if _, err := r.DB.DB.NewUpdate().Model((*finding.Run)(nil)).
				Set(`"started_at" = ?`, at.Add(-time.Minute)).Set(`"finished_at" = ?`, at).
				Where(`"id" = ?`, run.ID).Exec(ctx); err != nil {
				t.Fatal(err)
			}
		}

		// Two uploads in one window, then the run that answers both.
		file(t, built.Add(time.Hour))
		scan(t, file(t, built.Add(2*time.Hour)), built.Add(3*time.Hour))

		var out scansapi.ReceiptsOutput
		path := "/v1/products/mine/branches-and-tags/master/variants/broadcom/sboms"
		httpapitest.Read(t, r, "private-triage", path, &out.Body)
		if len(out.Body.Items) != 2 {
			t.Fatalf("got %d receipts, want the two that were sent", len(out.Body.Items))
		}
		newest, older := out.Body.Items[0], out.Body.Items[1]
		if newest.Opened == nil || *newest.Opened != 1 {
			t.Errorf("the upload the run is attributed to reports %s opened, want 1",
				shown(newest.Opened))
		}
		if older.Opened != nil || older.Closed != nil {
			t.Errorf("an upload whose run is reported on a newer receipt states %s and %s "+
				"rather than nothing", shown(older.Opened), shown(older.Closed))
		}

		// A third upload and a run over it that finds the same issue: nothing
		// opened, which is an answer and reads as one.
		scan(t, file(t, built.Add(4*time.Hour)), built.Add(5*time.Hour))
		httpapitest.Read(t, r, "private-triage", path, &out.Body)
		if again := out.Body.Items[0]; again.Opened == nil || *again.Opened != 0 {
			t.Errorf("a run that opened nothing reports %s, want a stated zero",
				shown(again.Opened))
		}
	})
}

// shown is a count as a test failure should read it: the number, or the word
// for there not being one.
func shown(count *int) string {
	if count == nil {
		return "nothing"
	}
	return strconv.Itoa(*count)
}

// A pipeline key reaches the receipts for what it sent and reads no findings at
// all. What a run changed is a count of findings, so it is told nothing about
// it — which is not the same as being told the run changed nothing.
func TestAKeyThatReadsNoFindingsIsToldNothingAboutWhatARunChanged(t *testing.T) {
	twoIngest(t, queue.DefaultOptions(), func(t *testing.T, f *httpapitest.IngestFixture) {
		built := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
		if code, _ := f.Send(t, httpapitest.Upload(t, f.Path, httpapitest.Inventory(built, "curl"))); code != http.StatusAccepted {
			t.Fatal("the upload was not taken")
		}
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		reader := ingest.NewReader(f.DB, f.Queue, sbom.Limits{}, quiet, "test")
		if _, err := reader.Once(t.Context()); err != nil {
			t.Fatalf("reading: %v", err)
		}
		// A run over that upload, finished, so the receipt has one to report.
		var build int64
		if err := f.DB.DB.NewSelect().TableExpr("\"build\"").Column("id").
			Limit(1).Scan(t.Context(), &build); err != nil {
			t.Fatal(err)
		}
		run := map[string]any{
			"build_id": build, "scanner": "test", "ran_here": true,
			"started_at": time.Now().UTC().Add(-time.Minute), "finished_at": time.Now().UTC(),
		}
		if _, err := f.DB.DB.NewInsert().Model(&run).TableExpr("\"scan_run\"").
			Exec(t.Context()); err != nil {
			t.Fatal(err)
		}

		_, out := httpapitest.Receipts(t, f, f.Key, f.Path)
		if len(out.Body.Items) != 1 {
			t.Fatalf("got %d receipts, want the one that was sent", len(out.Body.Items))
		}
		got := out.Body.Items[0]
		if got.RunID == 0 {
			t.Fatal("the receipt names no run, so there is nothing to be told about")
		}
		if got.Opened != nil || got.Closed != nil {
			t.Errorf("a key that reads no findings is told the run opened %s and closed %s",
				shown(got.Opened), shown(got.Closed))
		}
	})
}

func TestAReceiptSaysWhatItsUploadChangedAboutTheInventory(t *testing.T) {
	// The pipeline sent the document, so what it did to the build's contents
	// is the pipeline's own answer to read back — a build that expected to
	// move three dependencies and moved two hundred has something wrong with
	// it, and nothing else says so.
	httpapitest.EachIngest(t, queue.DefaultOptions(), func(t *testing.T, f *httpapitest.IngestFixture) {
		read := func() {
			t.Helper()
			quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
			reader := ingest.NewReader(f.DB, f.Queue, sbom.Limits{}, quiet, "test")
			if _, err := reader.Once(t.Context()); err != nil {
				t.Fatalf("reading: %v", err)
			}
		}

		first := httpapitest.Nowish()
		if code, _ := f.Send(t, httpapitest.Upload(t, f.Path, httpapitest.Carrying(first,
			map[string]string{"libc6": "2.41", "zlib1g": "1.3"}))); code != http.StatusAccepted {
			t.Fatal("the first upload was not taken")
		}
		read()

		// The first inventory a build ever had read is a picture rather than
		// a change to one, and there is nothing behind it to compare against.
		_, out := httpapitest.Receipts(t, f, f.Key, f.Path)
		if len(out.Body.Items) != 1 {
			t.Fatalf("got %d receipts, want 1", len(out.Body.Items))
		}
		if got := out.Body.Items[0].Inventory; got != nil {
			t.Errorf("the first upload claims it changed %+v", got)
		}

		// zlib1g moves, curl arrives, libc6 stays where it was.
		if code, _ := f.Send(t, httpapitest.Upload(t, f.Path, httpapitest.Carrying(first.Add(time.Minute),
			map[string]string{"libc6": "2.41", "zlib1g": "1.4", "curl": "8.4.0"}))); code != http.StatusAccepted {
			t.Fatal("the second upload was not taken")
		}
		read()

		_, out = httpapitest.Receipts(t, f, f.Key, f.Path)
		if len(out.Body.Items) != 2 {
			t.Fatalf("got %d receipts, want 2", len(out.Body.Items))
		}
		// Newest first, so the second upload is the first row.
		got := out.Body.Items[0].Inventory
		if got == nil {
			t.Fatalf("the second upload says nothing about what it changed: %+v", out.Body.Items[0])
		}
		want := scansapi.InventoryBody{Added: 1, Removed: 0, Changed: 1}
		if *got != want {
			t.Errorf("the second upload reports %+v, want %+v", *got, want)
		}
		if older := out.Body.Items[1].Inventory; older != nil {
			t.Errorf("the first upload reports %+v once a second one exists", older)
		}
	})
}

// checkedAfterReplacement checks a build's first upload against an issue
// published while it was current, held at a component its replacement no
// longer holds, as the scanner's check pass does, and answers the check run.
func checkedAfterReplacement(t *testing.T, db *database.DB, build int64, held graph.Described) int64 {
	t.Helper()
	ctx := t.Context()
	var scans []struct {
		ID         int64     `bun:"id"`
		ReceivedAt time.Time `bun:"received_at"`
	}
	if err := db.DB.NewSelect().TableExpr(`"scan"`).ColumnExpr(`"id", "received_at"`).
		Where(`"build_id" = ?`, build).OrderExpr(`"id"`).Scan(ctx, &scans); err != nil {
		t.Fatal(err)
	}
	if len(scans) != 2 {
		t.Fatalf("the build holds %d uploads; want an inventory and its replacement", len(scans))
	}
	issue := finding.Named{Identifier: "CVE-2026-0007", Severity: "high"}
	if _, err := finding.NewVulnerabilities(db.DB).Intern(ctx, []finding.Named{issue}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.NewUpdate().Table("vulnerability").
		Set(`"published_at" = ?`, scans[0].ReceivedAt.Add(-time.Hour)).Set(`"dates_asked_at" = ?`, time.Now().UTC()).
		Where(`"identifier" = ?`, issue.Identifier).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	findings := finding.NewStore(db.DB)
	run, err := findings.Begin(ctx, finding.Run{
		BuildID: build, Scanner: "grype", RanHere: true, CheckedScanID: &scans[0].ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	checked, err := findings.CheckReplaced(ctx, finding.Replaced{
		BuildID: build, ScanID: scans[0].ID, ReplacementID: scans[1].ID,
		ArrivedAt: scans[0].ReceivedAt, ReplacedAt: scans[1].ReceivedAt,
	}, run.ID, []finding.Reported{{Issue: issue, Component: held}})
	if err != nil {
		t.Fatal(err)
	}
	if checked.Recorded != 1 {
		t.Fatalf("the check recorded %+v; want the one issue found after the inventory was replaced", checked)
	}
	if err := findings.Finish(ctx, run.ID, "0.112.0", "2026-08-28", "names were left out", nil); err != nil {
		t.Fatal(err)
	}
	return run.ID
}

// The replaced upload's receipt names the check made of it and how many
// findings it recorded; the replacement's names none.
func TestAReplacedInventoryReceiptSaysWhatItsCheckFound(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		root := graph.Described{Purl: "pkg:deb/debian/mine@1.0", Name: "mine", Version: "1.0"}
		before := graph.Described{Purl: "pkg:deb/debian/libnl-3-200@3.7.0", Name: "libnl-3-200", Version: "3.7.0"}
		after := graph.Described{Purl: "pkg:deb/debian/libnl-3-200@3.9.0", Name: "libnl-3-200", Version: "3.9.0"}
		for i, held := range []graph.Described{before, after} {
			r.Shipped(t, httpapitest.SeededBuild, "upload-"+strconv.Itoa(i), graph.Snapshot{
				Root: root, Components: []graph.Described{held},
				Dependencies: []graph.Dependency{{Parent: root, Child: held}},
			})
		}
		run := checkedAfterReplacement(t, r.DB, r.BuildOf(t, httpapitest.SeededBuild), before)

		var out scansapi.ReceiptsOutput
		httpapitest.Read(t, r, "private-triage", "/v1/products/mine/branches-and-tags/master/variants/broadcom/sboms", &out.Body)
		if len(out.Body.Items) != 2 {
			t.Fatalf("got %d receipts, want the two that were sent", len(out.Body.Items))
		}
		replacement, replaced := out.Body.Items[0], out.Body.Items[1]
		if c := replaced.Checked; c == nil || c.RunID != run || c.At == "" || c.FoundAfter == nil || *c.FoundAfter != 1 ||
			c.Caution != "names were left out" {
			t.Errorf("the replaced upload's receipt carries the check %+v; want run %d, when it finished, what it qualified and one found", c, run)
		}
		if replacement.Checked != nil {
			t.Errorf("the replacement's receipt carries a check %+v; want none", replacement.Checked)
		}
	})
}

// A pipeline key reads that its replaced upload was checked, and nothing of
// what the check found, which is a count of findings.
func TestAKeyIsToldACheckRanAndNotWhatItFound(t *testing.T) {
	twoIngest(t, queue.DefaultOptions(), func(t *testing.T, f *httpapitest.IngestFixture) {
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		reader := ingest.NewReader(f.DB, f.Queue, sbom.Limits{}, quiet, "test")
		built := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
		for i, version := range []string{"8.4.0", "8.5.0"} {
			doc := httpapitest.Carrying(built.Add(time.Duration(i)*time.Minute), map[string]string{"curl": version})
			if code, _ := f.Send(t, httpapitest.Upload(t, f.Path, doc)); code != http.StatusAccepted {
				t.Fatalf("upload %d was not taken", i)
			}
			if _, err := reader.Once(t.Context()); err != nil {
				t.Fatalf("reading: %v", err)
			}
		}
		var build int64
		if err := f.DB.DB.NewSelect().TableExpr(`"build"`).Column("id").Limit(1).Scan(t.Context(), &build); err != nil {
			t.Fatal(err)
		}
		run := checkedAfterReplacement(t, f.DB, build,
			graph.Described{Purl: "pkg:deb/debian/curl@8.4.0", Name: "curl", Version: "8.4.0"})

		_, out := httpapitest.Receipts(t, f, f.Key, f.Path)
		if len(out.Body.Items) != 2 {
			t.Fatalf("got %d receipts, want the two that were sent", len(out.Body.Items))
		}
		if c := out.Body.Items[1].Checked; c == nil || c.RunID != run || c.FoundAfter != nil {
			t.Errorf("the key reads the replaced upload's check as %+v; want run %d and no count", c, run)
		}
	})
}
