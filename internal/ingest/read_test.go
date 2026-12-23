// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package ingest_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/dbtest"
	"github.com/nexthop-ai/openpsirt/internal/dbtest/fixture"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/queue"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
	"github.com/nexthop-ai/openpsirt/internal/sbom"
	"github.com/nexthop-ai/openpsirt/internal/setting"
)

const anInventory = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "metadata": {"timestamp": "2026-08-01T00:00:00Z",
    "component": {"bom-ref": "root", "name": "sonic-broadcom.bin", "version": "1.0"}},
  "components": [
    {"bom-ref": "a", "name": "libc6", "version": "2.41", "purl": "pkg:deb/debian/libc6@2.41"},
    {"bom-ref": "b", "name": "zlib1g", "version": "1.3", "purl": "pkg:deb/debian/zlib1g@1.3"}],
  "dependencies": [{"ref": "root", "dependsOn": ["a", "b"]}, {"ref": "a", "dependsOn": ["b"]}]
}`

// aSmallerInventory is the same build described with one component fewer.
const aSmallerInventory = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "metadata": {"timestamp": "2026-08-01T00:00:00Z",
    "component": {"bom-ref": "root", "name": "sonic-broadcom.bin", "version": "1.0"}},
  "components": [
    {"bom-ref": "a", "name": "libc6", "version": "2.41", "purl": "pkg:deb/debian/libc6@2.41"}],
  "dependencies": [{"ref": "root", "dependsOn": ["a"]}]
}`

const aSuppression = `{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "urn:x", "version": 1,
 "statements": [{"vulnerability": {"name": "CVE-2026-1"}, "status": "not_affected",
 "products": [{"@id": "pkg:deb/debian/libc6"}]}]}`

// readerFixture is a migrated database with a declared branch and tag, a
// queue, and a reader over both.
type readerFixture struct {
	w      *fixture.World
	db     *database.DB
	queue  *queue.Queue
	reader *ingest.Reader
	branch int64
	tag    int64
	// told is every inventory the reader handed to whoever works out whether
	// anybody should hear about it. The deployment wires that hook and
	// nothing else does, so without one here the three lines that call it
	// could go and the whole suite would stay green.
	told *[]ingest.Stored
}

// accept records a scan and stores what a build sent with it, the way an
// upload does, and leaves the work behind.
func (f *readerFixture) accept(t *testing.T, buildID int64, builtAt time.Time, inventory string, suppressions ...string) int64 {
	t.Helper()
	ctx := t.Context()
	scan, outcome, err := ingest.NewStore(f.db.DB).Record(ctx, ingest.Arriving{
		BuildID: buildID, ContentHash: inventory[:16] + builtAt.String(),
		BuiltAt: builtAt, ParserVersion: "test",
	})
	if err != nil || outcome != ingest.Accept {
		t.Fatalf("record: %v %v", outcome, err)
	}
	docs := ingest.NewDocuments(f.db.DB)
	if _, err := docs.Write(ctx, scan.ID, ingest.InventoryKind, 0, strings.NewReader(inventory)); err != nil {
		t.Fatal(err)
	}
	for i, s := range suppressions {
		if _, err := docs.Write(ctx, scan.ID, ingest.SuppressionsKind, i, strings.NewReader(s)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.queue.Add(ctx, queue.Parse, strconv.FormatInt(scan.ID, 10)); err != nil {
		t.Fatal(err)
	}
	return scan.ID
}

// store records a scan and what came with it, leaving the caller to decide
// when — and in what order — it gets read.
func (f *readerFixture) store(t *testing.T, buildID int64, builtAt time.Time, inventory string) int64 {
	t.Helper()
	ctx := t.Context()
	scan, outcome, err := ingest.NewStore(f.db.DB).Record(ctx, ingest.Arriving{
		BuildID: buildID, ContentHash: inventory[:16] + builtAt.String(),
		BuiltAt: builtAt, ParserVersion: "test",
	})
	if err != nil || outcome != ingest.Accept {
		t.Fatalf("record: %v %v", outcome, err)
	}
	if _, err := ingest.NewDocuments(f.db.DB).Write(ctx, scan.ID, ingest.InventoryKind, 0,
		strings.NewReader(inventory)); err != nil {
		t.Fatal(err)
	}
	return scan.ID
}

func eachReader(t *testing.T, fn func(t *testing.T, f *readerFixture)) {
	t.Helper()
	fixture.Each(t, func(t *testing.T, w *fixture.World) {
		db := w.DB
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		// Both releases are built as the one customer variant, which is two
		// builds over one variant.
		branchBuild := w.Build
		tagBuild := w.BuildFor(w.Tag, w.Customer)

		q := queue.New(db, queue.DefaultOptions())
		told := &[]ingest.Stored{}
		fn(t, &readerFixture{
			w: w, db: db, queue: q, branch: branchBuild.ID, tag: tagBuild.ID,
			told: told,
			reader: ingest.NewReader(db, q, sbom.Limits{}, quiet, "test").
				Telling(func(_ context.Context, stored ingest.Stored) {
					*told = append(*told, stored)
				}),
		})
	})
}

func TestAnAcceptedScanBecomesStoredGraph(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		scanID := f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour), anInventory, aSuppression)

		result, err := f.reader.Once(t.Context())
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if result == nil {
			t.Fatal("there was work waiting and nothing was done")
		}
		if result.ScanID != scanID {
			t.Errorf("read scan %d, want %d", result.ScanID, scanID)
		}
		// The root is stored like any other node, so three components plus it.
		if result.Applied.NodesOpened != 3 || result.Applied.EdgesOpened != 3 {
			t.Errorf("applied %+v, want 3 nodes and 3 edges", result.Applied)
		}
		if result.Suppressions != 1 {
			t.Errorf("read %d suppressions, want 1", result.Suppressions)
		}

		nodes, err := nodesNow(t.Context(), f.db.DB, f.branch)
		if err != nil || len(nodes) != 3 {
			t.Errorf("%d nodes are present, want 3 (%v)", len(nodes), err)
		}
		// Reading an inventory leaves scanning to be done. The two are
		// separate work because they happen at different times: an inventory
		// is read once, and scanned again and again as the vulnerability data
		// moves under it.
		waiting, err := f.queue.Claim(t.Context(), "test", queue.Scan)
		if err != nil || waiting == nil {
			t.Fatalf("no scan was left to be done (%v)", err)
		}
		if waiting.Kind != queue.Scan {
			t.Errorf("left %q to be done, want a scan", waiting.Kind)
		}
		if waiting.Reference != strconv.FormatInt(f.branch, 10) {
			t.Errorf("left a scan of %q, want the build just read", waiting.Reference)
		}
	})
}

// A full scan backlog is not the read's failure. The inventory is stored and
// the scan accepted, and the periodic pass queues the scan once the queue
// drains.
func TestAScanReadIntoAFullBacklogIsStillApplied(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		scanID := f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour), anInventory)
		if _, _, err := setting.NewStore(f.db.DB).Change(ctx, setting.QueueBacklog, "1"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.queue.Add(ctx, queue.Scan, "somebody else's build"); err != nil {
			t.Fatal(err)
		}

		result, err := f.reader.Once(ctx)
		if err != nil {
			t.Fatalf("a read into a full backlog failed: %v", err)
		}
		if result == nil || result.ScanID != scanID {
			t.Fatalf("read %+v, want scan %d", result, scanID)
		}
		read, err := ingest.NewStore(f.db.DB).ByID(ctx, scanID)
		if err != nil {
			t.Fatal(err)
		}
		if read.Status != ingest.Accepted || read.Failure != "" {
			t.Errorf("the scan reads %q with %q", read.Status, read.Failure)
		}
	})
}

// The scan an inventory leaves to be done commits with the graph. A failure
// to queue it that is not a full backlog fails the read with nothing applied:
// committed first, the graph stands while the read reports failure, which
// marks an applied scan failed.
func TestAScanThatCannotBeQueuedLeavesNothingApplied(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour), anInventory)
		// The queue's own table, moved away between the parse and the
		// transaction that applies it, so queueing the scan is the statement
		// that fails.
		away := func(from, to string) {
			t.Helper()
			if _, err := f.db.ExecContext(context.WithoutCancel(ctx),
				`ALTER TABLE "`+from+`" RENAME TO "`+to+`"`); err != nil {
				t.Fatal(err)
			}
		}
		moved := false
		t.Cleanup(func() {
			if moved {
				away("job_away", "job")
			}
		})
		reader := f.reading(sbom.Limits{}).BeforeApplying(func() {
			away("job", "job_away")
			moved = true
		})

		_, err := reader.Once(ctx)
		away("job_away", "job")
		moved = false
		if err == nil {
			t.Fatal("a read whose scan could not be queued reported success")
		}
		nodes, err := nodesNow(ctx, f.db.DB, f.branch)
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 0 {
			t.Errorf("%d nodes stand from a read that failed", len(nodes))
		}
	})
}

func TestABranchScanKeepsTheRecordAndNotTheContents(t *testing.T) {
	// The next night supersedes what it was sent, so keeping the files
	// grows storage with the calendar rather than with what is being
	// tracked. The record of what arrived stays: without it the upload
	// reads back as one that arrived with nothing, which is what a failed
	// one looks like, and the hash a re-parse would check a resent file
	// against is gone.
	eachReader(t, func(t *testing.T, f *readerFixture) {
		scanID := f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour), anInventory, aSuppression)
		result, err := f.reader.Once(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if result.Retained {
			t.Error("a branch scan kept what it was sent")
		}
		docs := ingest.NewDocuments(f.db.DB)
		held, err := docs.List(t.Context(), scanID)
		if err != nil || len(held) != 0 {
			t.Errorf("%d documents survived a branch scan (%v)", len(held), err)
		}
		sent, err := docs.Sent(t.Context(), []int64{scanID})
		if err != nil {
			t.Fatal(err)
		}
		if len(sent[scanID]) != 2 {
			t.Fatalf("the scan reads back as %d documents sent, want the inventory and its "+
				"suppressions", len(sent[scanID]))
		}
		for _, doc := range sent[scanID] {
			if doc.ContentHash == "" {
				t.Errorf("the %s document reads back with no hash of what arrived", doc.Kind)
			}
			if doc.DiscardedAt == nil {
				t.Errorf("the %s document does not say its contents were let go", doc.Kind)
			}
		}
	})
}

func TestATaggedReleaseKeepsWhatItWasSent(t *testing.T) {
	// Re-scanning a release years from now needs both what it contained and
	// what the build had already argued about its own patches. Keeping only
	// the first would undo every one of those arguments on the next re-scan.
	eachReader(t, func(t *testing.T, f *readerFixture) {
		scanID := f.accept(t, f.tag, time.Now().UTC().Add(-time.Hour), anInventory, aSuppression)
		result, err := f.reader.Once(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !result.Retained {
			t.Error("a tagged release threw away what it was sent")
		}
		held, err := ingest.NewDocuments(f.db.DB).List(t.Context(), scanID)
		if err != nil {
			t.Fatal(err)
		}
		if len(held) != 2 {
			t.Errorf("%d documents kept, want the inventory and its suppressions", len(held))
		}
	})
}

func TestAScanThatCannotBeReadSaysSoOnTheScan(t *testing.T) {
	// A producer sending files nothing can read has to be visible as that,
	// rather than as a scan that was accepted and then quietly did nothing.
	eachReader(t, func(t *testing.T, f *readerFixture) {
		scanID := f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour),
			`{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"version": "1"}]}`)

		if _, err := f.reader.Once(t.Context()); err == nil {
			t.Fatal("an unreadable inventory was read successfully")
		}
		scan, err := ingest.NewStore(f.db.DB).ByID(t.Context(), scanID)
		if err != nil {
			t.Fatal(err)
		}
		if scan.Status != ingest.Failed {
			t.Errorf("scan status is %q, want %q", scan.Status, ingest.Failed)
		}
		if !strings.Contains(scan.Failure, "no name") {
			t.Errorf("the scan does not say why it failed: %q", scan.Failure)
		}
		// Nothing partial: a half-applied graph is indistinguishable from
		// components having been removed.
		nodes, err := nodesNow(t.Context(), f.db.DB, f.branch)
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 0 {
			t.Errorf("%d nodes were stored from a scan that failed", len(nodes))
		}
	})
}

func TestThereIsNothingToDoWhenNothingIsWaiting(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		result, err := f.reader.Once(t.Context())
		if err != nil || result != nil {
			t.Errorf("an empty queue produced %+v (%v)", result, err)
		}
	})
}

func TestWhatWasToleratedIsReported(t *testing.T) {
	// Each of these is a number that should be stable build to build, so a
	// change in one says the producer changed. Computing them and then
	// discarding them is how that goes unnoticed.
	eachReader(t, func(t *testing.T, f *readerFixture) {
		// One component under nothing, one with no version, one edge naming
		// something the document never describes.
		f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour), `{
		  "bomFormat": "CycloneDX", "specVersion": "1.6",
		  "metadata": {"timestamp": "2026-08-01T00:00:00Z",
		    "component": {"bom-ref": "root", "name": "sonic", "version": "1.0"}},
		  "components": [
		    {"bom-ref": "a", "name": "libc6", "version": "2.41", "purl": "pkg:deb/debian/libc6@2.41"},
		    {"bom-ref": "b", "name": "orphan", "version": "1.0", "purl": "pkg:deb/debian/orphan@1.0"},
		    {"bom-ref": "c", "name": "unversioned", "purl": "pkg:deb/debian/unversioned"}],
		  "dependencies": [{"ref": "root", "dependsOn": ["a", "ghost"]}]
		}`)

		result, err := f.reader.Once(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if result.Unversioned != 1 {
			t.Errorf("%d components stated no version, want 1", result.Unversioned)
		}
		if result.DanglingEdges != 1 {
			t.Errorf("%d edges went nowhere, want 1", result.DanglingEdges)
		}
		// The orphan and the unversioned one both sit under nothing.
		if result.Unrooted != 2 {
			t.Errorf("%d components sit under nothing, want 2", result.Unrooted)
		}
	})
}

func TestAScanOvertakenByANewerOneIsNotApplied(t *testing.T) {
	// Uploads are accepted in arrival order and read in whatever order workers
	// pick them up, so an older scan can reach the reader after a newer one
	// has already been applied. Applying it then replaces today's picture with
	// yesterday's and reopens everything the newer one closed — the harm the
	// arrival check prevents at the door, arriving from behind.
	eachReader(t, func(t *testing.T, f *readerFixture) {
		now := time.Now().UTC()
		older := f.store(t, f.branch, now.Add(-2*time.Hour), aSmallerInventory)
		newer := f.store(t, f.branch, now.Add(-time.Hour), anInventory)

		// The newer one is read first, which is what a queue handing two jobs
		// to two workers can produce.
		for _, id := range []int64{newer, older} {
			if _, err := f.queue.Add(t.Context(), queue.Parse, strconv.FormatInt(id, 10)); err != nil {
				t.Fatal(err)
			}
		}
		var applied, skipped int
		for range 4 {
			result, err := f.reader.Once(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if result == nil {
				break
			}
			switch {
			case result.Superseded:
				skipped++
				if result.ScanID != older {
					t.Errorf("skipped scan %d, expected the older one", result.ScanID)
				}
			default:
				applied++
			}
		}
		if skipped != 1 {
			t.Errorf("%d scans were skipped as overtaken, want 1", skipped)
		}

		// And what is present is the newer picture, not the older one: the
		// older inventory holds one component fewer.
		nodes, err := nodesNow(t.Context(), f.db.DB, f.branch)
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 3 {
			t.Errorf("%d nodes present, want the graph the newer scan described", len(nodes))
		}
	})
}

func TestAScanOvertakenWhileItIsParsedIsNotApplied(t *testing.T) {
	// Whether a newer scan stands is asked again in the transaction that
	// applies, because a parse takes long enough for one to arrive.
	eachReader(t, func(t *testing.T, f *readerFixture) {
		now := time.Now().UTC()
		older := f.accept(t, f.branch, now.Add(-2*time.Hour), aSmallerInventory)
		var newer int64
		reader := f.reading(sbom.Limits{}).BeforeApplying(func() {
			newer = f.store(t, f.branch, now.Add(-time.Hour), anInventory)
		})

		result, err := reader.Once(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !result.Superseded || result.ScanID != older {
			t.Fatalf("read %+v, want the older scan set aside once the newer %d arrived", result, newer)
		}
		nodes, err := nodesNow(t.Context(), f.db.DB, f.branch)
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 0 {
			t.Errorf("%d nodes present from a scan a newer one overtook", len(nodes))
		}
	})
}

func TestAScanReadOnALaterAttemptStandsAndBringsNothingOlderBack(t *testing.T) {
	// A read that fails and then succeeds on a retry leaves the scan accepted,
	// with no failure on it, and the newest scan the build holds. The scan it
	// overtook is not read again while the retry is still to come.
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		now := time.Now().UTC()
		retrying := queue.DefaultOptions()
		retrying.Backoff = 0
		q := queue.New(f.db, retrying)
		reader := ingest.NewReader(f.db, q, sbom.Limits{},
			slog.New(slog.NewTextHandler(io.Discard, nil)), "test")

		older := f.store(t, f.branch, now.Add(-2*time.Hour), aSmallerInventory)
		// The newer one's inventory is not there yet, so its first attempt
		// fails for a reason the second does not meet.
		scans := ingest.NewStore(f.db.DB)
		newer, outcome, err := scans.Record(ctx, ingest.Arriving{
			BuildID: f.branch, ContentHash: "newer", BuiltAt: now.Add(-time.Hour),
			ParserVersion: "test",
		})
		if err != nil || outcome != ingest.Accept {
			t.Fatalf("record: %v %v", outcome, err)
		}
		for _, id := range []int64{older, newer.ID} {
			if _, err := q.Add(ctx, queue.Parse, strconv.FormatInt(id, 10)); err != nil {
				t.Fatal(err)
			}
		}

		result, err := reader.Once(ctx)
		if err != nil || result == nil || !result.Superseded || result.ScanID != older {
			t.Fatalf("the older scan was not set aside as overtaken: %+v %v", result, err)
		}
		if _, err := reader.Once(ctx); err == nil {
			t.Fatal("a scan with no inventory was read")
		}
		if _, err := ingest.NewDocuments(f.db.DB).Write(ctx, newer.ID, ingest.InventoryKind, 0,
			strings.NewReader(anInventory)); err != nil {
			t.Fatal(err)
		}
		for range 4 {
			result, err := reader.Once(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if result == nil {
				break
			}
		}

		read, err := scans.ByID(ctx, newer.ID)
		if err != nil {
			t.Fatal(err)
		}
		if read.Status != ingest.Accepted || read.Failure != "" {
			t.Errorf("the scan read on its second attempt is %q with %q", read.Status, read.Failure)
		}
		newest, err := scans.Newest(ctx, f.branch)
		if err != nil {
			t.Fatal(err)
		}
		if newest == nil || newest.ID != newer.ID {
			t.Errorf("the newest scan the build holds is %+v, want %d", newest, newer.ID)
		}
		if n := f.jobsFor(t, older); n != 1 {
			t.Errorf("the overtaken scan was queued %d times, want once", n)
		}
		nodes, err := nodesNow(ctx, f.db.DB, f.branch)
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 3 {
			t.Errorf("%d nodes present, want the graph the newer scan described", len(nodes))
		}
	})
}

// jobsFor is how many times a scan has been queued to be read.
func (f *readerFixture) jobsFor(t *testing.T, scanID int64) int {
	t.Helper()
	n, err := f.db.DB.NewSelect().Model((*queue.Job)(nil)).
		Where(`"kind" = ?`, queue.Parse).
		Where(`"reference" = ?`, strconv.FormatInt(scanID, 10)).
		Count(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return int(n)
}

func TestAScanOvertakenByOneThatThenFailsIsReadAgain(t *testing.T) {
	// An older scan is set aside on the strength of the newer one's row alone
	// — the newer one may not have been read yet. If it then cannot be read,
	// the build would be left showing whatever came before both: the older
	// scan's job is done and nothing reads it again, and its receipt waits
	// for a scan run that never comes. Brought back once the newer one's job
	// has no attempts left.
	eachReader(t, func(t *testing.T, f *readerFixture) {
		now := time.Now().UTC()
		older := f.store(t, f.branch, now.Add(-2*time.Hour), anInventory)
		newer := f.store(t, f.branch, now.Add(-time.Hour),
			`{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"version": "1"}]}`)

		// The older one is read first and set aside; then the newer one
		// fails, on its only attempt.
		once := queue.DefaultOptions()
		once.MaxAttempts = 1
		for _, id := range []int64{older, newer} {
			if _, err := queue.New(f.db, once).Add(t.Context(), queue.Parse,
				strconv.FormatInt(id, 10)); err != nil {
				t.Fatal(err)
			}
		}
		result, err := f.reader.Once(t.Context())
		if err != nil || result == nil || !result.Superseded || result.ScanID != older {
			t.Fatalf("the older scan was not set aside as overtaken: %+v %v", result, err)
		}
		if _, err := f.reader.Once(t.Context()); err == nil {
			t.Fatal("the unreadable newer scan was read successfully")
		}

		// The older one is read again, and it is what the build now shows.
		result, err = f.reader.Once(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if result == nil {
			t.Fatal("nothing brought the overtaken scan back")
		}
		if result.Superseded || result.ScanID != older {
			t.Fatalf("read %+v, want the older scan applied", result)
		}
		nodes, err := nodesNow(t.Context(), f.db.DB, f.branch)
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 3 {
			t.Errorf("%d nodes present, want the graph the older scan described", len(nodes))
		}
		// And once, not every time something fails.
		if result, err := f.reader.Once(t.Context()); err != nil || result != nil {
			t.Errorf("more work was left behind: %+v %v", result, err)
		}
	})
}

// A failed scan the graph already names is taken again under its own
// identifier, because the rows it opened point at it.
func TestAFailedScanTheGraphNamesIsRetakenUnderItsOwnIdentifier(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		at := time.Now().UTC().Add(-time.Hour)
		applied := f.accept(t, f.branch, at, anInventory)
		if result, err := f.reader.Once(ctx); err != nil || result == nil || result.ScanID != applied {
			t.Fatalf("the scan was not applied: %+v %v", result, err)
		}
		// Something after the write failed, so the graph names a failed scan.
		scans := ingest.NewStore(f.db.DB)
		if err := scans.MarkFailed(ctx, applied, errors.New("the connection dropped")); err != nil {
			t.Fatal(err)
		}
		retaken, outcome, err := scans.Record(ctx, ingest.Arriving{
			BuildID: f.branch, ContentHash: anInventory[:16] + at.String(),
			BuiltAt: at, ParserVersion: "again",
		})
		if err != nil || outcome != ingest.Retake {
			t.Fatalf("sending it again answered %v %v, want a retake", outcome, err)
		}
		if retaken.ID != applied {
			t.Errorf("retaken as scan %d, want its own identifier %d", retaken.ID, applied)
		}
		held, err := scans.ByID(ctx, applied)
		if err != nil {
			t.Fatal(err)
		}
		if held.Status != ingest.Accepted || held.Failure != "" || held.ParserVersion != "again" {
			t.Errorf("the retaken scan holds %q %q %q, want accepted for the new reader",
				held.Status, held.Failure, held.ParserVersion)
		}
	})
}

// A failed scan a run names is taken again under its own identifier, because
// the run points at it.
func TestAFailedScanARunNamesIsRetakenUnderItsOwnIdentifier(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		at := time.Now().UTC().Add(-time.Hour)
		stored := f.store(t, f.branch, at, anInventory)
		scans := ingest.NewStore(f.db.DB)
		if err := scans.MarkFailed(ctx, stored, errors.New("the connection dropped")); err != nil {
			t.Fatal(err)
		}
		// A run that began reading it as it failed.
		if _, err := f.db.DB.NewRaw(`INSERT INTO "scan_run" ("build_id", "scanner", "ran_here", "started_at",
			"sources_recorded", "upload_recorded", "scan_id") VALUES (?, ?, ?, ?, ?, ?, ?)`,
			f.branch, "grype", true, at, true, true, stored).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		var hash string
		if err := f.db.DB.NewRaw(`SELECT "content_hash" FROM "scan" WHERE "id" = ?`, stored).Scan(ctx, &hash); err != nil {
			t.Fatal(err)
		}
		retaken, outcome, err := scans.Record(ctx, ingest.Arriving{
			BuildID: f.branch, ContentHash: hash, BuiltAt: at, ParserVersion: "again",
		})
		if err != nil || outcome != ingest.Retake {
			t.Fatalf("sending it again answered %v %v, want a retake", outcome, err)
		}
		if retaken.ID != stored {
			t.Errorf("retaken as scan %d, want its own identifier %d", retaken.ID, stored)
		}
	})
}

// A failed scan whose build already shows the newest scan standing asks for
// nothing to be read again.
func TestAFailureBehindTheScanTheBuildShowsQueuesNothing(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		now := time.Now().UTC()
		shown := f.accept(t, f.branch, now.Add(-2*time.Hour), anInventory)
		if result, err := f.reader.Once(ctx); err != nil || result == nil || result.ScanID != shown {
			t.Fatalf("the first scan was not applied: %+v %v", result, err)
		}
		unreadable := f.store(t, f.branch, now.Add(-time.Hour),
			`{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"version": "1"}]}`)
		once := queue.DefaultOptions()
		once.MaxAttempts = 1
		if _, err := queue.New(f.db, once).Add(ctx, queue.Parse, strconv.FormatInt(unreadable, 10)); err != nil {
			t.Fatal(err)
		}
		if _, err := f.reader.Once(ctx); err == nil {
			t.Fatal("the unreadable scan was read successfully")
		}
		if n := f.jobsFor(t, shown); n != 1 {
			t.Errorf("the scan the build shows has %d jobs, want its one read and no other", n)
		}
	})
}

// A failed scan whose overtaken predecessor is still waiting to be read asks
// for no second read of it.
func TestAFailureBeforeItsPredecessorIsReadQueuesNoSecondRead(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		now := time.Now().UTC()
		older := f.store(t, f.branch, now.Add(-2*time.Hour), anInventory)
		newer := f.store(t, f.branch, now.Add(-time.Hour),
			`{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"version": "1"}]}`)
		once := queue.DefaultOptions()
		once.MaxAttempts = 1
		// The newer one is queued first, so it fails while the older one waits.
		for _, id := range []int64{newer, older} {
			if _, err := queue.New(f.db, once).Add(ctx, queue.Parse, strconv.FormatInt(id, 10)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.reader.Once(ctx); err == nil {
			t.Fatal("the unreadable newer scan was read successfully")
		}
		if state := f.jobState(t, older); state != queue.Pending {
			t.Fatalf("the older scan's job is %s, want it still waiting", state)
		}
		if n := f.jobsFor(t, older); n != 1 {
			t.Errorf("the older scan has %d jobs, want the one already waiting", n)
		}
	})
}

func TestTheReaderDrainsABacklogInsideOneWakeAndReturnsWhenCancelled(t *testing.T) {
	// Run is what cmd/openpsirt starts and what reads every scan this server
	// takes in. Every other test here drives Once, and what lives only in the
	// loop is the draining, the timer reset and the cancellation — Once is
	// correct whether or not any of the three is, so a loop processing one job
	// per wake instead of the backlog looks identical from there.
	//
	// So: two scans queued at once, an interval far longer than the test, and
	// both read. If the loop took one job per wake the second would still be
	// waiting when the interval had not yet elapsed.
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()

		first := f.accept(t, f.branch, time.Now().UTC().Add(-2*time.Hour), anInventory)
		second := f.accept(t, f.tag, time.Now().UTC().Add(-time.Hour), anInventory)

		returned := make(chan struct{})
		go func() {
			defer close(returned)
			// An interval longer than this test will run for, so a second
			// wake cannot be what reads the second scan.
			f.reader.Run(ctx, time.Hour)
		}()

		waitFor(t, func() bool {
			for _, id := range []int64{first, second} {
				if state := f.jobState(t, id); state != queue.Done {
					return false
				}
			}
			return true
		}, "both scans to be read inside one wake")

		// And cancellation returns rather than logging a fault: a read cut
		// short by shutdown is handed back and read again later.
		stop()
		select {
		case <-returned:
		case <-time.After(10 * time.Second):
			t.Fatal("the loop did not return when its context ended")
		}
	})
}

// jobState is what the queue says became of the job for one scan.
func (f *readerFixture) jobState(t *testing.T, scanID int64) queue.State {
	t.Helper()
	var state queue.State
	if err := f.db.DB.NewSelect().Model((*queue.Job)(nil)).
		Column("state").
		Where(`"kind" = ?`, queue.Parse).
		Where(`"reference" = ?`, strconv.FormatInt(scanID, 10)).
		Scan(t.Context(), &state); err != nil {
		t.Fatalf("read the job for scan %d: %v", scanID, err)
	}
	return state
}

// waitFor polls until done reports true, and fails saying what it was waiting
// for. A deadline rather than a sleep: the loops under test are driven by a
// timer, so how long the work takes is not something a test can name.
func waitFor(t *testing.T, done func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if done() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("waited for %s and it did not happen", what)
}

// reading is a reader over the fixture's database with bounds of its own.
func (f *readerFixture) reading(limits sbom.Limits) *ingest.Reader {
	return ingest.NewReader(f.db, f.queue, limits,
		slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
}

func TestTheClaimBudgetIsSpentAcrossTheDocumentsRatherThanPerDocument(t *testing.T) {
	// Every bound is per document, and a scan carries as many suppression
	// documents as a build cares to attach. Passed whole to each of them, a
	// producer sending several each inside the limit made this hold several
	// times what the limit was set to allow — in the background reader, after
	// the upload had already been answered 202.
	eachReader(t, func(t *testing.T, f *readerFixture) {
		f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour), anInventory,
			aSuppression, aSuppression, aSuppression)

		// Three documents of one claim each, against a budget of two.
		_, err := f.reading(sbom.Limits{MaxStatements: 2}).Once(t.Context())
		if err == nil {
			t.Fatal("three documents were read against a budget of two claims")
		}
		if !strings.Contains(err.Error(), "limit") {
			t.Errorf("the refusal does not name the limit it hit: %v", err)
		}
	})
}

func TestMoreSuppressionDocumentsThanAllowedAreRefused(t *testing.T) {
	// The ceiling on the count, which is what makes every per-document bound
	// mean something: without it they are multiplied by a number nothing
	// decides.
	eachReader(t, func(t *testing.T, f *readerFixture) {
		// A pair, because a ceiling set too low is only visible against a
		// scan that has to keep working. The two builds are read in the order
		// their work was queued.
		f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour), anInventory,
			aSuppression, aSuppression, aSuppression)
		f.accept(t, f.tag, time.Now().UTC().Add(-time.Hour), anInventory,
			aSuppression, aSuppression, aSuppression)

		if _, err := f.reading(sbom.Limits{MaxDocuments: 3}).Once(t.Context()); err != nil {
			t.Fatalf("exactly the document limit: %v", err)
		}
		_, err := f.reading(sbom.Limits{MaxDocuments: 2}).Once(t.Context())
		if err == nil {
			t.Fatal("three documents were read against a limit of two")
		}
		if !strings.Contains(err.Error(), "suppression documents") {
			t.Errorf("the refusal does not name the limit it hit: %v", err)
		}
	})
}

// anInventoryNamingItself is the same document with a package identifier on the
// component it is about, which is what a producer emits for a released image.
const anInventoryNamingItself = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "metadata": {"timestamp": "2026-08-01T00:00:00Z",
    "component": {"bom-ref": "root", "name": "sonic-broadcom.bin", "version": "1.0",
      "purl": "pkg:generic/sonic-broadcom.bin@1.0"}},
  "components": [
    {"bom-ref": "a", "name": "libc6", "version": "2.41", "purl": "pkg:deb/debian/libc6@2.41"}],
  "dependencies": [{"ref": "root", "dependsOn": ["a"]}]
}`

// anInventoryNamingNothing declares no component of its own, which the format
// permits and which leaves the tracked unit standing in for the root.
const anInventoryNamingNothing = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "metadata": {"timestamp": "2026-08-01T00:00:00Z"},
  "components": [
    {"bom-ref": "a", "name": "libc6", "version": "2.41", "purl": "pkg:deb/debian/libc6@2.41"}],
  "dependencies": []
}`

func TestAScanKeepsWhatItsDocumentCalledTheThingItIsAbout(t *testing.T) {
	// A published advisory offers a reader an identifier to match a release
	// against, and the only one that helps is the one their own copy of the
	// inventory carries. The root component cannot hold it — it is stored by
	// name alone, because a package identifier carries the version and the
	// root's version moves every build — so the scan keeps what the document
	// said, beside the serial and what the inventory was made of.
	for _, one := range []struct {
		what      string
		inventory string
		want      string
	}{
		{"a document naming itself", anInventoryNamingItself,
			"pkg:generic/sonic-broadcom.bin@1.0"},
		// Declared, and with no package identifier on it. There is nothing to
		// match against and nothing is kept.
		{"a root with no identifier", anInventory, ""},
		// Nothing declared at all. What stands in for the root is ours rather
		// than the producer's, and offering it would send a reader looking for
		// a name their inventory does not carry.
		{"a document naming nothing", anInventoryNamingNothing, ""},
		// The published documents name the build by it, so a credential in
		// a qualifier's address is not kept.
		{"a root naming an address with a credential", strings.Replace(anInventoryNamingItself,
			`"purl": "pkg:generic/sonic-broadcom.bin@1.0"}`,
			`"purl": "pkg:generic/sonic-broadcom.bin@1.0?download_url=https://ci:SECRET@example.com/sonic.bin"}`, 1),
			"pkg:generic/sonic-broadcom.bin@1.0?download_url=https://example.com/sonic.bin"},
	} {
		t.Run(one.what, func(t *testing.T) {
			eachReader(t, func(t *testing.T, f *readerFixture) {
				scanID := f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour), one.inventory)
				if _, err := f.reader.Once(t.Context()); err != nil {
					t.Fatalf("read: %v", err)
				}
				var got ingest.Scan
				if err := f.db.DB.NewSelect().Model(&got).
					Where(`"id" = ?`, scanID).Scan(t.Context()); err != nil {
					t.Fatal(err)
				}
				if got.RootIdentifier != one.want {
					t.Errorf("the scan kept %q, want %q", got.RootIdentifier, one.want)
				}
			})
		})
	}
}

func TestAStoredInventoryIsHandedOnToWhoeverWouldSaySomethingAboutIt(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		scanID := f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour), anInventory)
		if _, err := f.reader.Once(t.Context()); err != nil {
			t.Fatal(err)
		}

		if len(*f.told) != 1 {
			t.Fatalf("%d inventories were handed on, want the one that was read", len(*f.told))
		}
		if got := (*f.told)[0]; got.ScanID != scanID || got.BuildID != f.branch {
			t.Errorf("handed on %+v, want scan %d of build %d", got, scanID, f.branch)
		}
	})
}

func TestAnInventoryNothingCouldReadIsHandedToNobody(t *testing.T) {
	// The hook runs after the writes commit, so a document that never became
	// a graph has nothing anybody could be told about.
	eachReader(t, func(t *testing.T, f *readerFixture) {
		f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour),
			`{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [`)
		if _, err := f.reader.Once(t.Context()); err == nil {
			t.Fatal("a document nothing can read was accepted")
		}
		if len(*f.told) != 0 {
			t.Errorf("a scan that failed was handed on: %+v", *f.told)
		}
	})
}

// nodesNow is the components present in a build now.
func nodesNow(ctx context.Context, db bun.IDB, buildID int64) ([]graph.Node, error) {
	var nodes []graph.Node
	err := db.NewSelect().Model(&nodes).
		Where(`"build_id" = ?`, buildID).
		Where(`"closed_scan_id" IS NULL`).
		Scan(ctx)
	return nodes, err
}

// A build re-sent at one build time with different judgments stands once it
// is read, even where its first read failed: at one build time the later
// arrival is the newer, in the reader's order as in Newest's.
func TestAReArguedBuildWhoseFirstReadFailedIsAppliedOnTheRetry(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
		first := f.accept(t, f.branch, at, anInventory)
		if result, err := f.reader.Once(ctx); err != nil || result == nil || result.Superseded {
			t.Fatalf("the first submission was not applied: %+v %v", result, err)
		}
		var hash string
		if err := f.db.DB.NewSelect().Model((*ingest.Document)(nil)).Column("content_hash").
			Where(`"scan_id" = ?`, first).Where(`"kind" = ?`, ingest.InventoryKind).
			Scan(ctx, &hash); err != nil {
			t.Fatal(err)
		}

		scans := ingest.NewStore(f.db.DB)
		again, outcome, err := scans.Record(ctx, ingest.Arriving{
			BuildID: f.branch, ContentHash: "re-argued", InventoryHash: hash,
			BuiltAt: at, ParserVersion: "test",
		})
		if err != nil || outcome != ingest.Accept {
			t.Fatalf("record the re-argued build: %v %v", outcome, err)
		}
		docs := ingest.NewDocuments(f.db.DB)
		if _, err := docs.Write(ctx, again.ID, ingest.InventoryKind, 0,
			strings.NewReader(anInventory)); err != nil {
			t.Fatal(err)
		}
		if _, err := docs.Write(ctx, again.ID, ingest.SuppressionsKind, 0,
			strings.NewReader(aSuppression)); err != nil {
			t.Fatal(err)
		}
		if _, err := f.queue.Add(ctx, queue.Parse, strconv.FormatInt(again.ID, 10)); err != nil {
			t.Fatal(err)
		}
		// What a first attempt that failed leaves behind.
		if err := scans.MarkFailed(ctx, again.ID, errors.New("the connection dropped")); err != nil {
			t.Fatal(err)
		}

		result, err := f.reader.Once(ctx)
		if err != nil || result == nil {
			t.Fatalf("the retry read nothing: %+v %v", result, err)
		}
		if result.Superseded || result.ScanID != again.ID {
			t.Fatalf("read %+v, want the re-argued build applied", result)
		}
		read, err := scans.ByID(ctx, again.ID)
		if err != nil {
			t.Fatal(err)
		}
		if read.Status != ingest.Accepted {
			t.Errorf("the re-argued build is %q after its retry", read.Status)
		}
	})
}

// A failed submission sent again is a new scan, so scan identifiers keep the
// order scans are applied in and no interval the graph records closes before
// it opened.
func TestASubmissionTakenAgainIsAppliedUnderANewerScanThanAnyBefore(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Second)
		once := queue.DefaultOptions()
		once.MaxAttempts = 1
		q := queue.New(f.db, once)
		reader := ingest.NewReader(f.db, q, sbom.Limits{},
			slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
		scans := ingest.NewStore(f.db.DB)
		docs := ingest.NewDocuments(f.db.DB)

		// Tuesday's build arrives first and cannot be read.
		tuesday := ingest.Arriving{
			BuildID: f.branch, ContentHash: "tuesday", BuiltAt: now.Add(-time.Hour),
			ParserVersion: "test",
		}
		failed, outcome, err := scans.Record(ctx, tuesday)
		if err != nil || outcome != ingest.Accept {
			t.Fatalf("record Tuesday: %v %v", outcome, err)
		}
		if _, err := docs.Write(ctx, failed.ID, ingest.InventoryKind, 0, strings.NewReader(
			`{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"version": "1"}]}`)); err != nil {
			t.Fatal(err)
		}
		if _, err := q.Add(ctx, queue.Parse, strconv.FormatInt(failed.ID, 10)); err != nil {
			t.Fatal(err)
		}
		if _, err := reader.Once(ctx); err == nil {
			t.Fatal("the unreadable inventory was read")
		}

		// Monday's build arrives after it and is applied.
		monday, outcome, err := scans.Record(ctx, ingest.Arriving{
			BuildID: f.branch, ContentHash: "monday", BuiltAt: now.Add(-2 * time.Hour),
			ParserVersion: "test",
		})
		if err != nil || outcome != ingest.Accept {
			t.Fatalf("record Monday: %v %v", outcome, err)
		}
		if _, err := docs.Write(ctx, monday.ID, ingest.InventoryKind, 0,
			strings.NewReader(aSmallerInventory)); err != nil {
			t.Fatal(err)
		}
		if _, err := q.Add(ctx, queue.Parse, strconv.FormatInt(monday.ID, 10)); err != nil {
			t.Fatal(err)
		}
		if result, err := reader.Once(ctx); err != nil || result == nil || result.Superseded {
			t.Fatalf("Monday was not applied: %+v %v", result, err)
		}

		// Tuesday's bytes are sent again and read this time.
		retaken, outcome, err := scans.Record(ctx, tuesday)
		if err != nil || outcome != ingest.Retake {
			t.Fatalf("send Tuesday again: %v %v", outcome, err)
		}
		if retaken.ID <= monday.ID {
			t.Fatalf("Tuesday was taken again as scan %d, not newer than Monday's %d",
				retaken.ID, monday.ID)
		}
		if _, err := scans.ByID(ctx, failed.ID); err == nil {
			t.Errorf("the failed attempt %d is still held beside the retake", failed.ID)
		}
		if _, err := docs.Write(ctx, retaken.ID, ingest.InventoryKind, 0,
			strings.NewReader(anInventory)); err != nil {
			t.Fatal(err)
		}
		if _, err := q.Add(ctx, queue.Parse, strconv.FormatInt(retaken.ID, 10)); err != nil {
			t.Fatal(err)
		}
		if result, err := reader.Once(ctx); err != nil || result == nil ||
			result.Superseded || result.ScanID != retaken.ID {
			t.Fatalf("Tuesday was not applied on the retake: %+v %v", result, err)
		}

		var inverted int64
		inverted, err = f.db.DB.NewSelect().Model((*graph.Node)(nil)).
			Where(`"build_id" = ?`, f.branch).
			Where(`"closed_scan_id" IS NOT NULL`).
			Where(`"closed_scan_id" < "opened_scan_id"`).
			Count(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if inverted != 0 {
			t.Errorf("%d nodes closed before they opened", inverted)
		}
	})
}

// A scan older than the one the build last applied is set aside rather than
// applied over it, whatever its build time says, because the graph reads scan
// identifiers as time.
func TestAScanOlderThanTheOneLastAppliedIsSetAside(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Second)
		scans := ingest.NewStore(f.db.DB)
		earlier := f.store(t, f.branch, now.Add(-time.Hour), anInventory)
		if err := scans.MarkFailed(ctx, earlier, nil); err != nil {
			t.Fatal(err)
		}
		f.accept(t, f.branch, now.Add(-2*time.Hour), aSmallerInventory)
		if result, err := f.reader.Once(ctx); err != nil || result == nil || result.Superseded {
			t.Fatalf("the later scan was not applied: %+v %v", result, err)
		}

		// The earlier scan stands again under its own identifier, as one the
		// graph already named does when its bytes are sent again.
		if _, err := f.db.DB.NewUpdate().Model((*ingest.Scan)(nil)).
			Set(`"status" = ?`, ingest.Accepted).Where(`"id" = ?`, earlier).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := f.queue.Add(ctx, queue.Parse, strconv.FormatInt(earlier, 10)); err != nil {
			t.Fatal(err)
		}
		result, err := f.reader.Once(ctx)
		if err != nil || result == nil {
			t.Fatalf("read nothing: %+v %v", result, err)
		}
		if !result.Superseded || result.ScanID != earlier {
			t.Errorf("read %+v, want scan %d set aside", result, earlier)
		}
	})
}

// held counts the documents of a scan whose contents are still stored.
func (f *readerFixture) held(t *testing.T, scanID int64) int {
	t.Helper()
	docs, err := ingest.NewDocuments(f.db.DB).List(t.Context(), scanID)
	if err != nil {
		t.Fatal(err)
	}
	return len(docs)
}

// A worker can stop after the apply commits and before its job is marked
// done, and the queue then runs the job again. The branch's documents are gone
// by then; the scan is applied, and stays recorded as applied.
func TestAScanReadAgainAfterItWasAppliedStandsApplied(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		scanID := f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour), anInventory)
		if result, err := f.reader.Once(ctx); err != nil || result == nil || result.Superseded {
			t.Fatalf("the scan was not applied: %+v %v", result, err)
		}
		if _, err := f.queue.Add(ctx, queue.Parse, strconv.FormatInt(scanID, 10)); err != nil {
			t.Fatal(err)
		}
		result, err := f.reader.Once(ctx)
		if err != nil {
			t.Fatalf("reading an applied scan again failed: %v", err)
		}
		if result == nil || !result.AlreadyApplied || result.Superseded || result.ScanID != scanID {
			t.Fatalf("read %+v, want scan %d answered as already applied", result, scanID)
		}
		scan, err := ingest.NewStore(f.db.DB).ByID(ctx, scanID)
		if err != nil {
			t.Fatal(err)
		}
		if scan.Status != ingest.Accepted {
			t.Errorf("the applied scan reads as %q after its job ran again", scan.Status)
		}
		nodes, err := nodesNow(ctx, f.db.DB, f.branch)
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 3 {
			t.Errorf("%d nodes present, want the graph the scan described", len(nodes))
		}
	})
}

// A worker stopping after a branch scan's apply commits leaves what the scan
// and the scans it passed sent. The attempt that finds the scan applied lets
// go of both.
func TestABranchScanReadAgainAfterItWasAppliedLetsGoOfWhatItPassed(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		now := time.Now().UTC()
		passed := f.store(t, f.branch, now.Add(-2*time.Hour), aSmallerInventory)
		scanID := f.store(t, f.branch, now.Add(-time.Hour), anInventory)
		if _, err := f.db.DB.NewUpdate().TableExpr(`"build"`).Set(`"last_scan_id" = ?`, scanID).
			Where(`"id" = ?`, f.branch).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := f.queue.Add(ctx, queue.Parse, strconv.FormatInt(scanID, 10)); err != nil {
			t.Fatal(err)
		}
		result, err := f.reader.Once(ctx)
		if err != nil || result == nil || !result.AlreadyApplied {
			t.Fatalf("read %+v %v, want scan %d answered as already applied", result, err, scanID)
		}
		if held := f.held(t, passed); held != 0 {
			t.Errorf("a scan the applied one passed still holds %d documents", held)
		}
		if held := f.held(t, scanID); held != 0 {
			t.Errorf("the applied scan still holds %d documents", held)
		}
	})
}

// A branch scan whose last attempt failed is read by nothing again: a re-send
// of the same bytes writes them anew.
func TestABranchScanThatFailedForGoodLetsGoOfWhatItSent(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		once := queue.DefaultOptions()
		once.MaxAttempts = 1
		q := queue.New(f.db, once)
		reader := ingest.NewReader(f.db, q, sbom.Limits{},
			slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
		unreadable := `{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"version": "1"}]}`
		for _, build := range []int64{f.branch, f.tag} {
			scanID := f.store(t, build, time.Now().UTC().Add(-time.Hour), unreadable)
			if _, err := q.Add(ctx, queue.Parse, strconv.FormatInt(scanID, 10)); err != nil {
				t.Fatal(err)
			}
			if _, err := reader.Once(ctx); err == nil {
				t.Fatal("the unreadable inventory was read")
			}
			held := f.held(t, scanID)
			if build == f.branch && held != 0 {
				t.Errorf("a branch scan that failed for good still holds %d documents", held)
			}
			if build == f.tag && held != 1 {
				t.Errorf("a tagged release that failed holds %d documents, want what it sent", held)
			}
		}
	})
}

// A branch scan whose last attempt failed for a fault of this server keeps
// what it sent: nothing is wrong with the document, and a job put back reads it
// again. The build's next applied scan lets go of it.
func TestABranchScanThatFailedForAFaultKeepsWhatItSent(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		once := queue.DefaultOptions()
		once.MaxAttempts = 1
		q := queue.New(f.db, once)
		away := func(from, to string) {
			t.Helper()
			if _, err := f.db.ExecContext(context.WithoutCancel(ctx),
				`ALTER TABLE "`+from+`" RENAME TO "`+to+`"`); err != nil {
				t.Fatal(err)
			}
		}
		moved := false
		t.Cleanup(func() {
			if moved {
				away("graph_edge_away", "graph_edge")
			}
		})
		reader := ingest.NewReader(f.db, q, sbom.Limits{},
			slog.New(slog.NewTextHandler(io.Discard, nil)), "test").BeforeApplying(func() {
			away("graph_edge", "graph_edge_away")
			moved = true
		})
		scanID := f.store(t, f.branch, time.Now().UTC().Add(-time.Hour), anInventory)
		if _, err := q.Add(ctx, queue.Parse, strconv.FormatInt(scanID, 10)); err != nil {
			t.Fatal(err)
		}
		_, err := reader.Once(ctx)
		away("graph_edge_away", "graph_edge")
		moved = false
		if err == nil || refusal.In(err) {
			t.Fatalf("the read answered %v, want a fault", err)
		}
		if held := f.held(t, scanID); held != 1 {
			t.Errorf("a branch scan that failed for a fault holds %d documents, want what it sent", held)
		}
	})
}

// A branch scan set aside while a newer one waits keeps what it sent, because
// it is read again if the newer one fails. Once the newer one is applied,
// nothing reads it again.
func TestAPassedBranchScanLetsGoOnceTheOneThatPassedItIsApplied(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		now := time.Now().UTC()
		older := f.store(t, f.branch, now.Add(-2*time.Hour), aSmallerInventory)
		newer := f.store(t, f.branch, now.Add(-time.Hour), anInventory)
		for _, id := range []int64{older, newer} {
			if _, err := f.queue.Add(ctx, queue.Parse, strconv.FormatInt(id, 10)); err != nil {
				t.Fatal(err)
			}
		}
		result, err := f.reader.Once(ctx)
		if err != nil || result == nil || !result.Superseded || result.ScanID != older {
			t.Fatalf("the older scan was not set aside: %+v %v", result, err)
		}
		if held := f.held(t, older); held != 1 {
			t.Fatalf("the set-aside scan holds %d documents before the newer one is read", held)
		}
		if result, err := f.reader.Once(ctx); err != nil || result == nil || result.ScanID != newer {
			t.Fatalf("the newer scan was not applied: %+v %v", result, err)
		}
		if held := f.held(t, older); held != 0 {
			t.Errorf("the passed scan still holds %d documents after the newer one applied", held)
		}
	})
}

// A branch scan older than the one the build last applied is never applied,
// so what it sent goes when it is set aside.
func TestABranchScanOlderThanTheOneAppliedLetsGoOfWhatItSent(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		now := time.Now().UTC()
		earlier := f.store(t, f.branch, now.Add(-time.Hour), anInventory)
		if err := ingest.NewStore(f.db.DB).MarkFailed(ctx, earlier, nil); err != nil {
			t.Fatal(err)
		}
		f.accept(t, f.branch, now.Add(-2*time.Hour), aSmallerInventory)
		if result, err := f.reader.Once(ctx); err != nil || result == nil || result.Superseded {
			t.Fatalf("the later scan was not applied: %+v %v", result, err)
		}

		// The earlier scan stands again under its own identifier with its
		// bytes written anew, as one the graph already named does when it is
		// sent again.
		if _, err := f.db.DB.NewUpdate().Model((*ingest.Scan)(nil)).
			Set(`"status" = ?`, ingest.Accepted).Where(`"id" = ?`, earlier).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := ingest.NewDocuments(f.db.DB).Write(ctx, earlier, ingest.InventoryKind, 1,
			strings.NewReader(anInventory)); err != nil {
			t.Fatal(err)
		}
		if _, err := f.queue.Add(ctx, queue.Parse, strconv.FormatInt(earlier, 10)); err != nil {
			t.Fatal(err)
		}
		result, err := f.reader.Once(ctx)
		if err != nil || result == nil || !result.Superseded || result.ScanID != earlier {
			t.Fatalf("read %+v %v, want scan %d set aside", result, err, earlier)
		}
		if held := f.held(t, earlier); held != 0 {
			t.Errorf("a scan that can never be applied still holds %d documents", held)
		}
	})
}

// A failed branch scan's job put back after its last attempt is told what
// became of what it sent, in words, rather than failing as a fault.
func TestAFailedBranchScanPutBackAsksForItsInventoryAgain(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		once := queue.DefaultOptions()
		once.MaxAttempts = 1
		q := queue.New(f.db, once)
		reader := ingest.NewReader(f.db, q, sbom.Limits{},
			slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
		unreadable := `{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"version": "1"}]}`
		scanID := f.store(t, f.branch, time.Now().UTC().Add(-time.Hour), unreadable)
		if _, err := q.Add(ctx, queue.Parse, strconv.FormatInt(scanID, 10)); err != nil {
			t.Fatal(err)
		}
		if _, err := reader.Once(ctx); err == nil {
			t.Fatal("the unreadable inventory was read")
		}
		admin := access.NewPerson(1, "admin", true, nil, 0)
		failed, _, err := q.FailedJobs(ctx, admin, 10)
		if err != nil || len(failed) != 1 {
			t.Fatalf("failed jobs %+v, %v", failed, err)
		}
		if err := q.Requeue(ctx, admin, failed[0].ID); err != nil {
			t.Fatal(err)
		}
		_, err = reader.Once(ctx)
		if !refusal.In(err) || !strings.Contains(err.Error(), "send the inventory again") {
			t.Errorf("a failed scan put back answered %v, want it told to send its inventory again", err)
		}
	})
}

// overtaking lets go of a scan's documents and records a newer scan applied,
// once, just after a reader lists the documents and before it reads them: a
// newer scan applied by another worker partway through this one's read.
type overtaking struct {
	db          *database.DB
	scan, newer int64
	build       int64
	done        bool
	// keep leaves the scan's documents where they are, as a newer scan whose
	// apply has not yet let go of them does.
	keep bool
}

func (o *overtaking) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context { return ctx }

func (o *overtaking) AfterQuery(ctx context.Context, e *bun.QueryEvent) {
	// Matched with its quoting folded, because MySQL and MariaDB quote with
	// backticks.
	query := strings.ReplaceAll(e.Query, "`", `"`)
	if o.done || !strings.Contains(query, `FROM "scan_document" AS "sd"`) ||
		!strings.Contains(query, fmt.Sprintf(`"scan_id" = %d`, o.scan)) {
		return
	}
	o.done = true
	if !o.keep {
		if err := ingest.NewDocuments(o.db.DB).Discard(ctx, o.scan); err != nil {
			panic(err)
		}
	}
	if _, err := o.db.DB.NewUpdate().TableExpr(`"build"`).Set(`"last_scan_id" = ?`, o.newer).
		Where(`"id" = ?`, o.build).Exec(ctx); err != nil {
		panic(err)
	}
}

// A branch scan whose documents a newer scan's apply lets go while it is read
// is recorded as overtaken, never failed.
func TestABranchScanOvertakenWhileItIsReadIsSetAside(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		now := time.Now().UTC()
		scanID := f.accept(t, f.branch, now.Add(-2*time.Hour), anInventory)
		newer := f.store(t, f.branch, now.Add(-time.Hour), aSmallerInventory)
		// The newer scan is not one the check for a newer scan sees, as one
		// that arrives after the check is not, so the read goes ahead; the
		// hook applies it partway through.
		hook := &overtaking{db: f.db, scan: scanID, newer: newer, build: f.branch}
		reader := ingest.NewReader(dbtest.Hooked(f.db, hook), f.queue, sbom.Limits{},
			slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
		if _, err := f.db.DB.NewUpdate().Model((*ingest.Scan)(nil)).
			Set(`"status" = ?`, ingest.Failed).Where(`"id" = ?`, newer).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		result, err := reader.Once(ctx)
		if !hook.done {
			t.Fatal("the read never listed the scan's documents, so this proves nothing")
		}
		if err != nil || result == nil || !result.Superseded {
			t.Fatalf("read %+v %v, want the scan set aside as overtaken", result, err)
		}
		scan, err := ingest.NewStore(f.db.DB).ByID(ctx, scanID)
		if err != nil {
			t.Fatal(err)
		}
		if scan.Status == ingest.Failed {
			t.Errorf("a scan overtaken while it was read is recorded as failed")
		}
	})
}

// A scan whose inventory is refused is told so on its receipt, though a newer
// scan applied while it was read: the refusal is the sender's to act on, and
// nothing of it was let go.
func TestARefusedScanOvertakenWhileItIsReadIsStillRefused(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		now := time.Now().UTC()
		unreadable := `{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"version": "1"}]}`
		scanID := f.accept(t, f.branch, now.Add(-2*time.Hour), unreadable)
		newer := f.store(t, f.branch, now.Add(-time.Hour), aSmallerInventory)
		hook := &overtaking{db: f.db, scan: scanID, newer: newer, build: f.branch, keep: true}
		reader := ingest.NewReader(dbtest.Hooked(f.db, hook), f.queue, sbom.Limits{},
			slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
		if _, err := f.db.DB.NewUpdate().Model((*ingest.Scan)(nil)).
			Set(`"status" = ?`, ingest.Failed).Where(`"id" = ?`, newer).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		result, err := reader.Once(ctx)
		if !hook.done {
			t.Fatal("the read never listed the scan's documents, so this proves nothing")
		}
		if !refusal.In(err) {
			t.Fatalf("read %+v %v, want the inventory refused", result, err)
		}
		scan, err := ingest.NewStore(f.db.DB).ByID(ctx, scanID)
		if err != nil {
			t.Fatal(err)
		}
		if scan.Status != ingest.Failed {
			t.Errorf("a refused scan a newer one overtook is recorded as %q, want failed", scan.Status)
		}
	})
}
