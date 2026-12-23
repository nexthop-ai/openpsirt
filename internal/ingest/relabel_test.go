// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package ingest_test

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/catalog"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/queue"
	"github.com/nexthop-ai/openpsirt/internal/sbom"
)

const aLicensedInventory = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "metadata": {"timestamp": "2026-08-01T00:00:00Z",
    "component": {"bom-ref": "root", "name": "sonic-broadcom.bin", "version": "1.0"}},
  "components": [
    {"bom-ref": "a", "name": "libc6", "version": "2.41", "purl": "pkg:deb/debian/libc6@2.41",
     "supplier": {"name": "Debian"}, "licenses": [{"license": {"id": "LGPL-2.1-or-later"}}]},
    {"bom-ref": "b", "name": "zlib1g", "version": "1.3", "purl": "pkg:deb/debian/zlib1g@1.3"}],
  "dependencies": [{"ref": "root", "dependsOn": ["a", "b"]}, {"ref": "a", "dependsOn": ["b"]}]
}`

// unrecord puts a build's nodes back to what a release that kept no vendors
// or licenses wrote.
func (f *readerFixture) unrecord(t *testing.T, buildID int64) {
	t.Helper()
	if _, err := f.db.DB.NewUpdate().TableExpr(`"graph_node"`).
		Set(`"supplier" = NULL`).Set(`"license" = NULL`).
		Where(`"build_id" = ?`, buildID).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// unrecorded is how many of a build's open nodes hold no license, stated or
// not, and libc6's own.
func (f *readerFixture) unrecorded(t *testing.T, buildID int64) (int, string) {
	t.Helper()
	nodes, err := nodesNow(t.Context(), f.db.DB, buildID)
	if err != nil {
		t.Fatal(err)
	}
	missing, license := 0, ""
	for _, node := range nodes {
		if node.License == nil {
			missing++
		} else if *node.License != "" {
			license = *node.License
		}
	}
	return missing, license
}

// labelJobs is the jobs recording vendors and licenses, by the scan each
// names.
func (f *readerFixture) labelJobs(t *testing.T) map[string]queue.Job {
	t.Helper()
	var jobs []queue.Job
	if err := f.db.DB.NewSelect().Model(&jobs).
		Where(`"kind" = ?`, queue.Label).Scan(t.Context()); err != nil {
		t.Fatal(err)
	}
	held := map[string]queue.Job{}
	for _, job := range jobs {
		if _, twice := held[job.Reference]; twice {
			t.Errorf("scan %s was asked for twice", job.Reference)
		}
		held[job.Reference] = job
	}
	return held
}

// receipt is what a build says became of the newest upload sent for it.
func (f *readerFixture) receipt(t *testing.T, buildID int64) ingest.Receipt {
	t.Helper()
	receipts, _, err := ingest.NewStore(f.db.DB).Receipts(t.Context(),
		access.Everything("a test reading receipts"), buildID, 1, 0)
	if err != nil || len(receipts) != 1 {
		t.Fatalf("read %d receipts, %v", len(receipts), err)
	}
	return receipts[0]
}

// scanned records a finished run of a build.
func (f *readerFixture) scanned(t *testing.T, buildID int64) int64 {
	t.Helper()
	store := finding.NewStore(f.db.DB)
	run, err := store.Begin(t.Context(), finding.Run{BuildID: buildID, Scanner: "test",
		ScannerVersion: "0", DatabaseVersion: "0", RanHere: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Finish(t.Context(), run.ID, "0", "0", "", nil); err != nil {
		t.Fatal(err)
	}
	return run.ID
}

// A tag is not sent another inventory, and the one it was sent is still held.
// A reader over a database that kept no licenses reads it again, and writes
// them onto the nodes the build has without touching the rest: its receipt
// still answers with the run that answered it. A branch's inventory is gone,
// so the branch waits for its next.
func TestAReaderRecordsTheLicensesOfAReleaseStillHeld(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		at := time.Now().UTC().Add(-time.Hour)
		tagged := f.accept(t, f.tag, at, aLicensedInventory)
		f.accept(t, f.branch, at, aLicensedInventory)
		for range 2 {
			if result, err := f.reader.Once(ctx); err != nil || result == nil {
				t.Fatalf("read %+v, %v", result, err)
			}
		}
		if missing, license := f.unrecorded(t, f.tag); missing != 0 || license != "LGPL-2.1-or-later" {
			t.Fatalf("an inventory read here left %d nodes unrecorded, and %q", missing, license)
		}
		runID := f.scanned(t, f.tag)
		if got := f.receipt(t, f.tag); got.State != ingest.Scanned || got.RunID == nil || *got.RunID != runID {
			t.Fatalf("before the upgrade the release's upload reads %q by run %v", got.State, got.RunID)
		}
		before, err := nodesNow(ctx, f.db.DB, f.tag)
		if err != nil {
			t.Fatal(err)
		}
		f.unrecord(t, f.tag)
		f.unrecord(t, f.branch)
		scans, told := f.inState(t, queue.Scan, queue.Pending), len(*f.told)

		running, stop := context.WithCancel(ctx)
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			f.reader.Run(running, 10*time.Millisecond)
		}()
		waitFor(t, func() bool { return f.inState(t, queue.Label, queue.Done) == 1 },
			"the release's inventory to be read again")
		stop()
		<-stopped

		if missing, license := f.unrecorded(t, f.tag); missing != 0 || license != "LGPL-2.1-or-later" {
			t.Errorf("the release still has %d nodes unrecorded, and %q", missing, license)
		}
		after, err := nodesNow(ctx, f.db.DB, f.tag)
		if err != nil {
			t.Fatal(err)
		}
		if !sameNodes(before, after) {
			t.Error("recording licenses opened, closed or renamed a node")
		}
		if got := f.receipt(t, f.tag); got.State != ingest.Scanned || got.RunID == nil || *got.RunID != runID {
			t.Errorf("the release's upload reads %q by run %v, want scanned by run %d", got.State, got.RunID, runID)
		}
		if got := f.inState(t, queue.Scan, queue.Pending); got != scans {
			t.Errorf("recording licenses left %d scans waiting, want the %d there were", got, scans)
		}
		if got := len(*f.told); got != told {
			t.Errorf("recording licenses told of %d inventories", got-told)
		}
		if got := f.jobsFor(t, tagged); got != 1 {
			t.Errorf("the release's upload was queued %d times, want once", got)
		}
		if jobs := f.labelJobs(t); len(jobs) != 1 || jobs[strconv.FormatInt(tagged, 10)].Reference == "" {
			t.Errorf("%d inventories were asked for, want the release's alone", len(jobs))
		}
		if missing, _ := f.unrecorded(t, f.branch); missing != 3 {
			t.Errorf("%d of the branch's nodes are unrecorded, want all 3 until its next upload", missing)
		}
	})
}

// A release with its licenses recorded is not read again.
func TestAReaderLeavesARecordedReleaseAlone(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		f.accept(t, f.tag, time.Now().UTC().Add(-time.Hour), aLicensedInventory)
		if _, err := f.reader.Once(ctx); err != nil {
			t.Fatal(err)
		}
		if err := f.reader.Labels(ctx); err != nil {
			t.Fatal(err)
		}
		if got := len(f.labelJobs(t)); got != 0 {
			t.Errorf("%d inventories were asked for, want none", got)
		}
	})
}

// A failure recording licenses is the job's: tried again until it works, and
// never told of the upload, which was applied.
func TestAFailedRecordingOfLicensesIsTriedAgain(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		tagged := f.accept(t, f.tag, time.Now().UTC().Add(-time.Hour), aLicensedInventory)
		if _, err := f.reader.Once(ctx); err != nil {
			t.Fatal(err)
		}
		runID := f.scanned(t, f.tag)
		f.unrecord(t, f.tag)

		if err := f.reading(sbom.Limits{MaxComponents: 1}).Labels(ctx); err == nil {
			t.Fatal("an inventory past the bound was read")
		}
		job := f.labelJobs(t)[strconv.FormatInt(tagged, 10)]
		if job.State != queue.Pending || job.Attempts != 1 {
			t.Fatalf("the failed job is %q after %d attempts, want it waiting to be tried again", job.State, job.Attempts)
		}
		if got := f.receipt(t, f.tag); got.State != ingest.Scanned || got.RunID == nil || *got.RunID != runID {
			t.Errorf("the release's upload reads %q, %q, want scanned", got.State, got.Failure)
		}
		f.runnable(t)
		if err := f.reader.Labels(ctx); err != nil {
			t.Fatal(err)
		}
		if missing, _ := f.unrecorded(t, f.tag); missing != 0 {
			t.Errorf("the second attempt left %d nodes unrecorded", missing)
		}
	})
}

// runnable ends the wait of every job recording licenses.
func (f *readerFixture) runnable(t *testing.T) {
	t.Helper()
	if _, err := f.db.DB.NewUpdate().Table("job").
		Set(`"run_after" = ?`, time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)).
		Where(`"kind" = ?`, queue.Label).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// An inventory nothing can read is asked for once. Its build stays
// unrecorded, and a reader started again leaves the failed job to an
// administrator.
func TestAnUnreadableInventoryIsAskedForOnce(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		tagged := f.accept(t, f.tag, time.Now().UTC().Add(-time.Hour), aLicensedInventory)
		if _, err := f.reader.Once(ctx); err != nil {
			t.Fatal(err)
		}
		f.unrecord(t, f.tag)
		opts := queue.DefaultOptions()
		opts.MaxAttempts = 1
		once := func() error {
			return ingest.NewReader(f.db, queue.New(f.db, opts), sbom.Limits{MaxComponents: 1},
				slog.New(slog.DiscardHandler), "test").Labels(ctx)
		}
		if err := once(); err == nil {
			t.Fatal("an inventory past the bound was read")
		}
		if err := once(); err != nil {
			t.Errorf("a reader started again read it again: %v", err)
		}
		job := f.labelJobs(t)[strconv.FormatInt(tagged, 10)]
		if job.State != queue.Failed || job.Attempts != 1 {
			t.Errorf("the job is %q after %d attempts, want it failed after one", job.State, job.Attempts)
		}
	})
}

// Every release is reached, however few jobs the queue takes at once.
func TestReleasesPastTheQueueLimitAreRecorded(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		var builds []int64
		for i := range 5 {
			release := f.w.DeclareBranchOrTag(f.w.Product, fmt.Sprintf("v9.%d", i), catalog.Tag, nil)
			build := f.w.BuildFor(release, f.w.Customer).ID
			f.accept(t, build, time.Now().UTC().Add(-time.Hour), aLicensedInventory)
			if _, err := f.reader.Once(ctx); err != nil {
				t.Fatal(err)
			}
			f.unrecord(t, build)
			builds = append(builds, build)
		}
		opts := queue.DefaultOptions()
		opts.MaxBacklog = 2
		if err := ingest.NewReader(f.db, queue.New(f.db, opts), sbom.Limits{},
			slog.New(slog.DiscardHandler), "test").Labels(ctx); err != nil {
			t.Fatal(err)
		}
		for _, build := range builds {
			if missing, _ := f.unrecorded(t, build); missing != 0 {
				t.Errorf("build %d still has %d nodes unrecorded", build, missing)
			}
		}
		if got := f.inState(t, queue.Label, queue.Done); got != len(builds) {
			t.Errorf("%d inventories were read again, want each of the %d once", got, len(builds))
		}
	})
}

// No more inventories wait at once than the batch, and the rest are asked for
// as those are read.
func TestInventoriesAreAskedForABatchAtATime(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		tagged := strconv.FormatInt(f.accept(t, f.tag, time.Now().UTC().Add(-time.Hour), aLicensedInventory), 10)
		if _, err := f.reader.Once(ctx); err != nil {
			t.Fatal(err)
		}
		f.unrecord(t, f.tag)
		// A batch already waiting, none of it due yet.
		later := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
		var waiting []queue.Job
		for i := range ingest.LabelsLimit {
			waiting = append(waiting, queue.Job{Kind: queue.Label, Reference: strconv.Itoa(1_000_000 + i),
				State: queue.Pending, MaxAttempts: 5, RunAfter: later, CreatedAt: later, UpdatedAt: later})
		}
		if _, err := f.db.DB.NewInsert().Model(&waiting).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		labels := f.reader.Labeling()
		if more, err := labels(ctx); err != nil || more {
			t.Fatalf("asked with a batch waiting: %t, %v", more, err)
		}
		if _, held := f.labelJobs(t)[tagged]; held {
			t.Fatal("the release was asked for past the batch")
		}
		if _, err := f.db.DB.NewUpdate().Table("job").Set(`"state" = ?`, queue.Done).
			Where(`"kind" = ?`, queue.Label).Where(`"reference" = ?`, waiting[0].Reference).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		if more, err := labels(ctx); err != nil || !more {
			t.Fatalf("not asked once one was read: %t, %v", more, err)
		}
		if _, held := f.labelJobs(t)[tagged]; !held {
			t.Error("the release was not asked for once the batch had room")
		}
	})
}

// An upload is read before any inventory waiting to be read again.
func TestAnUploadIsReadBeforeLicensesAreRecorded(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		f.accept(t, f.tag, time.Now().UTC().Add(-time.Hour), aLicensedInventory)
		if _, err := f.reader.Once(ctx); err != nil {
			t.Fatal(err)
		}
		f.unrecord(t, f.tag)
		if more, err := f.reader.Labeling()(ctx); err != nil || !more {
			t.Fatalf("the release was not asked for: %t, %v", more, err)
		}
		uploaded := f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour), aLicensedInventory)

		// The moment the upload is applied, before its job is marked done.
		waiting := 0
		f.reader.BeforeApplying(func() { waiting = f.inState(t, queue.Label, queue.Pending) })
		running, stop := context.WithCancel(ctx)
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			f.reader.Run(running, 10*time.Millisecond)
		}()
		waitFor(t, func() bool {
			return f.jobState(t, uploaded) == queue.Done && f.inState(t, queue.Label, queue.Done) == 1
		}, "the upload and the release to be read")
		stop()
		<-stopped
		if waiting != 1 {
			t.Errorf("%d inventories waited while the upload was applied, want the release's", waiting)
		}
	})
}

// A newer inventory read while an older one is being read again has recorded
// its own vendors and licenses, so the older writes none over them.
func TestAnInventorySinceReplacedRecordsNoLicenses(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		at := time.Now().UTC().Add(-time.Hour)
		older := f.accept(t, f.tag, at, aLicensedInventory)
		if _, err := f.reader.Once(ctx); err != nil {
			t.Fatal(err)
		}
		newer := f.accept(t, f.tag, at.Add(time.Minute), aLicensedInventory)
		// Asked for while the older is the one shown, and again once it is not.
		f.unrecord(t, f.tag)
		if err := f.reader.Relabel(ctx, older); err != nil {
			t.Fatal(err)
		}
		if missing, _ := f.unrecorded(t, f.tag); missing != 0 {
			t.Fatalf("the inventory shown left %d nodes unrecorded", missing)
		}
		if _, err := f.reader.Once(ctx); err != nil {
			t.Fatal(err)
		}
		if got := f.jobState(t, newer); got != queue.Done {
			t.Fatalf("the newer inventory is %q, want it read", got)
		}
		f.unrecord(t, f.tag)
		if err := f.reader.Relabel(ctx, older); err != nil {
			t.Fatal(err)
		}
		if missing, _ := f.unrecorded(t, f.tag); missing != 3 {
			t.Errorf("a replaced inventory left %d nodes unrecorded, want all 3", missing)
		}
	})
}

// sameNodes is whether two reads of a build hold the same rows about the same
// components.
func sameNodes(before, after []graph.Node) bool {
	held := map[int64]int64{}
	for _, node := range before {
		held[node.ID] = node.ComponentID
	}
	for _, node := range after {
		if held[node.ID] != node.ComponentID {
			return false
		}
	}
	return len(before) == len(after)
}

// inState is how many jobs of a kind stand in a state.
func (f *readerFixture) inState(t *testing.T, kind string, state queue.State) int {
	t.Helper()
	n, err := f.db.DB.NewSelect().Table("job").
		Where(`"kind" = ?`, kind).Where(`"state" = ?`, state).Count(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return int(n)
}
