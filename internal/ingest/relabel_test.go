// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package ingest_test

import (
	"context"
	"testing"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/queue"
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

// A tag is not sent another inventory, and the one it was sent is still held.
// A reader starting over a database that kept no licenses reads it again, and
// writes them onto the nodes the build has without touching the rest. A
// branch's inventory is gone, so the branch waits for its next.
func TestAStartingReaderRecordsTheLicensesOfAReleaseStillHeld(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		at := time.Now().UTC().Add(-time.Hour)
		tagged := f.accept(t, f.tag, at, aLicensedInventory)
		branched := f.accept(t, f.branch, at, aLicensedInventory)
		for range 2 {
			if result, err := f.reader.Once(ctx); err != nil || result == nil {
				t.Fatalf("read %+v, %v", result, err)
			}
		}
		if missing, license := f.unrecorded(t, f.tag); missing != 0 || license != "LGPL-2.1-or-later" {
			t.Fatalf("an inventory read here left %d nodes unrecorded, and %q", missing, license)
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
		waitFor(t, func() bool { return f.inState(t, queue.Parse, queue.Done) == 3 },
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
		if got := f.inState(t, queue.Scan, queue.Pending); got != scans {
			t.Errorf("recording licenses left %d scans waiting, want the %d there were", got, scans)
		}
		if got := len(*f.told); got != told {
			t.Errorf("recording licenses told of %d inventories", got-told)
		}
		if got := f.jobsFor(t, tagged); got != 2 {
			t.Errorf("the release was queued %d times, want its upload and the one reading again", got)
		}
		if got := f.jobsFor(t, branched); got != 1 {
			t.Errorf("the branch's scan, whose inventory is gone, was queued %d times", got)
		}
		if missing, _ := f.unrecorded(t, f.branch); missing != 3 {
			t.Errorf("%d of the branch's nodes are unrecorded, want all 3 until its next upload", missing)
		}
	})
}

// A reader starting where every license is recorded queues nothing.
func TestAStartingReaderLeavesARecordedReleaseAlone(t *testing.T) {
	eachReader(t, func(t *testing.T, f *readerFixture) {
		ctx := t.Context()
		tagged := f.accept(t, f.tag, time.Now().UTC().Add(-time.Hour), aLicensedInventory)
		if _, err := f.reader.Once(ctx); err != nil {
			t.Fatal(err)
		}
		stopped, stop := context.WithCancel(ctx)
		next := f.accept(t, f.branch, time.Now().UTC().Add(-time.Hour), anInventory)
		done := make(chan struct{})
		go func() {
			defer close(done)
			f.reader.Run(stopped, 10*time.Millisecond)
		}()
		waitFor(t, func() bool { return f.jobState(t, next) == queue.Done }, "the reader to have started")
		stop()
		<-done
		if got := f.jobsFor(t, tagged); got != 1 {
			t.Errorf("a release with its licenses recorded was queued %d times, want its upload's", got)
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
