// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package scanner_test

import (
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/ingest"
	"github.com/nexthop-ai/openpsirt/internal/scanner"
)

// held is the upload the build's inventory was applied from.
func (f *runFixture) held(t *testing.T) int64 {
	t.Helper()
	var id int64
	if err := f.db.DB.NewRaw(`SELECT "last_scan_id" FROM "build" WHERE "id" = ?`, f.build).
		Scan(t.Context(), &id); err != nil || id == 0 {
		t.Fatalf("read the upload the build holds: %d %v", id, err)
	}
	return id
}

// scanOnce runs one scan with a scanner answering s, and reads back its run.
func (f *runFixture) scanOnce(t *testing.T, s *stub) finding.Run {
	t.Helper()
	f.waiting(t)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	outcome, err := scanner.NewRunner(f.db, f.queue, s, quiet, "test").Once(t.Context())
	if err != nil && s.fail == nil {
		t.Fatal(err)
	}
	var run finding.Run
	q := f.db.DB.NewSelect().Model(&run).OrderExpr(`"id" DESC`).Limit(1)
	if outcome != nil && outcome.RunID != 0 {
		q = q.Where(`"id" = ?`, outcome.RunID)
	}
	if err := q.Scan(t.Context()); err != nil {
		t.Fatal(err)
	}
	return run
}

func TestTheRunAfterAnUploadNamesTheUpload(t *testing.T) {
	eachRun(t, func(t *testing.T, f *runFixture) {
		run := f.scanOnce(t, &stub{})
		if run.ScanID == nil || *run.ScanID != f.held(t) || !run.UploadRecorded {
			t.Errorf("the run after an upload names %v (recorded %v), want upload %d",
				run.ScanID, run.UploadRecorded, f.held(t))
		}
	})
}

func TestARescanNamesNoUpload(t *testing.T) {
	eachRun(t, func(t *testing.T, f *runFixture) {
		f.scanOnce(t, &stub{})
		again := f.scanOnce(t, &stub{})
		if again.ScanID != nil || !again.UploadRecorded {
			t.Errorf("a rescan names upload %v (recorded %v), want none, recorded", again.ScanID, again.UploadRecorded)
		}
	})
}

func TestTheRunAfterAFailedRunNamesTheUploadAgain(t *testing.T) {
	eachRun(t, func(t *testing.T, f *runFixture) {
		f.scanOnce(t, &stub{fail: errors.New("database is corrupt")})
		run := f.scanOnce(t, &stub{})
		if run.ScanID == nil || *run.ScanID != f.held(t) {
			t.Errorf("the run after a failed one names %v, want upload %d", run.ScanID, f.held(t))
		}
	})
}

func TestAFailedUploadIsNeverNamed(t *testing.T) {
	eachRun(t, func(t *testing.T, f *runFixture) {
		uploads := ingest.NewStore(f.db.DB)
		if err := uploads.MarkFailed(t.Context(), f.held(t), errors.New("broke")); err != nil {
			t.Fatal(err)
		}
		run := f.scanOnce(t, &stub{})
		if run.ScanID != nil {
			t.Errorf("a run over a failed upload names upload %d", *run.ScanID)
		}
	})
}

func TestAnUploadFailingAfterARunReadItLeavesTheRunNamingNone(t *testing.T) {
	eachRun(t, func(t *testing.T, f *runFixture) {
		run := f.scanOnce(t, &stub{})
		if err := ingest.NewStore(f.db.DB).MarkFailed(t.Context(), f.held(t), errors.New("broke")); err != nil {
			t.Fatal(err)
		}
		var after finding.Run
		if err := f.db.DB.NewSelect().Model(&after).Where(`"id" = ?`, run.ID).Scan(t.Context()); err != nil {
			t.Fatal(err)
		}
		if after.ScanID != nil || after.UploadRecorded {
			t.Errorf("a run whose upload failed names %v (recorded %v), want none, unrecorded",
				after.ScanID, after.UploadRecorded)
		}
	})
}

// A run stored before runs named their upload, started after the upload
// arrived, may have read it, so the next run names none.
func TestARunAfterAnUnrecordedReadOfTheUploadNamesNone(t *testing.T) {
	eachRun(t, func(t *testing.T, f *runFixture) {
		if _, err := f.db.DB.NewRaw(`INSERT INTO "scan_run" ("build_id", "scanner", "ran_here", "started_at", "sources_recorded", "upload_recorded")
			SELECT ?, 'stub', ?, "received_at", ?, ? FROM "scan" WHERE "id" = ?`,
			f.build, true, true, false, f.held(t)).Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
		run := f.scanOnce(t, &stub{})
		if run.ScanID != nil {
			t.Errorf("a run after an unrecorded one that may have read the upload names upload %d", *run.ScanID)
		}
	})
}
