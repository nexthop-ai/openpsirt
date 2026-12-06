// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

import (
	"context"

	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/uptrace/bun"
)

// scanRunV0170 is v0.17.0's declaration of the scan run table.
//
// The baseline's, with the upload the run was the first to read, and whether
// the run recorded that. The index serves the question asked as each run
// starts, whether a run already named the upload it is reading, and the check
// of the reference as a failed upload is removed.
func scanRunV0170(t *columnTypes) []string {
	made, indexes, err := pick(issueBaseline(t), "scan_run")
	if err != nil {
		panic(err)
	}
	made = withColumn(made, `"sources_recorded" `+t.boolean+` DEFAULT FALSE NOT NULL,`,
		`-- The upload this run was the first run of its build to read. Null
			-- on a run that read an upload an earlier run read, a rescan, on
			-- a check of a replaced inventory, and where it is not known.
			"scan_id"          `+t.refNull+` NULL,
			-- Whether the run recorded which upload it read. False on a run
			-- stored before the column existed, whose null says nothing. A
			-- default rather than a fill: what such a run read is not known.
			"upload_recorded"  `+t.boolean+` DEFAULT FALSE NOT NULL,`)
	made = withColumn(made, `CONSTRAINT "scan_run_checked_scan_fk" FOREIGN KEY ("checked_scan_id") REFERENCES "scan"("id")`,
		`,
			CONSTRAINT "scan_run_scan_fk" FOREIGN KEY ("scan_id") REFERENCES "scan"("id")`)
	return append(append([]string{made}, indexes...),
		`CREATE INDEX "scan_run_scan_idx" ON "scan_run" ("scan_id")`)
}

// scanRunUploadV0170 adds the upload a run read, whether it recorded it, and
// the index the start of a run asks through. No run before v0.17.0 names an
// upload: nothing held says which one it read.
func scanRunUploadV0170(ctx context.Context, tx bun.Tx) error {
	u, err := upgraderIn(ctx, tx)
	if err != nil {
		return err
	}
	present, err := u.hasColumn("scan_run", "scan_id")
	if err != nil {
		return err
	}
	if !present {
		if u.engine == database.SQLite {
			// SQLite adds no constraint to a table that stands, and takes a
			// reference written beside the column.
			if err := u.run([]string{
				`ALTER TABLE "scan_run" ADD COLUMN "scan_id" ` + u.t.refNull +
					` NULL CONSTRAINT "scan_run_scan_fk" REFERENCES "scan"("id")`,
			}); err != nil {
				return err
			}
		} else {
			if err := u.change(scanRunV0170(u.t), change{table: "scan_run", add: []added{{column: "scan_id"}}}); err != nil {
				return err
			}
		}
	}
	recorded, err := u.hasColumn("scan_run", "upload_recorded")
	if err != nil {
		return err
	}
	if !recorded {
		if err := u.change(scanRunV0170(u.t), change{table: "scan_run",
			add: []added{{column: "upload_recorded"}}}); err != nil {
			return err
		}
	}
	// Made only where missing: MySQL and MariaDB refuse to drop an index a
	// foreign key leans on, so an upgrade run again cannot replace it.
	indexed, err := u.hasIndex("scan_run", "scan_run_scan_idx")
	if err != nil {
		return err
	}
	if !indexed {
		if err := u.index(scanRunV0170(u.t), "scan_run", "scan_run_scan_idx"); err != nil {
			return err
		}
	}
	if u.engine == database.SQLite {
		return nil
	}
	held, err := u.hasConstraint("scan_run", "scan_run_scan_fk")
	if err != nil || held {
		return err
	}
	return u.run([]string{`ALTER TABLE "scan_run" ADD CONSTRAINT "scan_run_scan_fk" ` +
		`FOREIGN KEY ("scan_id") REFERENCES "scan"("id")`})
}
