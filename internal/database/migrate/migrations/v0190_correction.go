// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

import (
	"context"

	"github.com/uptrace/bun"
)

// sourceCorrectionV0190 is v0.19.0's declaration of the standing corrections,
// and the index they are read by.
//
// The baseline's, with what each answers by.
func sourceCorrectionV0190(t *columnTypes) []string {
	made, indexes, err := pick(sourceCorrectionBaseline(t), "source_correction")
	if err != nil {
		panic(err)
	}
	made = withColumn(made, `"source_paths" `+t.text+` NOT NULL,`,
		`-- What it answers by, as its decision's kind: the files an
			-- issue's record lists (source), or another name of the
			-- component's product (name). One by name holds that name, a
			-- CPE's vendor and product, as its source, and no paths. A
			-- default rather than a fill, so adding it is one statement:
			-- every correction before the column existed is by source
			-- paths.
			"kind"         `+t.kind+` DEFAULT 'source' NOT NULL,`)
	return append([]string{made}, indexes...)
}

// correctionKindV0190 says what each standing correction answers by. Every one
// before v0.19.0 is by source paths.
func correctionKindV0190(ctx context.Context, tx bun.Tx) error {
	u, err := upgraderIn(ctx, tx)
	if err != nil {
		return err
	}
	present, err := u.hasColumn("source_correction", "kind")
	if err != nil || present {
		return err
	}
	return u.change(sourceCorrectionV0190(u.t), change{table: "source_correction", add: []added{{column: "kind"}}})
}
