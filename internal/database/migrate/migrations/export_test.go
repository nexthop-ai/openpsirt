// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package migrations

import (
	"context"
	"log/slog"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/database/migrate"
)

// RunV0170Unrecorded runs the v0.17.0 upgrade and leaves its version
// unrecorded: a process killed after the upgrade committed and before the
// migration library recorded the version.
func RunV0170Unrecorded(ctx context.Context, db *database.DB) error {
	return upV0170(migrate.WithEngine(ctx, db.Server.Engine, slog.New(slog.DiscardHandler)), db.DB.DB)
}

// ShortLockWaits is ctx with a migration's attempts at a lock one second
// long, and the pauses between them a tenth of a second, doubling to a fifth.
func ShortLockWaits(ctx context.Context) context.Context {
	return context.WithValue(ctx, waitsKey{}, lockWaits{attemptSeconds: 1,
		pause: 100 * time.Millisecond, most: 200 * time.Millisecond})
}

// StatementsV0170 is v0.17.0's declaration of each table it changes.
func StatementsV0170(engine database.Engine) map[string][]string {
	return map[string][]string{"scan_run": scanRunV0170(typesFor(engine))}
}

// StatementsV0180 is v0.18.0's declaration of each table it changes.
func StatementsV0180(engine database.Engine) map[string][]string {
	t := typesFor(engine)
	return map[string][]string{"product": productV0180(t), "graph_node": graphNodeV0180(t),
		"finding": findingV0180(t)}
}

// StatementsV0190 is v0.19.0's declaration of each table it changes.
func StatementsV0190(engine database.Engine) map[string][]string {
	t := typesFor(engine)
	return map[string][]string{"finding": findingV0190(t), "source_correction": sourceCorrectionV0190(t),
		"graph_node": graphNodeV0190(t), "component": componentV0190(t)}
}
