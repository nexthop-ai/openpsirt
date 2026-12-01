// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"context"
	"maps"
	"time"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/finding"
)

// backlogSteps is a selection's burndown from the day a moment falls in
// through today, read as the trend charts read the backlog and moves tables:
// one point a day, open being what is left beside what a dismissal answers,
// and the flows the burndown's moves, a fix counted as corrected.
func backlogSteps(ctx context.Context, store *finding.Store, who access.Subject, scope finding.Scope,
	since time.Time, within finding.Within) ([]finding.Point, error) {

	burned, err := store.Burndown(ctx, who, scope, since, "", within, false)
	if err != nil {
		return nil, err
	}
	out := make([]finding.Point, 0, len(burned.Points))
	for _, p := range burned.Points {
		open := maps.Clone(p.BySeverity)
		if open == nil {
			open = map[string]int{}
		}
		for band, n := range p.AnsweredBySeverity {
			open[band] += n
		}
		split := func(move string) map[string]int {
			if p.Moved[move] == nil {
				return map[string]int{}
			}
			return maps.Clone(p.Moved[move])
		}
		out = append(out, finding.Point{
			At: p.At, Open: p.Left + p.Answered, New: p.New, Corrected: p.Fixed, Returned: p.Returned,
			Restored: p.Restored, Baseline: p.Baseline, FirstScans: p.FirstScans, BySeverity: open,
			NewBySeverity: split(finding.MovedNew), CorrectedBySeverity: split(finding.MovedFixed),
			ReturnedBySeverity: split(finding.MovedReturned),
		})
	}
	return out, nil
}
