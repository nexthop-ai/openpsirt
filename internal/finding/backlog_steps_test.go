// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"context"
	"fmt"
	"maps"
	"slices"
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

	burned, err := store.Burndown(ctx, who, scope, since, "", within, true)
	if err != nil {
		return nil, err
	}
	if _, err := reconciled(burned); err != nil {
		return nil, err
	}
	out := make([]finding.Point, 0, len(burned.Points))
	for _, p := range burned.Points {
		if err := splitByBand(p); err != nil {
			return nil, err
		}
		open := maps.Clone(p.BySeverity)
		if open == nil {
			open = map[string]int{}
		}
		answered := 0
		for band, n := range p.AnsweredBySeverity {
			open[band] += n
			answered += n
		}
		split := func(move string) map[string]int {
			if p.Moved[move] == nil {
				return map[string]int{}
			}
			return maps.Clone(p.Moved[move])
		}
		out = append(out, finding.Point{
			At: p.At, Open: p.Left + answered, New: p.New, Corrected: p.Fixed, Returned: p.Returned,
			Restored: p.Restored, Baseline: p.Baseline, FirstScans: p.FirstScans, BySeverity: open,
			NewBySeverity: split(finding.MovedNew), CorrectedBySeverity: split(finding.MovedFixed),
			ReturnedBySeverity: split(finding.MovedReturned),
		})
	}
	return out, nil
}

// splitByBand is whether a point's split of its moves by band holds every
// move it counts, each under a band, as the moves table reads it.
func splitByBand(p finding.BurnPoint) error {
	for move, n := range map[string]int{
		finding.MovedNew: p.New, finding.MovedReturned: p.Returned, finding.MovedFixed: p.Fixed,
		finding.MovedDismissed: p.Dismissed, finding.MovedRestored: p.Restored, finding.MovedBaseline: p.Baseline,
		finding.MovedDeparted: p.Departed,
	} {
		split := 0
		for band, m := range p.Moved[move] {
			if !slices.Contains(finding.Bands(), band) {
				return fmt.Errorf("%s on %s is split under %q, no band", move, p.At, band)
			}
			split += m
		}
		if split != n {
			return fmt.Errorf("%s on %s counts %d and splits %d by band", move, p.At, n, split)
		}
	}
	return nil
}
