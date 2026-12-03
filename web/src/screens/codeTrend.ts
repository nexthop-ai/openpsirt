// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { analyticsReportAt } from "../app/routes";
import type { TrendStep } from "../ui/Charts";
import { MOST_DAYS, windowStart } from "./analytics/Window";

// The address of the Code findings over time page under the catalog.
const CODE_TREND = "code-findings-over-time";

// The page with a narrowing carried, as the queue and a component name one.
// A branch and a variant named here stand over the picker's, an empty one
// meaning every one; one left out leaves the picker's.
export function codeTrendAt(query: Record<string, string | undefined> = {}): string {
  return analyticsReportAt(CODE_TREND, query);
}

// What a trend of code findings is split by, as the query catalog names each.
export type TrendSplit = "tier" | "series" | "method";

// The tiers of a rule's weaknesses, highest first, as the queue orders them.
// eslint-disable-next-line no-restricted-syntax -- Keyed on the server's tier names.
export const TIERS: Record<string, string> = {
  "memory-safety": "Memory safety",
  input: "Input reaching where it shouldn't",
  resource: "Resource or error unhandled",
  other: "Everything else",
};

// The periods a code finding trend is asked over, as a chart definition
// takes them.
export function codeWindow(unit: TrendStep, last: number | undefined) {
  return { unit, ...(last ? { last } : { since: windowStart(MOST_DAYS - 1) }) };
}

// The tiers counts are split by, highest first, then any tier they count that
// has no name here, under its own word, so a tier the server adds is drawn.
export function tiersIn(counts: (Record<string, number> | null | undefined)[]): string[] {
  const unnamed = new Set<string>();
  for (const each of counts) {
    for (const tier of Object.keys(each ?? {})) {
      if (!Object.hasOwn(TIERS, tier)) unnamed.add(tier);
    }
  }
  return [...Object.keys(TIERS), ...[...unnamed].sort()];
}
