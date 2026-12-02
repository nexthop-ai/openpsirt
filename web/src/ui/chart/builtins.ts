// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { ChartQuery } from "../../api/chartQuery";
import { queryText } from "../queryText";
import { BANDS } from "../severities";
import type { Definition, Display } from "./definition";

// The charts the screens draw, each a definition: its queries, written as
// text so the builder opens exactly them, and how it is displayed.

type Where = ChartQuery["where"];
type Count = Exclude<NonNullable<ChartQuery["measures"]>[number], string>;

// A count of a measure under one condition of its own, by a name.
function countWhere(measure: string, field: string, values: unknown[], as: string): Count {
  return { measure, where: [{ field, values }], as };
}

// The burndown's queries: the backlog nothing dismissed answers, by band and
// with no fix yet, projected at the last fortnight's pace toward the no-fix
// floor and zero, or zero alone; and its moves, those that are no work
// marked rather than counted, and what was added and done.
export function burndownQueries(
  where: Where,
  since: string,
  toNoFix = true,
): { backlog: ChartQuery; moves: ChartQuery } {
  const every = (column: string) => ({ column, unit: "day", ...(since ? { since } : {}) });
  const kept = (field: string, value: unknown, as: string) =>
    countWhere("issues_at_components", field, [value], as);
  const moved = (moves: string[], as: string) => countWhere("moves", "move", moves, as);
  return {
    backlog: {
      from: "backlog",
      measures: [
        { measure: "issues_at_components", as: "open" },
        ...BANDS.map((band) => kept("severity", band, band)),
        kept("fix_released", false, "no_fix_yet"),
      ],
      where: [...(where ?? []), { field: "dismissed", values: [false] }],
      every: every("as_of"),
      project: {
        measure: "open",
        // The line runs to the first target; the other is still answered, so
        // what had no fix at day 0 is said either way.
        toward: toNoFix
          ? [{ measure: "no_fix_yet" }, { count: 0 }]
          : [{ count: 0 }, { measure: "no_fix_yet" }],
        pace: { last: 14, unit: "day" },
        as: "at_this_pace",
      },
    },
    moves: {
      from: "moves",
      measures: [
        moved(["new"], "new"),
        moved(["returned"], "returned"),
        moved(["fixed"], "fixed"),
        moved(["dismissed"], "dismissed"),
        moved(["baseline"], "first_scan"),
        moved(["returned_after_gap"], "returned_after_a_gap"),
        moved(["new", "returned"], "added"),
        moved(["fixed", "dismissed"], "done"),
      ],
      ...(where && where.length > 0 ? { where } : {}),
      every: every("moved_at"),
    },
  };
}

// How the burndown is displayed: what is open in the accent with its count at
// its end, the no-fix floor dashed beneath it, the moves above and below a
// zero line, first scans and returns after a gap marked rather than counted,
// and what was added and done as running totals in a panel of their own.
const BURNDOWN_DISPLAY: Display = {
  title: "Open",
  panels: [{}, {}, { title: "Added and done since day 0" }],
  series: {
    open: { color: "accent", end: true },
    no_fix_yet: { color: "muted", line: "dashed", end: true },
    fixed: { below: true },
    dismissed: { below: true },
    added: { color: "sev-high", running: true, end: true, panel: 2 },
    done: { color: "ok", running: true, end: true, panel: 2 },
  },
  marks: ["first_scan", "returned_after_a_gap"],
};

// The burndown as a chart.
export function burndownChart(where: Where, since: string, toNoFix = true): Definition {
  const { backlog, moves } = burndownQueries(where, since, toNoFix);
  return {
    layers: [
      { q: queryText(backlog), show: "lines" },
      { q: queryText(moves), show: "bars", panel: 1 },
    ],
    display: BURNDOWN_DISPLAY,
  };
}

// The periods a trend is asked over: the last so many of a unit, or every one
// since a day.
type Window = { unit: string; last?: number; since?: string };
const everyOf = (column: string, window: Window) => ({
  column,
  unit: window.unit,
  ...(window.last ? { last: window.last } : window.since ? { since: window.since } : {}),
});

// The moves column a backlog column pairs with.
const MOVED: Record<"as_of" | "built_at", string> = { as_of: "moved_at", built_at: "built_at" };

// The trend of what is open, dismissed issues included, with what moved it
// beneath: new and returned above a zero line and corrected below, first
// scans and returns after a gap marked rather than counted.
function trendQueries(
  where: Where,
  column: "as_of" | "built_at",
  window: Window,
): { backlog: ChartQuery; moves: ChartQuery } {
  const moved = (moves: string[], as: string) => countWhere("moves", "move", moves, as);
  const movedIn = (move: string, band: string, as: string): Count => ({
    measure: "moves",
    where: [
      { field: "move", values: [move] },
      { field: "severity", values: [band] },
    ],
    as,
  });
  // Each count a screen draws from the trend is in these two texts, the
  // bands and each flow by band included, so a screen drawing the trend, the
  // bands and the arrivals asks the server twice. By build date the moves are
  // not counted by band, so the flows by band are by day moved alone.
  const byBand = column === "as_of";
  return {
    backlog: {
      from: "backlog",
      measures: [
        { measure: "issues_at_components", as: "open_issues" },
        ...BANDS.map((band) => countWhere("issues_at_components", "severity", [band], band)),
      ],
      ...(where && where.length > 0 ? { where } : {}),
      every: everyOf(column, window),
    },
    moves: {
      from: "moves",
      measures: [
        moved(["new"], "new"),
        ...(byBand ? BANDS.map((band) => movedIn("new", band, `new_${band}`)) : []),
        moved(["returned"], "returned"),
        moved(["returned_after_gap"], "returned_after_a_gap"),
        moved(["fixed"], "corrected"),
        ...(byBand ? BANDS.map((band) => movedIn("fixed", band, `corrected_${band}`)) : []),
        moved(["baseline"], "first_scan"),
      ],
      ...(where && where.length > 0 ? { where } : {}),
      every: everyOf(MOVED[column], window),
    },
  };
}

// How a trend of what is open is displayed: open as an area fitted to what it
// spans with its count at its end, the moves in a panel of flows beneath it.
// The bands and the flows by band are table only: the severity chart and
// the arrivals table draw them from the same texts.
const BY_BAND = [
  ...BANDS,
  ...BANDS.map((band) => `new_${band}`),
  ...BANDS.map((band) => `corrected_${band}`),
];
const TREND_DISPLAY: Display = {
  title: "Open issues",
  panels: [{ fit: true }],
  series: {
    open_issues: { color: "accent", end: true },
    new: { color: "sev-high" },
    returned: { color: "sev-critical" },
    corrected: { color: "ok", below: true },
    ...Object.fromEntries(BY_BAND.map((key) => [key, { hidden: true }])),
  },
  marks: ["first_scan", "returned_after_a_gap"],
  fromFirst: true,
};

// The trend of what is open as a chart.
export function trendChart(where: Where, column: "as_of" | "built_at", window: Window): Definition {
  const { backlog, moves } = trendQueries(where, column, window);
  return {
    layers: [
      { q: queryText(backlog), show: "area" },
      { q: queryText(moves), show: "bars", panel: 1 },
    ],
    display: TREND_DISPLAY,
  };
}

// What is open by severity over the periods, as a stacked area.
export function severityChart(
  where: Where,
  column: "as_of" | "built_at",
  window: Window,
): Definition {
  const { backlog } = trendQueries(where, column, window);
  return {
    layers: [{ q: queryText(backlog), show: "area" }],
    display: {
      title: "Open issues by severity",
      series: { open_issues: { hidden: true } },
      fromFirst: true,
    },
  };
}

// What arrived in each period and what was corrected, each split by the band
// the issue held, with returns and returns after a gap: one table.
export function arrivalsChart(where: Where, window: Window): Definition {
  const { moves } = trendQueries(where, "as_of", window);
  return {
    layers: [{ q: queryText(moves), show: "table" }],
    display: { title: "Arrivals and departures", fromFirst: true },
  };
}

// The trend of code findings not fixed, with what opened and was fixed
// beneath, analyzer changes marked.
function codeTrendQueries(
  where: Where,
  window: Window,
): { findings: ChartQuery; moves: ChartQuery } {
  const moved = (move: string, as: string) => countWhere("code_moves", "move", [move], as);
  return {
    findings: {
      from: "code_findings",
      measures: [{ measure: "code_findings", as: "not_fixed" }],
      ...(where && where.length > 0 ? { where } : {}),
      every: everyOf("as_of", window),
    },
    moves: {
      from: "code_moves",
      measures: [moved("opened", "new_code_findings"), moved("fixed", "fixed")],
      ...(where && where.length > 0 ? { where } : {}),
      every: everyOf("moved_at", window),
    },
  };
}

const CODE_DISPLAY: Display = {
  title: "Code findings not fixed",
  panels: [{ fit: true }],
  series: {
    not_fixed: { color: "accent", end: true },
    new_code_findings: { color: "sev-high" },
    fixed: { color: "ok", below: true },
  },
  changes: true,
  fromFirst: true,
};

// The trend of code findings as a chart.
export function codeTrendChart(where: Where, window: Window): Definition {
  const { findings, moves } = codeTrendQueries(where, window);
  return {
    layers: [
      { q: queryText(findings), show: "area" },
      { q: queryText(moves), show: "bars", panel: 1 },
    ],
    display: CODE_DISPLAY,
  };
}

// The tiers' colors, highest first.
const TIER_COLORS: Partial<Record<"tier" | "series" | "method", Display["series"]>> = {
  tier: {
    "memory-safety": { color: "sev-critical" },
    input: { color: "sev-high" },
    resource: { color: "sev-medium" },
    other: { color: "sev-low" },
  },
};

// Code findings not fixed, split one way, as a stacked area: tiers highest
// first in the bands' colors.
export function codeSplitChart(
  where: Where,
  window: Window,
  by: "tier" | "series" | "method",
): Definition {
  const findings: ChartQuery = {
    from: "code_findings",
    measures: ["code_findings"],
    by: [by],
    ...(where && where.length > 0 ? { where } : {}),
    every: everyOf("as_of", window),
  };
  const series = TIER_COLORS[by];
  return {
    layers: [{ q: queryText(findings), show: "area" }],
    display: {
      title: `Not fixed by ${by}`,
      ...(series ? { series, order: Object.keys(series) } : {}),
      fromFirst: true,
    },
  };
}

// The code findings trend period by period: not fixed, what opened and was
// fixed, the split, and each period's analyzer changes, as one table.
export function codeDaysChart(
  where: Where,
  window: Window,
  by: "tier" | "series" | "method",
): Definition {
  const { findings, moves } = codeTrendQueries(where, window);
  const split = codeSplitChart(where, window, by);
  return {
    layers: [
      { q: queryText(findings), show: "table" },
      { q: queryText(moves), show: "bars" },
      ...split.layers,
    ],
    display: { ...split.display, title: "Period by period", changes: true, marksColumn: true },
  };
}
// What is open now by severity, as a ring.
export function openNowChart(where: Where): Definition {
  const now: ChartQuery = {
    from: "backlog",
    measures: ["issues_at_components"],
    by: ["severity"],
    ...(where && where.length > 0 ? { where } : {}),
    every: { column: "as_of", unit: "day", last: 1 },
  };
  return { layers: [{ q: queryText(now), show: "ring" }], display: { title: "Open issues now" } };
}

// What each release of a product holds open, the releases named, oldest
// first in release order: in all, or by severity stacked.
export function releasesChart(where: Where, releases: string[], bySeverity: boolean): Definition {
  // One text draws both charts: the total for the bars, each band for the
  // stack, the other table only.
  const asked: ChartQuery = {
    measures: [
      { measure: "issues_at_components", as: "open_issues" },
      ...BANDS.map((band) => countWhere("issues_at_components", "severity", [band], band)),
    ],
    by: ["release"],
    where: [...(where ?? []), { field: "release", values: releases }],
    sort: { by: "release" },
  };
  const hidden = bySeverity ? ["open_issues"] : [...BANDS];
  return {
    layers: [{ q: queryText(asked), show: bySeverity ? "stacked" : "bars" }],
    display: {
      title: bySeverity ? "Open issues by severity" : "Open issues in each release",
      series: Object.fromEntries(hidden.map((key) => [key, { hidden: true }])),
    },
  };
}

// The code findings each release of a product shipped not fixed, oldest
// first in release order: in all as bars, or as a table with each tier and
// each state, a state's count linked to its list.
export function codeReleasesChart(where: Where, table: boolean): Definition {
  const counted = (field: string, value: string, as: string): Count => ({
    measure: "code_findings",
    where: [{ field, values: [value] }],
    as,
  });
  const releases: ChartQuery = table
    ? {
        from: "code_releases",
        measures: [
          { measure: "code_findings", as: "not_fixed" },
          counted("tier", "memory-safety", "memory_safety"),
          counted("tier", "input", "input"),
          counted("tier", "resource", "resource"),
          counted("tier", "other", "other"),
          counted("state", "open", "open"),
          counted("state", "dismissed", "dismissed"),
          counted("state", "not-security", "not_security"),
          counted("state", "no-longer-detected", "no_longer_detected"),
        ],
        by: ["release", "released_on"],
        ...(where && where.length > 0 ? { where } : {}),
        sort: { by: "release" },
      }
    : {
        from: "code_releases",
        measures: [{ measure: "code_findings", as: "code_findings_not_fixed" }],
        by: ["release"],
        ...(where && where.length > 0 ? { where } : {}),
        sort: { by: "release" },
      };
  return {
    layers: [{ q: queryText(releases), show: table ? "table" : "bars" }],
    display: table
      ? { title: "Release by release", links: true }
      : { title: "Not fixed in each release" },
  };
}

// What each build compared holds open, by severity, in build order.
// The most releases a release chart draws: the latest, in the order they
// went out.
export const RELEASES_DRAWN = 12;

// Open findings by release, variant and severity, for the releases named by
// tag, so the answer stays under the groups bound however many tags a
// product has.
export function acrossChart(where: Where, releases: string[]): Definition {
  const open: ChartQuery = {
    measures: [{ measure: "issues_at_components", as: "open_issues" }],
    by: ["release", "variant", "severity"],
    where: [...(where ?? []), { field: "release", values: releases }],
    sort: { by: "release" },
  };
  return {
    layers: [{ q: queryText(open), show: "stacked" }],
    display: { title: "Open findings by release" },
  };
}
