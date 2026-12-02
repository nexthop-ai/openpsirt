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
        toward: toNoFix ? [{ measure: "no_fix_yet" }, { count: 0 }] : [{ count: 0 }],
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
