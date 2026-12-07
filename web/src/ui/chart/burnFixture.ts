// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Answer } from "../../api/chartQuery";
import { BANDS } from "../severities";

// A burndown's days, synthetic: what is left by band and with no fix, and
// each move, with a first scan on the first day and a return after a gap.
type BurnDay = {
  at: string;
  bands: Record<string, number>;
  noFix: number;
  new: number;
  returned: number;
  fixed: number;
  dismissed: number;
  baseline: number;
  gap: number;
};

const day = (i: number) => new Date(Date.UTC(2026, 0, 1 + i)).toISOString().slice(0, 10);

export const BURN_DAYS: BurnDay[] = Array.from({ length: 12 }, (_, i) => ({
  at: day(i),
  bands: { critical: 6 - (i >> 2), high: 30 - i * 2, medium: 50 - i, low: 14 },
  noFix: 20 + (i % 3),
  new: i === 0 ? 0 : 1 + (i % 4),
  returned: i % 5 === 0 ? 2 : 0,
  fixed: i === 0 ? 0 : 3 + (i % 3),
  dismissed: i % 4 === 1 ? 1 : 0,
  baseline: i === 0 ? 100 : 0,
  gap: i === 6 ? 7 : 0,
}));

const left = (d: BurnDay) => BANDS.reduce((sum, band) => sum + (d.bands[band] ?? 0), 0);

type Pace = { perDay: number; converging: boolean; target: "floor" | "zero"; reached?: string };

// Each case of the projection: reached inside the chart, reached past its
// edge, not converging, and toward zero alone.
type Case = "reached" | "past" | "growing" | "zero";
const PACES: Record<Case, Pace> = {
  reached: { perDay: 6, converging: true, target: "floor", reached: "2026-01-21" },
  past: { perDay: 1.5, converging: true, target: "floor", reached: "2026-03-30" },
  growing: { perDay: -2, converging: false, target: "floor" },
  zero: { perDay: 6, converging: true, target: "zero", reached: "2026-02-01" },
};

const DAY_MS = 86_400_000;

// The projected line the server answers: from today, a point a day, to the
// day the target is reached or the chart's edge, as far past today as day 0
// is before it.
function projectedPoints(days: BurnDay[], pace: Pace): { at: string; count: number }[] {
  const last = days.at(-1);
  const first = days[0];
  if (!last || !first || !pace.converging || pace.perDay <= 0) return [];
  const target = pace.target === "floor" ? last.noFix : 0;
  const from = Date.parse(`${last.at}T00:00:00Z`);
  const edge = from + Math.max(DAY_MS, from - Date.parse(`${first.at}T00:00:00Z`));
  const reached = pace.reached ? Date.parse(`${pace.reached}T00:00:00Z`) : Infinity;
  const now = left(last);
  let end = edge;
  let endCount = Math.max(target, now - ((edge - from) / DAY_MS) * pace.perDay);
  if (reached <= edge) {
    end = reached;
    endCount = target;
  }
  const perDay = (now - endCount) / Math.max(1, (end - from) / DAY_MS);
  const out: { at: string; count: number }[] = [];
  for (let at = from; at <= end; at += DAY_MS) {
    out.push({
      at: new Date(at).toISOString().slice(0, 10),
      count: Math.max(endCount, now - ((at - from) / DAY_MS) * perDay),
    });
  }
  return out;
}

function projection(days: BurnDay[], pace: Pace): NonNullable<Answer["projection"]> {
  const last = days.at(-1);
  const floor = pace.target === "floor";
  return {
    measure: "open",
    name: "at_this_pace",
    label: "At this pace",
    start: 130,
    pace: {
      days: days.length,
      from: 160,
      to: 130,
      marks: 0,
      per_day: pace.perDay,
      converging: pace.converging,
    },
    targets: [
      {
        ...(floor ? { measure: "no_fix_yet", start: 20 } : {}),
        count: floor ? (last?.noFix ?? 0) : 0,
        ...(pace.reached ? { reached_on: pace.reached } : {}),
      },
      ...(floor ? [{ count: 0 }] : []),
    ],
    points: projectedPoints(days, pace),
  };
}

const readable = (name: string) => {
  const said = name.replaceAll("_", " ");
  return said.charAt(0).toUpperCase() + said.slice(1);
};

// The answers to the burndown's queries as they name each count: the backlog
// left, by band and with no fix yet, and each move, the marks and the running
// totals' moves.
export function namedBurnAnswers(
  days: BurnDay[],
): Record<string, { backlog: Answer; moves: Answer }> {
  const count = (name: string) => ({ name, kind: "count" as const, label: readable(name) });
  const moves: Answer = {
    columns: [
      { name: "moved_at", kind: "date", label: "Date moved" },
      ...[
        "new",
        "returned",
        "fixed",
        "dismissed",
        "first_scan",
        "returned_after_a_gap",
        "added",
        "done",
      ].map(count),
    ],
    rows: days.map((d) => [
      d.at,
      d.new,
      d.returned,
      d.fixed,
      d.dismissed,
      d.baseline,
      d.gap,
      d.new + d.returned,
      d.fixed + d.dismissed,
    ]),
    truncated: false,
    query: { from: "moves", measures: ["moves"], every: { column: "moved_at", unit: "day" } },
    notes: { day_0: days[0]?.at ?? "" },
  };
  return Object.fromEntries(
    Object.entries(PACES).map(([name, pace]) => [
      name,
      {
        backlog: {
          columns: [
            { name: "as_of", kind: "date", label: "Scan date" },
            count("open"),
            ...BANDS.map(count),
            count("no_fix_yet"),
          ],
          rows: days.map((d) => [d.at, left(d), ...BANDS.map((b) => d.bands[b] ?? 0), d.noFix]),
          truncated: false,
          query: {
            from: "backlog",
            measures: ["issues_at_components"],
            every: { column: "as_of", unit: "day" },
          },
          notes: { day_0: days[0]?.at ?? "" },
          projection: projection(days, pace),
        },
        moves,
      },
    ]),
  );
}
