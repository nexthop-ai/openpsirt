// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Body } from "../api/client";
import {
  type ChartOption,
  type Paint,
  type Series,
  EDGES,
  barSpan,
  countAxis,
  datesWritten,
  scanMarks,
  dayAxis,
  dayOf,
  flowAxis,
  frame,
  markRules,
  zoom,
} from "./chartbase";
import { type Result, counts, result, values } from "./result";
import { BANDS, BAND_WORDS, COLORS, folded } from "./severities";
import { DAY_MS } from "./when";

// The findings burndown as one chart of three panels on one time axis: what is
// left, with a line per severity, a line for what has no fixed version, and a
// dotted line at the recent pace to that no-fix floor, or to zero with the
// floor off;
// the day's flows beneath on their own scale, new and returned up, fixed and
// dismissed down; and the running totals of added and done since day 0.

type Projection = Body<"ProjectionBody">;
type Chosen = Body<"ChosenBody">;
type Band = (typeof BANDS)[number];

type BurnNotes = {
  // Day 0, as used.
  since: string;
  // Left at the start of day 0, and how much of it had no fix.
  start: number;
  start_no_fix: number;
  projection: Projection;
  // The packages a name or a prefix chose, and whether it chose more.
  chosen: Chosen[];
  more_chosen: boolean;
};

export type Burndown = Result<BurnNotes>;

const FLOWS = ["new", "returned", "fixed", "dismissed"] as const;
const MARKS = ["baseline", "restored", "first_scans"] as const;

// The burndown endpoint's answer as a result: a row a day, its left, left by
// band, flows and marks, with day 0, the start and the projection as notes.
// Severity is folded into the four bands the way the server ranks it.
export function burndownResult(body: Body<"BurndownBody">): Burndown {
  const count = (name: string) => ({ name, type: "count" as const });
  return result(
    [{ name: "day", type: "date" }],
    [count("left"), count("no_fix"), ...BANDS.map(count), ...FLOWS.map(count), ...MARKS.map(count)],
    (body.points ?? []).map((p) => {
      const bands = folded(p.left_by_severity ?? {});
      return [
        p.at,
        p.left,
        p.no_fix,
        ...BANDS.map((band) => bands[band] ?? 0),
        ...FLOWS.map((flow) => p[flow]),
        ...MARKS.map((mark) => p[mark]),
      ];
    }),
    {
      since: body.since,
      start: body.start,
      start_no_fix: body.start_no_fix,
      projection: body.projection,
      chosen: body.chosen ?? [],
      more_chosen: body.more_chosen,
    },
  );
}

// One day of the burndown, read back from its row.
type Day = { at: number; left: number; noFix: number; bands: Record<Band, number> } & Record<
  (typeof FLOWS)[number] | (typeof MARKS)[number],
  number
>;

function daysOf(burndown: Burndown): Day[] {
  const at = values(burndown, "day");
  const left = counts(burndown, "left");
  const noFix = counts(burndown, "no_fix");
  const column = Object.fromEntries(
    [...BANDS, ...FLOWS, ...MARKS].map((name) => [name, counts(burndown, name)]),
  );
  return at.map((day, i) => {
    const of = (name: string) => column[name]?.[i] ?? 0;
    return {
      at: dayOf(String(day)),
      left: left[i] ?? 0,
      noFix: noFix[i] ?? 0,
      bands: Object.fromEntries(BANDS.map((band) => [band, of(band)])) as Record<Band, number>,
      ...(Object.fromEntries([...FLOWS, ...MARKS].map((name) => [name, of(name)])) as Record<
        (typeof FLOWS)[number] | (typeof MARKS)[number],
        number
      >),
    };
  });
}

// Where the dotted line ends: at its target, the no-fix floor or zero, on the
// day it reaches it, or at the chart's right edge where that day is past it, at
// the count it would show there. Nothing where the backlog does not converge
// or what is left is at the target.
export function projectionEnd(
  last: { at: number; left: number } | undefined,
  ahead: Projection,
  horizon: number,
): { at: number; left: number } | null {
  if (!last || !ahead.converging || ahead.per_day <= 0 || last.left <= ahead.target) return null;
  const reached = ahead.reached_on ? dayOf(ahead.reached_on) : Infinity;
  if (reached <= horizon) return { at: reached, left: ahead.target };
  return {
    at: horizon,
    left: Math.max(ahead.target, last.left - ((horizon - last.at) / DAY_MS) * ahead.per_day),
  };
}

// The span every panel shares: from half a bar's gap before day 0 to the
// dotted line's end, or to half a gap past the last day where that is
// further, the dotted line widening the chart by as much again as is drawn at
// most. One span puts a day at one place in all three, and the bars at either
// end stay whole.
function burnSpan(
  days: Day[],
  notes: BurnNotes,
): { left: number; right: number; end: { at: number; left: number } | null } {
  const first = dayOf(notes.since);
  const last = days.at(-1)?.at ?? first;
  const drawn = Math.max(DAY_MS, last - first);
  const end = projectionEnd(days.at(-1), notes.projection, last + drawn);
  const { min, max } = barSpan([first, ...days.map((day) => day.at).filter((at) => at > first)]);
  return { left: min, right: Math.max(max, end?.at ?? max), end };
}

// The projection in words: the day it reaches its target, or that it does
// not. A target above zero is the no-fix floor.
export function paceWords(ahead: Projection, left = 1): string {
  if (left === 0) return "nothing is left";
  if (left <= ahead.target) return "nothing with a fix is left";
  const target =
    ahead.target > 0 ? `only the ${ahead.target.toLocaleString()} with no fix left` : "zero";
  if (ahead.converging) {
    return ahead.reached_on
      ? `${target} by ${ahead.reached_on} at this pace`
      : `more than ten years to ${ahead.target > 0 ? "the no-fix floor" : "zero"} at this pace`;
  }
  const growing = -ahead.per_day;
  if (growing <= 0) return "not converging: added keeps pace with done";
  const about = growing >= 10 ? Math.round(growing) : Math.round(growing * 10) / 10;
  return `not converging: backlog growing about ${about.toLocaleString()} a day`;
}

// The running totals since day 0: added (new and returned) and done (fixed
// and dismissed), from zero. Done above added is a backlog shrinking.
export function running<At>(
  points: { at: At; new: number; returned: number; fixed: number; dismissed: number }[],
): { at: At; added: number; done: number }[] {
  let added = 0,
    done = 0;
  return points.map((p) => {
    added += p.new + p.returned;
    done += p.fixed + p.dismissed;
    return { at: p.at, added, done };
  });
}

// What is left at the end of the last day drawn.
export function leftNow(burndown: Burndown): number {
  return counts(burndown, "left").at(-1) ?? 0;
}

// What the chart shows, for a screen reader, in the words of the sentence
// above it.
export function burnLabel(burndown: Burndown): string {
  const days = daysOf(burndown);
  const { start, since, projection } = burndown.notes;
  const now = leftNow(burndown);
  const noFix = days.at(-1)?.noFix ?? 0;
  const totals = running(days).at(-1) ?? { added: 0, done: 0 };
  return (
    `Left from ${start.toLocaleString()} to ${now.toLocaleString()} over ${days.length} days, ` +
    `${noFix.toLocaleString()} of them with no fix; ` +
    `${paceWords(projection, now)}. Since ${since}: ${totals.added.toLocaleString()} added, ` +
    `${totals.done.toLocaleString()} done`
  );
}

// The panels, top to bottom, in pixels: where each grid starts and how tall
// it is, and where the slider sits.
export const LAYOUT = {
  left: { top: 36, height: 180 },
  flows: { top: 232, height: 70 },
  totals: { top: 352, height: 130 },
  slider: 506,
  height: 540,
} as const;

// The chart's option, from the burndown and the page's token values.
export function burndownOption(burndown: Burndown, paint: Paint, paper = false): ChartOption {
  const days = daysOf(burndown);
  const { left, right, end } = burnSpan(days, burndown.notes);
  const last = days.at(-1);
  const totals = running(days);
  const marks = new Map(days.map((day) => [day.at, scanMarks(day)]));
  // The days drawn, and the day the dotted line reaches its target where it
  // does so inside the chart.
  const reachedOn = burndown.notes.projection.reached_on;
  const dates = datesWritten(
    days.map((day) => day.at),
    end && reachedOn && dayOf(reachedOn) === end.at ? [end.at] : [],
  );
  const line = (color: string, width: number) => ({
    type: "line" as const,
    showSymbol: days.length === 1,
    symbolSize: 5,
    color: paint(color),
    lineStyle: { width, color: paint(color) },
  });
  const tipLabel = (color: string, words: string) => ({
    show: true,
    color: paint(color),
    fontWeight: 600 as const,
    fontSize: 11,
    formatter: (said: { value?: unknown }) =>
      `${(Array.isArray(said.value) ? Number(said.value[1]) : 0).toLocaleString()} ${words}`,
  });

  // The dotted line, a point a day, so hover reads it on any day it crosses.
  const ahead: [number, number][] = [];
  if (last && end) {
    const perDay = (last.left - end.left) / Math.max(1, (end.at - last.at) / DAY_MS);
    for (let at = last.at; at <= end.at; at += DAY_MS) {
      ahead.push([at, Math.max(end.left, last.left - ((at - last.at) / DAY_MS) * perDay)]);
    }
  }

  const present = BANDS.filter((band) => days.some((day) => day.bands[band] > 0));
  // One scale for both sides of the zero rule, so a day's in and out compare.
  const most = Math.max(
    1,
    ...days.map((day) => day.new + day.returned),
    ...days.map((day) => day.fixed + day.dismissed),
  );

  const series: Series[] = [
    {
      ...line("var(--accent)", 2),
      name: "Left",
      xAxisIndex: 0,
      yAxisIndex: 0,
      z: 3,
      data: days.map((day) => [day.at, day.left]),
      endLabel: { ...tipLabel("var(--accent)", "left"), align: "right", offset: [-6, -14] },
    },
    ...present.map((band): Series => ({
      ...line(COLORS[band], 1.25),
      name: BAND_WORDS[band],
      xAxisIndex: 0,
      yAxisIndex: 0,
      data: days.map((day) => [day.at, day.bands[band]]),
    })),
    ...(days.some((day) => day.noFix > 0)
      ? [
          {
            ...line("var(--muted)", 1.5),
            name: "No fix",
            xAxisIndex: 0,
            yAxisIndex: 0,
            lineStyle: { width: 1.5, type: "dashed" as const, color: paint("var(--muted)") },
            data: days.map((day) => [day.at, day.noFix]),
            endLabel: { ...tipLabel("var(--muted)", "no fix"), align: "right", offset: [-6, 12] },
          } satisfies Series,
        ]
      : []),
    {
      ...line("var(--accent)", 1.5),
      name: "At this pace",
      xAxisIndex: 0,
      yAxisIndex: 0,
      showSymbol: false,
      lineStyle: { width: 1.5, type: "dotted", color: paint("var(--accent)") },
      data: ahead,
    },
    markRules(
      "First scan or gap",
      0,
      days.filter((day) => scanMarks(day).length > 0).map((day) => day.at),
      paint,
    ),
    ...(
      [
        ["New", "new", "var(--sev-high)", 1],
        ["Returned", "returned", "var(--sev-critical)", 1],
        ["Fixed", "fixed", "var(--ok)", -1],
        ["Dismissed", "dismissed", "var(--wait)", -1],
      ] as const
    ).map(([name, flow, color, side]): Series => ({
      type: "bar",
      name,
      xAxisIndex: 1,
      yAxisIndex: 1,
      stack: side > 0 ? "in" : "out",
      // What arrived and what left share the day's place, one above the zero
      // rule and one below, rather than standing side by side.
      barGap: "-100%",
      barMaxWidth: 10,
      color: paint(color),
      data: days.map((day) => [day.at, side * day[flow]]),
    })),
    {
      ...line("var(--sev-high)", 2),
      name: "Added",
      xAxisIndex: 2,
      yAxisIndex: 2,
      data: totals.map((row) => [row.at, row.added]),
      endLabel: tipLabel("var(--sev-high)", "added"),
      labelLayout: { moveOverlap: "shiftY" },
    },
    {
      ...line("var(--ok)", 2),
      name: "Done",
      xAxisIndex: 2,
      yAxisIndex: 2,
      data: totals.map((row) => [row.at, row.done]),
      endLabel: tipLabel("var(--ok)", "done"),
      labelLayout: { moveOverlap: "shiftY" },
    },
  ];

  const grid = (at: { top: number; height: number }) => ({
    top: at.top,
    height: at.height,
    ...EDGES,
    outerBoundsMode: "none" as const,
  });

  return {
    ...frame(paint, LAYOUT.left.top, paper, (day) => marks.get(Number(day)) ?? []),
    title: {
      text: "Added and done since day 0",
      top: LAYOUT.totals.top - 26,
      left: 0,
      textStyle: { fontSize: 12, fontWeight: 600, color: paint("var(--ink)") },
    },
    grid: [grid(LAYOUT.left), grid(LAYOUT.flows), grid(LAYOUT.totals)],
    xAxis: [
      dayAxis(0, left, right, [], paint),
      dayAxis(1, left, right, dates, paint),
      dayAxis(2, left, right, dates, paint),
    ],
    yAxis: [
      // From zero: a burndown is read for how far it is from zero.
      countAxis(0, paint),
      flowAxis(1, most, paint),
      countAxis(2, paint),
    ],
    axisPointer: { link: [{ xAxisIndex: "all" }] },
    dataZoom: zoom([0, 1, 2], LAYOUT.slider, paint, paper),
    series,
  };
}
