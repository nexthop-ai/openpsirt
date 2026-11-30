// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Body } from "../api/client";
import {
  type ChartOption,
  type Paint,
  type Series,
  EDGES,
  countAxis,
  datesWritten,
  dayAxis,
  dayOf,
  frame,
  zoom,
} from "./chartbase";
import { type Result, counts, result, values } from "./result";
import { BANDS, COLORS, folded } from "./severities";
import { DAY_MS } from "./when";

// The findings burndown as one chart of three panels on one time axis: what is
// left, with a line per severity and a dotted line to zero at the recent pace;
// the day's flows beneath on their own scale, new and returned up, fixed and
// dismissed down; and the running totals of added and done since day 0.

export type BurnPoint = Body<"BurnPointBody">;
export type Projection = Body<"ProjectionBody">;
type Chosen = Body<"ChosenBody">;
type Band = (typeof BANDS)[number];

type BurnNotes = {
  // Day 0, as used.
  since: string;
  // Left at the start of day 0.
  start: number;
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
    [count("left"), ...BANDS.map(count), ...FLOWS.map(count), ...MARKS.map(count)],
    (body.points ?? []).map((p) => {
      const bands = folded(p.left_by_severity ?? {});
      return [
        p.at,
        p.left,
        ...BANDS.map((band) => bands[band] ?? 0),
        ...FLOWS.map((flow) => p[flow]),
        ...MARKS.map((mark) => p[mark]),
      ];
    }),
    {
      since: body.since,
      start: body.start,
      projection: body.projection,
      chosen: body.chosen ?? [],
      more_chosen: body.more_chosen,
    },
  );
}

// One day of the burndown, read back from its row.
type Day = { at: number; left: number; bands: Record<Band, number> } & Record<
  (typeof FLOWS)[number] | (typeof MARKS)[number],
  number
>;

function daysOf(burndown: Burndown): Day[] {
  const at = values(burndown, "day");
  const left = counts(burndown, "left");
  const column = Object.fromEntries(
    [...BANDS, ...FLOWS, ...MARKS].map((name) => [name, counts(burndown, name)]),
  );
  return at.map((day, i) => {
    const of = (name: string) => column[name]?.[i] ?? 0;
    return {
      at: dayOf(String(day)),
      left: left[i] ?? 0,
      bands: Object.fromEntries(BANDS.map((band) => [band, of(band)])) as Record<Band, number>,
      ...(Object.fromEntries([...FLOWS, ...MARKS].map((name) => [name, of(name)])) as Record<
        (typeof FLOWS)[number] | (typeof MARKS)[number],
        number
      >),
    };
  });
}

// Where the dotted line ends: at zero on the day it reaches it, or at the
// chart's right edge where that day is past it, at the count it would show
// there. Nothing where the backlog does not converge or nothing is left.
export function projectionEnd(
  last: { at: number; left: number } | undefined,
  ahead: Projection,
  horizon: number,
): { at: number; left: number } | null {
  if (!last || !ahead.converging || ahead.per_day <= 0 || last.left === 0) return null;
  const zero = ahead.zero_on ? dayOf(ahead.zero_on) : Infinity;
  if (zero <= horizon) return { at: zero, left: 0 };
  return {
    at: horizon,
    left: Math.max(0, last.left - ((horizon - last.at) / DAY_MS) * ahead.per_day),
  };
}

// The days every panel spans: from day 0 to the dotted line's end, or to the
// last day where there is none, the dotted line widening the chart by as much
// again as is drawn at most. One span puts a day at one place in all three.
function burnSpan(
  days: Day[],
  notes: BurnNotes,
): { first: number; right: number; end: { at: number; left: number } | null } {
  const first = dayOf(notes.since);
  const last = days.at(-1)?.at ?? first;
  const drawn = Math.max(DAY_MS, last - first);
  const end = projectionEnd(days.at(-1), notes.projection, last + drawn);
  return { first, right: end ? Math.max(last, end.at) : last, end };
}

// The projection in words: the day it reaches zero, or that it does not.
export function paceWords(ahead: Projection, left = 1): string {
  if (left === 0) return "nothing is left";
  if (ahead.converging) {
    return ahead.zero_on
      ? `zero by ${ahead.zero_on} at this pace`
      : "more than ten years to zero at this pace";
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
  const totals = running(days).at(-1) ?? { added: 0, done: 0 };
  return (
    `Left from ${start.toLocaleString()} to ${now.toLocaleString()} over ${days.length} days; ` +
    `${paceWords(projection, now)}. Since ${since}: ${totals.added.toLocaleString()} added, ` +
    `${totals.done.toLocaleString()} done`
  );
}

// What a mark says of one day: a first scan's baseline, and what came back
// after an upload lost most of a build. Neither is a move.
function markWords(day: Day): string[] {
  const words: string[] = [];
  if (day.first_scans > 0 || day.baseline > 0) {
    words.push(`First scan: ${day.baseline.toLocaleString()}`);
  }
  if (day.restored > 0) words.push(`Returned after a gap: ${day.restored.toLocaleString()}`);
  return words;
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

const BAND_WORDS: Record<Band, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

// The chart's option, from the burndown and the page's token values.
export function burndownOption(burndown: Burndown, paint: Paint): ChartOption {
  const days = daysOf(burndown);
  const { first, right, end } = burnSpan(days, burndown.notes);
  const last = days.at(-1);
  const totals = running(days);
  const marks = new Map(days.map((day) => [day.at, markWords(day)]));
  // The days drawn, and the day the dotted line reaches zero where it does so
  // inside the chart.
  const dates = datesWritten(
    days.map((day) => day.at),
    end && burndown.notes.projection.zero_on && dayOf(burndown.notes.projection.zero_on) === end.at
      ? [end.at]
      : [],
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
      ahead.push([at, Math.max(0, last.left - ((at - last.at) / DAY_MS) * perDay)]);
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
    {
      ...line("var(--accent)", 1.5),
      name: "At this pace",
      xAxisIndex: 0,
      yAxisIndex: 0,
      showSymbol: false,
      lineStyle: { width: 1.5, type: "dotted", color: paint("var(--accent)") },
      data: ahead,
    },
    {
      ...line("var(--faint)", 1),
      name: "First scan or gap",
      xAxisIndex: 0,
      yAxisIndex: 0,
      data: [],
      markLine: {
        silent: true,
        symbol: "none",
        label: { show: false },
        lineStyle: { type: "dashed", width: 1, color: paint("var(--faint)") },
        data: days.filter((day) => markWords(day).length > 0).map((day) => ({ xAxis: day.at })),
      },
    },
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
    ...frame(paint, LAYOUT.left.top, (day) => marks.get(day) ?? []),
    title: {
      text: "Added and done since day 0",
      top: LAYOUT.totals.top - 26,
      left: 0,
      textStyle: { fontSize: 12, fontWeight: 600, color: paint("var(--ink)") },
    },
    grid: [grid(LAYOUT.left), grid(LAYOUT.flows), grid(LAYOUT.totals)],
    xAxis: [
      dayAxis(0, first, right, [], paint),
      dayAxis(1, first, right, dates, paint),
      dayAxis(2, first, right, dates, paint),
    ],
    yAxis: [
      // From zero: a burndown is read for how far it is from zero.
      countAxis(0, paint),
      {
        ...countAxis(1, paint),
        min: -most,
        max: most,
        interval: most,
        axisLabel: {
          color: paint("var(--faint)"),
          fontFamily: paint("var(--mono)"),
          fontSize: 9.5,
          formatter: (value: number | string) => Math.abs(Number(value)).toLocaleString(),
        },
        // The rule at zero is the stronger of the three.
        splitLine: {
          lineStyle: {
            color: [paint("var(--line)"), paint("var(--line-strong)"), paint("var(--line)")],
          },
        },
      },
      countAxis(2, paint),
    ],
    axisPointer: { link: [{ xAxisIndex: "all" }] },
    dataZoom: zoom([0, 1, 2], LAYOUT.slider, paint),
    series,
  };
}
