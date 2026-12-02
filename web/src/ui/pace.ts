// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import {
  type ChartOption,
  type Paint,
  type Series,
  EDGES,
  AS_DATED,
  barSpan,
  monthsPlaced,
  countAxis,
  datesClear,
  datesWritten,
  dayAxis,
  dayOf,
  encoded,
  flowAxis,
  frame,
  markRules,
  roundTicks,
  scanMarks,
  tickWords,
  zoom,
} from "./chartbase";
import { type Result, counts, result, values } from "./result";
import { type Step, began, outran } from "./trend";

// The trend of what is open as one chart of two panels on one time axis: open
// as an area above, with its latest count named at its end; beneath it, on a
// scale of their own, new and returned stacked above a zero line and corrected
// below it. Separately they are numbers; together they say whether a team is
// keeping pace.
//
// Two panels: open runs to thousands and a step's flows to tens, so on one
// scale the flows flatten into the baseline. A first scan and a return after a
// gap are dashed marks whose counts hover reads, never bars, so the inventory
// arriving neither sets the bars' scale nor reads as work.

// One step as a screen hands it over: a day, and on the axis by build date a
// day placed to scale in time.
export type PacePoint = Step & { at?: string };

// The words a pace chart is drawn with: its line's name at the endpoint and in
// the legend, what the whole chart shows for a screen reader, what the bars
// count, and what its marks are.
export type PaceWords = {
  line: string;
  what: string;
  fresh: string;
  back: string;
  done: string;
  mark: string;
  // What a mark is, said on hover over its legend entry.
  markSaid?: string;
};

export const ISSUE_WORDS: PaceWords = {
  line: "open issues",
  what: "Open issues",
  fresh: "new",
  back: "returned",
  done: "corrected",
  mark: "First scan or gap",
};

// A mark on a step: what changed in it, said on hover. A step carrying one is
// drawn with a dashed rule through the upper panel, so a jump a first scan or
// an analyzer upgrade made does not read as new work or a clean-up.
export type PaceMark = { step: number; said: string };

type PaceNotes = { marks: PaceMark[] };

type PaceResult = Result<PaceNotes>;

const MEASURES = [
  "open",
  "new",
  "returned",
  "corrected",
  "baseline",
  "first_scans",
  "restored",
] as const;

// The marks a chart draws over the steps it draws: those given, moved to the
// steps that remain once the leading empty ones are dropped, one at each first
// scan saying what it brought, and one where a sharply shrunk inventory came
// back. Two on one step are one mark of several lines.
export function paceMarks(points: Step[], marks: PaceMark[], from: number): PaceMark[] {
  const said = new Map<number, string[]>();
  const add = (step: number, line: string) => said.set(step, [...(said.get(step) ?? []), line]);
  for (const mark of marks) if (mark.step >= from) add(mark.step - from, mark.said);
  points.slice(from).forEach((p, i) => {
    for (const line of scanMarks(p)) add(i, line);
  });
  return [...said.entries()]
    .sort(([a], [b]) => a - b)
    .map(([step, lines]) => ({ step, said: lines.join("\n") }));
}

// A screen's steps as a result: a row a step from the first holding anything,
// so the open line's scale starts where scanning began, with the marks given,
// moved to the steps kept, as a note.
export function paceResult(points: PacePoint[], marks: PaceMark[] = []): PaceResult {
  const from = began(points);
  return result(
    [{ name: "day", type: "date" }],
    MEASURES.map((name) => ({ name, type: "count" as const })),
    points.slice(from).map((p) => [p.at ?? "", ...MEASURES.map((name) => p[name] ?? 0)]),
    { marks: paceMarks(points, marks, from) },
  );
}

// The steps of a result, read back as the trend's own shape.
function stepsOf(pace: PaceResult): (Step & { at: number })[] {
  const at = values(pace, "day");
  const column = Object.fromEntries(MEASURES.map((name) => [name, counts(pace, name)]));
  return at.map((day, i) => ({
    at: dayOf(String(day)),
    ...Object.fromEntries(MEASURES.map((name) => [name, column[name]?.[i] ?? 0])),
  }));
}

// What the chart shows, for a screen reader: open from where scanning began,
// how often arrivals outran corrections, what first scans brought, and what
// came back after a gap.
export function paceLabel(pace: PaceResult, words: PaceWords, unit: string): string {
  const steps = stepsOf(pace);
  const first = steps[0]?.open ?? 0;
  const last = steps.at(-1)?.open ?? 0;
  const ahead = steps.filter(outran).length;
  const baseline = steps.reduce((sum, p) => sum + (p.baseline ?? 0), 0);
  const scans = baseline > 0 ? `; first scans brought ${baseline.toLocaleString()}` : "";
  const restored = steps.reduce((sum, p) => sum + (p.restored ?? 0), 0);
  const gaps = restored > 0 ? `; ${restored.toLocaleString()} returned after a gap` : "";
  return `${words.what} from ${first.toLocaleString()} to ${last.toLocaleString()} over ${steps.length} ${unit}, with ${words.fresh} and ${words.back} outrunning ${words.done} in ${ahead} of them${scans}${gaps}`;
}

// The panels, top to bottom, in pixels, and where the slider sits.
export const PACE = {
  open: { top: 30, height: 100 },
  flows: { top: 146, height: 56 },
  slider: 230,
  height: 262,
} as const;

const capitalized = (words: string) => words.charAt(0).toUpperCase() + words.slice(1);

// The chart's option, from the result, its words, whether its days sit to
// scale in time as build dates do or are calendar steps, the page's token
// values, whether it is drawn for paper, and whether its steps are calendar
// months.
export function paceOption(
  pace: PaceResult,
  words: PaceWords,
  timed: boolean,
  paint: Paint,
  paper = false,
  months = false,
): ChartOption {
  const dated = stepsOf(pace);
  const { at, placing } = months
    ? monthsPlaced(dated.map((step) => step.at))
    : { at: (day: number) => day, placing: AS_DATED };
  const steps = dated.map((step) => ({ ...step, at: at(step.at) }));
  const days = steps.map((step) => step.at);
  const { min, max } = barSpan(days);
  const dates = timed ? datesClear(days, min, max) : datesWritten(days);
  const marks = new Map(
    pace.notes.marks.map((mark) => [days[mark.step] ?? 0, mark.said.split("\n")]),
  );

  // The upper panel's scale is fitted to what open spans, so a flat backlog
  // reads as flat rather than as a line pinned to the floor.
  const opens = steps.map((step) => step.open ?? 0);
  const hiOpen = Math.max(1, ...opens);
  const loOpen = Math.min(...opens);
  const pad = Math.max(1, (hiOpen - loOpen) * 0.15);
  const lo = Math.max(0, loOpen - pad);
  const hi = hiOpen + pad;
  const ticks = roundTicks(lo, hi, 3);
  const said = tickWords(ticks);

  // One scale for both sides of the zero line, so a step's in and out compare.
  const most = Math.max(
    1,
    ...steps.map((step) => (step.new ?? 0) + (step.returned ?? 0)),
    ...steps.map((step) => step.corrected ?? 0),
  );
  const flow = (
    name: string,
    key: "new" | "returned" | "corrected",
    color: string,
    side: 1 | -1,
  ): Series => ({
    type: "bar",
    name: capitalized(name),
    xAxisIndex: 1,
    yAxisIndex: 1,
    stack: side > 0 ? "in" : "out",
    // What arrived and what left share the day's place, one above the zero
    // line and one below, rather than standing side by side.
    barGap: "-100%",
    // A bar's width follows the closest two days, so dates a day apart on a
    // scale of months stay two bars.
    barWidth: "60%",
    barMaxWidth: 16,
    color: paint(color),
    data: steps.map((step) => [step.at, side * (step[key] ?? 0)]),
  });
  const returned = steps.some((step) => (step.returned ?? 0) > 0);

  const series: Series[] = [
    {
      type: "line",
      name: capitalized(words.line),
      xAxisIndex: 0,
      yAxisIndex: 0,
      z: 3,
      showSymbol: steps.length === 1,
      symbolSize: 6,
      color: paint("var(--accent)"),
      lineStyle: { width: 2, color: paint("var(--accent)") },
      areaStyle: { color: paint("var(--accent-soft)"), opacity: 1 },
      data: steps.map((step) => [step.at, step.open ?? 0]),
      endLabel: {
        show: true,
        color: paint("var(--accent)"),
        fontWeight: 600,
        fontSize: 11,
        align: "right",
        offset: [-6, -14],
        formatter: (point: { value?: unknown }) =>
          `${(Array.isArray(point.value) ? Number(point.value[1]) : 0).toLocaleString()} ${words.line}`,
      },
    },
    ...(marks.size > 0 ? [markRules(words.mark, 0, [...marks.keys()], paint)] : []),
    flow(words.fresh, "new", "var(--sev-high)", 1),
    ...(returned ? [flow(words.back, "returned", "var(--sev-critical)", 1)] : []),
    flow(words.done, "corrected", "var(--ok)", -1),
  ];

  const grid = (at: { top: number; height: number }) => ({
    top: at.top,
    height: at.height,
    ...EDGES,
    outerBoundsMode: "none" as const,
  });

  const base = frame(paint, PACE.open.top, paper, (day) => marks.get(Number(day)) ?? [], placing);
  return {
    ...base,
    legend: {
      ...(base.legend as object),
      tooltip: {
        show: words.markSaid !== undefined,
        formatter: (entry: { name?: string }) =>
          encoded(entry.name === words.mark ? (words.markSaid ?? "") : (entry.name ?? "")),
      },
    },
    grid: [grid(PACE.open), grid(PACE.flows)],
    xAxis: [dayAxis(0, min, max, [], paint, placing), dayAxis(1, min, max, dates, paint, placing)],
    yAxis: [
      {
        ...countAxis(0, paint),
        min: lo,
        max: hi,
        // The grid and its labels at round values inside the fitted span.
        axisTick: { show: false, customValues: ticks },
        axisLabel: {
          customValues: ticks,
          color: paint("var(--faint)"),
          fontFamily: paint("var(--mono)"),
          fontSize: 9.5,
          formatter: (value: number | string) =>
            said[ticks.indexOf(Number(value))] ?? Number(value).toLocaleString(),
        },
      },
      flowAxis(1, most, paint),
    ],
    axisPointer: { link: [{ xAxisIndex: "all" }] },
    dataZoom: zoom([0, 1], PACE.slider, paint, paper),
    series,
  };
}
