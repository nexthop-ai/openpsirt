// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type {
  BarSeriesOption,
  DataZoomComponentOption,
  EChartsOption,
  LineSeriesOption,
  XAXisComponentOption,
  YAXisComponentOption,
} from "echarts";
import { DAY_MS } from "./when";

// The parts every chart drawn with ECharts shares, as plain data: the frame of
// tooltip, legend, zoom and image export, and the axes a daily series sits on.
// Only types come from the library here, so an option is built and tested
// without loading it.

export type ChartOption = EChartsOption;

export type Series = LineSeriesOption | BarSeriesOption;

// Turns a token written as `var(--name)` into the value the page holds for it.
// The library draws with values and cannot read a custom property, so every
// color and font in an option is written as its token and resolved here.
export type Paint = (token: string) => string;

// A date as the start of its day in UTC, for an axis drawn to scale in time.
export function dayOf(at?: string): number {
  return Date.parse(`${(at ?? "").slice(0, 10)}T00:00:00Z`);
}

// Whether a step's date is written under the axis: every few steps, and the
// last, with the one before the last left out within a step of it, where the
// two overprint.
function labelled(i: number, last: number, every: number): boolean {
  return i === last || (i % every === 0 && last - i >= every);
}

// The days a daily series writes under its axis: about eight of them, by
// labelled, and any day after the last step named besides.
export function datesWritten(days: number[], besides: number[] = []): number[] {
  const last = days.length - 1;
  const every = Math.max(1, Math.ceil(days.length / 8));
  return [...days.filter((_, i) => labelled(i, last, every)), ...besides];
}

// What a step holds that a mark explains.
type ScanCounts = { first_scans?: number; baseline?: number; restored?: number };

// What a mark says of one step: a first scan's baseline, and what came back
// after an upload lost most of a build. Neither is a move. One copy, so the
// trend and the burndown agree on what counts as either.
export function scanMarks(p: ScanCounts): string[] {
  const marks: string[] = [];
  if ((p.first_scans ?? 0) > 0 || (p.baseline ?? 0) > 0) {
    marks.push(`First scan: ${(p.baseline ?? 0).toLocaleString()}`);
  }
  if ((p.restored ?? 0) > 0) {
    marks.push(`Returned after a gap: ${(p.restored ?? 0).toLocaleString()}`);
  }
  return marks;
}

// A day as YYYY-MM-DD, from the start of that day in UTC.
function dayWords(at: number): string {
  return new Date(at).toISOString().slice(0, 10);
}

// Where a step sits on a time axis, and the day it is. A month to date is
// drawn at its month's end, because a time axis sizes every bar from the
// closest two steps, and on the 2nd a month to date one day past the last
// month's end draws every bar a few pixels wide. Hover and the dates beneath
// still name the day it ends, with "to date".
type Placing = { day: (x: number) => number; toDate: (x: number) => boolean };

// Every step at the day it ends.
export const AS_DATED: Placing = { day: (x) => x, toDate: () => false };

// The last day of the calendar month holding a day, in UTC.
function monthEnd(at: number): number {
  const day = new Date(at);
  return Date.UTC(day.getUTCFullYear(), day.getUTCMonth() + 1, 0);
}

// Calendar months' days as drawn: the last, where it is a month to date, at
// its month's end. Where a step is drawn, and the placing reading it back.
export function monthsPlaced(days: number[]): { at: (day: number) => number; placing: Placing } {
  const last = days.at(-1);
  if (last === undefined || monthEnd(last) === last) return { at: (day) => day, placing: AS_DATED };
  const end = monthEnd(last);
  return {
    at: (day) => (day === last ? end : day),
    placing: { day: (x) => (x === end ? last : x), toDate: (x) => x === end },
  };
}

// Text for the hover readout, which the library sets as markup: a release,
// a build, a series or an analyzer's words come from an upload and are written
// as the characters they are.
export function encoded(text: string): string {
  return text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

// One series' entry in the hover readout.
type Hovered = { seriesName?: string; marker?: unknown; value?: unknown; axisValue?: unknown };

// What hover reads a step as: its day on a time axis, its name on one of names.
type At = number | string;

// The hover readout: the step, then every series with a point on it and its
// value, then whatever the chart says of the step besides. On a time axis a
// series with no point on the day is left out, so a line ending today is not
// read on a day it does not reach. Flows drawn below zero read as the count
// they are.
function readout(besides: (step: At) => string[] = () => [], placing: Placing = AS_DATED) {
  return (params: unknown): string => {
    const all = (Array.isArray(params) ? params : [params]) as Hovered[];
    const head = all[0]?.axisValue;
    const step: At = typeof head === "number" ? head : String(head ?? "");
    const lines = all.flatMap((each) => {
      const [at, value] = Array.isArray(each.value) ? each.value : [step, each.value];
      if (at !== step && Number(at) !== step) return [];
      if (typeof value !== "number") return [];
      const said = Math.round(Math.abs(value)).toLocaleString();
      return [`${String(each.marker ?? "")}${encoded(each.seriesName ?? "")} <b>${said}</b>`];
    });
    const named =
      typeof step === "number"
        ? `${dayWords(placing.day(step))}${placing.toDate(step) ? ", to date" : ""}`
        : encoded(step);
    return [named, ...lines, ...besides(step).map(encoded)].join("<br>");
  };
}

// What the crosshair says on an axis: a day on a time axis, as the readout
// names it; a count on a value axis, whole, a flow below zero read as the
// count it is; and a category, such as a release, as it is written.
function pointerWords(placing: Placing) {
  return (pointed: { axisDimension?: string; value?: unknown }): string => {
    if (typeof pointed.value !== "number") return String(pointed.value ?? "");
    return pointed.axisDimension === "x"
      ? dayWords(placing.day(pointed.value))
      : Math.round(Math.abs(pointed.value)).toLocaleString();
  };
}

// What every chart carries: no animation, the page's fonts and colors, a
// crosshair readout on the axis, a legend whose entries switch a series off and
// on, and controls saving the chart as an image and resetting its zoom, in a
// column down the right edge from a height, clear of the legend.
//
// On paper the controls are left out and the legend is laid out whole, since
// nothing there can be pressed.
export function frame(
  paint: Paint,
  controlsTop: number,
  paper: boolean,
  besides?: (step: At) => string[],
  placing: Placing = AS_DATED,
): ChartOption {
  const text = { color: paint("var(--muted)"), fontFamily: paint("var(--font)"), fontSize: 11 };
  return {
    // An animation draws from nothing, so a page captured or printed before
    // it ends shows an empty plot.
    animation: false,
    // Days are UTC days everywhere else; in local time the axis puts a day's
    // start on the evening before, west of UTC.
    useUTC: true,
    textStyle: text,
    tooltip: {
      trigger: "axis",
      axisPointer: {
        type: "cross",
        label: {
          backgroundColor: paint("var(--muted)"),
          fontFamily: paint("var(--mono)"),
          formatter: pointerWords(placing),
        },
      },
      confine: true,
      backgroundColor: paint("var(--surface)"),
      borderColor: paint("var(--line-strong)"),
      textStyle: { ...text, color: paint("var(--ink)") },
      formatter: readout(besides, placing),
    },
    legend: {
      type: paper ? "plain" : "scroll",
      top: 0,
      left: 0,
      itemWidth: 14,
      itemHeight: 8,
      textStyle: text,
      inactiveColor: paint("var(--line-strong)"),
      pageTextStyle: text,
    },
    toolbox: {
      show: !paper,
      orient: "vertical",
      top: controlsTop,
      right: 0,
      itemSize: 14,
      iconStyle: { borderColor: paint("var(--muted)") },
      emphasis: { iconStyle: { borderColor: paint("var(--accent)") } },
      feature: {
        restore: { title: "Reset zoom" },
        saveAsImage: {
          title: "Save image",
          backgroundColor: paint("var(--surface)"),
        },
      },
    },
  };
}

// A color at an opacity, for a fill laid over what it marks. A six-digit hex
// value, which every color token is, gains its alpha; anything else is kept.
export function faded(color: string, alpha: number): string {
  const hex = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(color);
  if (!hex) return color;
  const [r, g, b] = hex.slice(1).map((pair) => parseInt(pair, 16));
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

// The room beside a plot: the count labels to its left, end labels and the
// controls to its right. The slider lines up with the plot above it.
export const EDGES = { left: 48, right: 72 } as const;

// Zoom over the given x axes together: the wheel with Ctrl held, or a pinch,
// inside the plot, a drag inside it to pan, and a slider at a height from the
// top. A plain wheel scrolls the page, so a tall chart does not trap it. The
// slider's ends read as days, or as the names of named steps.
export function zoom(
  axes: number[],
  top: number,
  paint: Paint,
  paper: boolean,
  named = false,
): DataZoomComponentOption[] {
  return [
    {
      type: "inside",
      xAxisIndex: axes,
      filterMode: "none",
      zoomOnMouseWheel: "ctrl",
      moveOnMouseWheel: false,
      moveOnMouseMove: true,
      // A touch is read as the mouse, so a swipe beginning inside the plot
      // would otherwise never scroll the page on a phone.
      preventDefaultMouseMove: false,
    },
    {
      type: "slider",
      show: !paper,
      xAxisIndex: axes,
      filterMode: "none",
      top,
      height: 20,
      ...EDGES,
      borderColor: paint("var(--line)"),
      fillerColor: faded(paint("var(--accent)"), 0.12),
      handleStyle: { borderColor: paint("var(--faint)") },
      moveHandleStyle: { color: paint("var(--line-strong)") },
      dataBackground: {
        lineStyle: { color: paint("var(--faint)") },
        areaStyle: { color: paint("var(--line)") },
      },
      textStyle: { color: paint("var(--muted)"), fontFamily: paint("var(--mono)"), fontSize: 10 },
      labelFormatter: (value: number, said?: string) => (named ? (said ?? "") : dayWords(value)),
    },
  ];
}

// A day axis on one grid, to scale in time from a first day to a last, with
// the days given written beneath it as MM-DD, or none.
export function dayAxis(
  grid: number,
  min: number,
  max: number,
  dates: number[],
  paint: Paint,
  placing: Placing = AS_DATED,
): XAXisComponentOption {
  const dated = dates.length > 0;
  return {
    type: "time",
    gridIndex: grid,
    min,
    max,
    minInterval: DAY_MS,
    // The span given already holds the bars at either end; widened for
    // them, an axis of bars and one of lines would put a day at two places.
    containShape: false,
    axisLine: { show: false },
    axisTick: {
      show: dated,
      customValues: dates,
      lineStyle: { color: paint("var(--line-strong)") },
    },
    axisLabel: {
      show: dated,
      customValues: dates,
      formatter: (value: number) => dayWords(placing.day(value)).slice(5),
      color: paint("var(--faint)"),
      fontFamily: paint("var(--mono)"),
      fontSize: 9.5,
      hideOverlap: true,
    },
    splitLine: { show: false },
  };
}

// A count axis on one grid, from zero, its grid in the page's hairline.
export function countAxis(grid: number, paint: Paint): YAXisComponentOption {
  return {
    type: "value",
    gridIndex: grid,
    min: 0,
    minInterval: 1,
    splitNumber: 3,
    axisLabel: { color: paint("var(--faint)"), fontFamily: paint("var(--mono)"), fontSize: 9.5 },
    splitLine: { lineStyle: { color: paint("var(--line)") } },
  };
}

// A count axis with zero across its middle, one scale on both sides, from the
// larger of what arrived and what left: arrivals drawn up, departures down,
// each labeled as the count it is.
export function flowAxis(grid: number, most: number, paint: Paint): YAXisComponentOption {
  return {
    ...countAxis(grid, paint),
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
  };
}

// An axis of named steps on one grid, such as releases, every name written:
// a name every other step leaves somebody counting to find theirs.
export function namedAxis(grid: number, names: string[], paint: Paint): XAXisComponentOption {
  return {
    type: "category",
    gridIndex: grid,
    data: names,
    axisLine: { lineStyle: { color: paint("var(--line-strong)") } },
    axisTick: { show: false },
    axisLabel: {
      interval: 0,
      color: paint("var(--faint)"),
      fontFamily: paint("var(--mono)"),
      fontSize: 9.5,
      hideOverlap: false,
    },
  };
}

// A count, short: counts run to five figures, and a short label keeps the
// axis's width the same whatever the numbers do.
function brief(value: number): string {
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(1)}M`;
  if (value >= 1_000) return `${(value / 1_000).toFixed(value >= 10_000 ? 0 : 1)}k`;
  return String(value);
}

// The labels of a fitted axis: brief where that tells them apart, whole numbers
// where two brief labels would read the same, as 8,271 and 8,290 both read 8.3k.
export function tickWords(ticks: number[]): string[] {
  const brieflySaid = ticks.map(brief);
  return new Set(brieflySaid).size === brieflySaid.length
    ? brieflySaid
    : ticks.map((v) => v.toLocaleString());
}

// A count axis labeled briefly, for a chart whose counts run to five figures.
export function briefAxis(grid: number, paint: Paint): YAXisComponentOption {
  return {
    ...countAxis(grid, paint),
    axisLabel: {
      color: paint("var(--faint)"),
      fontFamily: paint("var(--mono)"),
      fontSize: 9.5,
      formatter: (value: number | string) => brief(Number(value)),
    },
  };
}

// A handful of round values from a floor to a top, for a fitted axis.
export function roundTicks(lo: number, hi: number, want: number): number[] {
  const span = Math.max(1, hi - lo);
  const raw = span / want;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= raw) ?? mag * 10;
  const out: number[] = [];
  for (let v = Math.ceil(lo / step) * step; v <= hi; v += step) out.push(v);
  return out;
}

// The width a plot is laid out at, in pixels, for deciding which dates fit
// under it; the drawing scales from it with its container.
const NOMINAL = 560 - EDGES.left - EDGES.right;

// The days a series to scale in time writes under its axis, from the first
// day of the axis to its last: the last always, then each earlier one far
// enough from the date after it to be read.
export function datesClear(days: number[], min: number, max: number): number[] {
  const span = Math.max(1, max - min);
  const named: number[] = [];
  let next = Infinity;
  for (let i = days.length - 1; i >= 0; i--) {
    const at = days[i] ?? 0;
    const x = ((at - min) / span) * NOMINAL;
    if (next - x >= 40) {
      named.unshift(at);
      next = x;
    }
  }
  return named;
}

// The span a series of bars sits on: half the closest two days' gap past its
// first and last, so a bar centered on an end stays whole. One day where there
// is one step.
export function barSpan(days: number[]): { min: number; max: number } {
  const gaps = days
    .slice(1)
    .map((at, i) => at - (days[i] ?? 0))
    .filter((gap) => gap > 0);
  const half = (gaps.length > 0 ? Math.min(...gaps) : DAY_MS) / 2;
  return { min: (days[0] ?? 0) - half, max: (days.at(-1) ?? 0) + half };
}

// A legend entry of its own for the marks on a plot: a series with no points,
// whose dashed rules stand at the steps given, so the legend switches them off
// and on.
export function markRules(name: string, grid: number, at: At[], paint: Paint): Series {
  return {
    type: "line",
    name,
    xAxisIndex: grid,
    yAxisIndex: grid,
    color: paint("var(--faint)"),
    lineStyle: { width: 1, type: "dashed", color: paint("var(--faint)") },
    data: [],
    markLine: {
      silent: true,
      symbol: "none",
      label: { show: false },
      lineStyle: { type: "dashed", width: 1, color: paint("var(--faint)") },
      data: at.map((step) => ({ xAxis: step })),
    },
  };
}
