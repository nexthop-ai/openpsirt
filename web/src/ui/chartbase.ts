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
export function labelled(i: number, last: number, every: number): boolean {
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
export type ScanCounts = { first_scans?: number; baseline?: number; restored?: number };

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

// One series' entry in the hover readout.
type Hovered = { seriesName?: string; marker?: unknown; value?: unknown; axisValue?: unknown };

// The hover readout: the day, then every series with a point on that day and
// its value, then whatever the chart says of the day besides. A series with no
// point on the day is left out, so a line ending today is not read on a day it
// does not reach. Flows drawn below zero read as the count they are.
function readout(besides: (day: number) => string[] = () => []) {
  return (params: unknown): string => {
    const all = (Array.isArray(params) ? params : [params]) as Hovered[];
    const day = Number(all[0]?.axisValue);
    const lines = all.flatMap((each) => {
      const [at, value] = Array.isArray(each.value) ? each.value : [];
      if (Number(at) !== day || typeof value !== "number") return [];
      const said = Math.round(Math.abs(value)).toLocaleString();
      return [`${String(each.marker ?? "")}${each.seriesName ?? ""} <b>${said}</b>`];
    });
    return [dayWords(day), ...lines, ...besides(day)].join("<br>");
  };
}

// What the crosshair says on an axis: a day on a time axis, as the readout
// names it; a count on a value axis, whole, a flow below zero read as the
// count it is; and a category, such as a release, as it is written.
function pointerWords(pointed: { axisDimension?: string; value?: unknown }): string {
  if (typeof pointed.value !== "number") return String(pointed.value ?? "");
  return pointed.axisDimension === "x"
    ? dayWords(pointed.value)
    : Math.round(Math.abs(pointed.value)).toLocaleString();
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
  besides?: (day: number) => string[],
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
          formatter: pointerWords,
        },
      },
      confine: true,
      backgroundColor: paint("var(--surface)"),
      borderColor: paint("var(--line-strong)"),
      textStyle: { ...text, color: paint("var(--ink)") },
      formatter: readout(besides),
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
// top. A plain wheel scrolls the page, so a tall chart does not trap it.
export function zoom(
  axes: number[],
  top: number,
  paint: Paint,
  paper: boolean,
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
      labelFormatter: (value: number) => dayWords(value),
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
): XAXisComponentOption {
  const dated = dates.length > 0;
  return {
    type: "time",
    gridIndex: grid,
    min,
    max,
    minInterval: DAY_MS,
    axisLine: { show: false },
    axisTick: {
      show: dated,
      customValues: dates,
      lineStyle: { color: paint("var(--line-strong)") },
    },
    axisLabel: {
      show: dated,
      customValues: dates,
      formatter: (value: number) => dayWords(value).slice(5),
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
