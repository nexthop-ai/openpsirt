// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Answer } from "../api/chartQuery";
import { type BarResult, barsOption } from "./bars";
import { type ChartType, MOST_PANELS } from "./builder";
import {
  type ChartOption,
  type Paint,
  type Series,
  EDGES,
  AS_DATED,
  barSpan,
  monthsPlaced,
  briefAxis,
  datesWritten,
  dayAxis,
  dayOf,
  encoded,
  frame,
  zoom,
} from "./chartbase";
import { projectionEnd, projectionOf } from "./burndown";
import { result } from "./result";
import { type RingResult, ringOption } from "./ring";
import { COLORS } from "./severities";
import type { StackPart } from "./stack";
import { DAY_MS } from "./when";

// The chart builder's answers as charts: a line, an area or a bar per value of
// the first breakdown over time, a panel per value of the second, bars, a ring
// or a heatmap over breakdowns, and further queries over the same periods
// drawn on axes of their own. Each option is a pure function of the answers.

// The colors a split takes where its values have none of their own.
const PALETTE = [
  "var(--series-1)",
  "var(--series-2)",
  "var(--series-3)",
  "var(--series-4)",
  "var(--series-5)",
  "var(--series-6)",
  "var(--series-7)",
  "var(--series-8)",
];

// The colors of the values that have one: the severity bands, and the moves
// in the burndown's own colors.
// eslint-disable-next-line no-restricted-syntax -- keyed on query values, which have no generated union
const VALUE_COLORS: Record<string, string> = {
  ...COLORS,
  new: "var(--sev-high)",
  returned: "var(--sev-critical)",
  fixed: "var(--ok)",
  dismissed: "var(--wait)",
  opened: "var(--sev-high)",
};

// The colors of a layer after the first: the series tokens no earlier layer
// drew, in order. A second layer's values never take their own colors, since
// a move shares its color with a severity band ("new" is drawn as high).
function recolored(lines: Line[], taken: Set<string>): Line[] {
  const free = PALETTE.filter((color) => !taken.has(color));
  return lines.map((line, i) => ({
    ...line,
    color: free[i % Math.max(1, free.length)] ?? line.color,
  }));
}

// The color the nth value of a split is drawn in.
function colorOf(value: string, at: number): string {
  return VALUE_COLORS[value] ?? PALETTE[at % PALETTE.length] ?? "var(--accent)";
}

// A cell as the words a legend and an axis name it by.
function said(cell: unknown): string {
  return cell === null || cell === undefined ? "" : String(cell);
}

// A cell as a count, zero where it holds none.
function count(cell: unknown): number {
  return typeof cell === "number" ? cell : 0;
}

// Where an answer's columns are: the period, the breakdowns and the measures.
type Columns = { time: number; breakdowns: number[]; measures: number[]; names: string[] };

function columnsOf(answer: Answer, overTime: boolean): Columns {
  const columns = answer.columns ?? [];
  const time = answer.query.every ? 0 : -1;
  const breakdowns: number[] = [];
  const measures: number[] = [];
  columns.forEach((column, i) => {
    if (i === time) return;
    if (column.kind === "count") measures.push(i);
    else breakdowns.push(i);
  });
  return {
    time: overTime ? time : -1,
    breakdowns,
    measures,
    names: columns.map((column) => column.name),
  };
}

// One line, area or set of bars: its name, color and a value per step.
type Line = { name: string; color: string; values: number[] };

// A panel of lines over the periods, named by the value of the second
// breakdown it holds, or unnamed where there is none.
type Panel = { name: string | null; lines: Line[] };

// An answer over time: its periods, oldest first, and its panels.
type Plotted = { periods: string[]; panels: Panel[] };

// The words a series is named by: its value of the first breakdown, the
// measure where several are asked, or the measure alone.
function seriesName(value: string | null, measure: string, several: boolean): string {
  if (value === null) return measure;
  return several ? `${value} · ${measure}` : value;
}

// An answer over time as panels of lines: a line per value of the first
// breakdown and per measure, a panel per value of the second breakdown.
// Measures are named by the labels given, by their own names otherwise.
export function plotted(answer: Answer, labels: Record<string, string> = {}): Plotted {
  const at = columnsOf(answer, true);
  const periods = [...new Set((answer.rows ?? []).map((row) => said(row?.[at.time])))].sort();
  const step = new Map(periods.map((period, i) => [period, i]));
  const panels = new Map<string | null, Map<string, Line>>();
  const several = at.measures.length > 1;
  const first = at.breakdowns[0];
  const second = at.breakdowns[1];
  const values = new Map<string, number>();
  for (const row of answer.rows ?? []) {
    const panel = second === undefined ? null : said(row?.[second]);
    const value = first === undefined ? null : said(row?.[first]);
    if (value !== null && !values.has(value)) values.set(value, values.size);
    const lines = panels.get(panel) ?? new Map<string, Line>();
    panels.set(panel, lines);
    for (const m of at.measures) {
      const measure = at.names[m] ?? "";
      const name = seriesName(value, labels[measure] ?? measure, several);
      const line = lines.get(name) ?? {
        name,
        color:
          value === null
            ? colorOf("", at.measures.indexOf(m))
            : colorOf(
                value,
                (values.get(value) ?? 0) * at.measures.length + at.measures.indexOf(m),
              ),
        values: periods.map(() => 0),
      };
      lines.set(name, line);
      const i = step.get(said(row?.[at.time])) ?? 0;
      line.values[i] = (line.values[i] ?? 0) + count(row?.[m]);
    }
  }
  return {
    periods,
    panels: [...panels.entries()].map(([name, lines]) => ({ name, lines: [...lines.values()] })),
  };
}

// An answer without time as bars: a step per value of the first breakdown,
// a part per value of the second, or per measure.
export function barsOf(answer: Answer, labels: Record<string, string> = {}): BarResult {
  const at = columnsOf(answer, false);
  const first = at.breakdowns[0];
  const second = at.breakdowns[1];
  const steps: string[] = [];
  const parts: StackPart[] = [];
  const cells = new Map<string, number>();
  const part = (name: string, value: string) => {
    if (parts.some((each) => each.label === name)) return;
    parts.push({ key: `p${parts.length}`, label: name, color: colorOf(value, parts.length) });
  };
  for (const row of answer.rows ?? []) {
    const step = first === undefined ? "" : said(row?.[first]);
    if (!steps.includes(step)) steps.push(step);
    for (const m of at.measures) {
      const measure = labels[at.names[m] ?? ""] ?? at.names[m] ?? "";
      const value = second === undefined ? "" : said(row?.[second]);
      const name =
        second === undefined ? measure : seriesName(value, measure, at.measures.length > 1);
      part(name, value || measure);
      cells.set(`${step}\u0000${name}`, (cells.get(`${step}\u0000${name}`) ?? 0) + count(row?.[m]));
    }
  }
  return result(
    [{ name: at.names[first ?? -1] ?? "step", type: "text" }],
    parts.map((each) => ({ name: each.key, type: "count" as const })),
    steps.map((step) => [
      step,
      ...parts.map((each) => cells.get(`${step}\u0000${each.label}`) ?? 0),
    ]),
    { parts },
  );
}

// An answer with one breakdown as a ring: a slice per value holding anything,
// of the first measure.
export function ringOf(answer: Answer): { ring: RingResult; parts: StackPart[] } {
  const at = columnsOf(answer, false);
  const by = at.breakdowns[0] ?? 0;
  const measure = at.measures[0] ?? 1;
  const rows = (answer.rows ?? [])
    .map((row) => [said(row?.[by]), count(row?.[measure])] as [string, number])
    .filter(([, n]) => n > 0);
  return {
    ring: result([{ name: "band", type: "text" }], [{ name: "open", type: "count" }], rows, {}),
    parts: rows.map(([value], i) => ({ key: value, label: value, color: colorOf(value, i) })),
  };
}

// The totals an answer without breakdowns holds, by measure.
export function numbersOf(
  answer: Answer,
  labels: Record<string, string> = {},
): { label: string; value: number }[] {
  const at = columnsOf(answer, false);
  const row = answer.rows?.at(-1) ?? [];
  return at.measures.map((m) => ({
    label: labels[at.names[m] ?? ""] ?? at.names[m] ?? "",
    value: count(row?.[m]),
  }));
}

// The plot of a chart over time and where its slider sits, in pixels.
export const OVER_TIME = { top: 30, plot: 220, slider: 286, height: 316 } as const;

// One query drawn over the shared periods: its answer, how it is drawn, and
// the measure labels.
export type TimeLayer = { answer: Answer; show: ChartType; labels?: Record<string, string> };

// The room each further y axis takes on the right.
const AXIS_ROOM = 48;

// The days each layer's periods end on. Each layer is drawn on its own,
// since two windowless queries each start at their own earliest row.
function layerDays(layer: TimeLayer, at: (day: number) => number = (day) => day): number[] {
  return plotted(layer.answer, layer.labels).periods.map((period) => at(dayOf(period)));
}

// Whether a layer's periods are calendar months.
function monthly(layer: TimeLayer): boolean {
  return layer.answer.query?.every?.unit === "month";
}

// The series one layer draws on its own y axis, and the step it runs to,
// with what is left drawn at the recent pace where its answer carries one.
function layerSeries(
  layer: TimeLayer,
  index: number,
  horizon: number,
  paint: Paint,
  taken: Set<string>,
  at: (day: number) => number,
): { series: Series[]; end: number } {
  const days = layerDays(layer, at);
  const { panels } = plotted(layer.answer, layer.labels);
  const plain = panels[0]?.lines ?? [];
  const lines = index === 0 ? plain : recolored(plain, taken);
  for (const line of lines) taken.add(line.color);
  const bars = layer.show === "bars" || layer.show === "stacked";
  const stack = layer.show === "area" || layer.show === "stacked" ? `layer${index}` : undefined;
  const series: Series[] = lines.map((line): Series => {
    const data = line.values.map((value, i) => [days[i] ?? 0, value]);
    if (bars) {
      return {
        type: "bar",
        name: line.name,
        yAxisIndex: index,
        ...(stack ? { stack } : {}),
        barMaxWidth: 12,
        color: paint(line.color),
        data,
      };
    }
    return {
      type: "line",
      name: line.name,
      yAxisIndex: index,
      ...(stack ? { stack, areaStyle: { color: paint(line.color), opacity: 0.5 } } : {}),
      showSymbol: days.length === 1,
      symbolSize: 5,
      color: paint(line.color),
      lineStyle: { width: stack ? 1 : 1.5, color: paint(line.color) },
      data,
    };
  });
  const notes = layer.answer.notes;
  if (!notes.rate || !notes.toward?.length) return { series, end: days.at(-1) ?? 0 };

  // A backlog whose answer carries its pace: the total, the dotted line to
  // the no-fix floor, and the floor itself. The total and its pace are drawn
  // in ink, the pace dotted as its continuation, since the first series
  // token is the accent.
  const totals = days.map((_, i) => lines.reduce((sum, line) => sum + (line.values[i] ?? 0), 0));
  const last = { at: days.at(-1) ?? 0, left: totals.at(-1) ?? 0 };
  const ahead = projectionOf(notes, true);
  const end = projectionEnd(last, ahead, horizon);
  if (lines.length > 1) {
    series.push({
      type: "line",
      name: "Total",
      yAxisIndex: index,
      showSymbol: days.length === 1,
      color: paint("var(--ink)"),
      lineStyle: { width: 2, color: paint("var(--ink)") },
      data: totals.map((total, i) => [days[i] ?? 0, total]),
    });
  }
  if (end) {
    const perDay = (last.left - end.left) / Math.max(1, (end.at - last.at) / DAY_MS);
    const dotted: [number, number][] = [];
    for (let at = last.at; at <= end.at; at += DAY_MS) {
      dotted.push([at, Math.max(end.left, last.left - ((at - last.at) / DAY_MS) * perDay)]);
    }
    series.push({
      type: "line",
      name: "At this pace",
      yAxisIndex: index,
      showSymbol: false,
      color: paint("var(--ink)"),
      lineStyle: { width: 1.5, type: "dotted", color: paint("var(--ink)") },
      data: dotted,
    });
  }
  series.push({
    type: "line",
    name: "No-fix floor",
    yAxisIndex: index,
    color: paint("var(--muted)"),
    lineStyle: { width: 1, type: "dashed", color: paint("var(--muted)") },
    data: [],
    markLine: {
      silent: true,
      symbol: "none",
      label: { show: false },
      lineStyle: { type: "dashed", width: 1, color: paint("var(--muted)") },
      data: [{ yAxis: ahead.target }],
    },
  });
  return { series, end: end?.at ?? last.at };
}

// A chart over time of one query and the layers over its periods, each on a
// y axis of its own: the first on the left, the rest on the right.
export function timeOption(layers: TimeLayer[], paint: Paint, paper = false): ChartOption {
  const dated = [...new Set(layers.flatMap((layer) => layerDays(layer)))].sort((a, b) => a - b);
  const { at, placing } = layers.some(monthly)
    ? monthsPlaced(dated)
    : { at: (day: number) => day, placing: AS_DATED };
  const days = dated.map(at);
  const first = days[0] ?? 0;
  const last = days.at(-1) ?? first;
  const horizon = last + Math.max(DAY_MS, last - first);
  const taken = new Set<string>();
  const drawn = layers.map((layer, i) => layerSeries(layer, i, horizon, paint, taken, at));
  const anyBars = layers.some((layer) => layer.show === "bars" || layer.show === "stacked");
  const span = anyBars || days.length === 1 ? barSpan(days) : { min: first, max: last };
  const max = Math.max(span.max, ...drawn.map((each) => each.end));
  const right = EDGES.right + AXIS_ROOM * Math.max(0, layers.length - 1);
  return {
    ...frame(paint, OVER_TIME.top, paper, undefined, placing),
    grid: {
      top: OVER_TIME.top,
      height: OVER_TIME.plot,
      left: EDGES.left,
      right,
      outerBoundsMode: "none",
    },
    xAxis: dayAxis(0, span.min, max, datesWritten(days), paint, placing),
    yAxis: layers.map((_, i) => ({
      ...briefAxis(0, paint),
      position: i === 0 ? ("left" as const) : ("right" as const),
      offset: i === 0 ? 0 : (i - 1) * AXIS_ROOM,
      ...(i === 0 ? {} : { splitLine: { show: false } }),
    })),
    dataZoom: zoom([0], OVER_TIME.slider, paint, paper).map((each) =>
      each.type === "slider" ? { ...each, right } : each,
    ),
    series: drawn.flatMap((each) => each.series),
  };
}

// The height of one small multiple and the room above it for its name.
const PANEL = { plot: 120, title: 26 } as const;

// The panels small multiples draw, and whether some were left out.
export function panelsDrawn(plot: Plotted): { panels: Panel[]; more: boolean } {
  return { panels: plot.panels.slice(0, MOST_PANELS), more: plot.panels.length > MOST_PANELS };
}

// The height of small multiples of so many panels.
export function multiplesHeight(panels: number): number {
  return OVER_TIME.top + panels * (PANEL.plot + PANEL.title) + 40;
}

// Small multiples: a panel per value of the second breakdown, each with a
// line per value of the first, on one time axis that zooms and hovers
// together. A legend entry switches its value off in every panel.
export function multiplesOption(
  plot: Plotted,
  show: ChartType,
  paint: Paint,
  paper = false,
  months = false,
): ChartOption {
  const { panels } = panelsDrawn(plot);
  const dated = plot.periods.map((period) => dayOf(period));
  const { at, placing } = months
    ? monthsPlaced(dated)
    : { at: (day: number) => day, placing: AS_DATED };
  const days = dated.map(at);
  const bars = show === "bars" || show === "stacked";
  const stacked = show === "area" || show === "stacked";
  const span =
    bars || days.length === 1 ? barSpan(days) : { min: days[0] ?? 0, max: days.at(-1) ?? 0 };
  const top = (i: number) => OVER_TIME.top + i * (PANEL.plot + PANEL.title) + PANEL.title;
  const grids = panels.map((_, i) => ({
    top: top(i),
    height: PANEL.plot - 20,
    ...EDGES,
    outerBoundsMode: "none" as const,
  }));
  const series = panels.flatMap((panel, i) =>
    panel.lines.map((line): Series => {
      const data = line.values.map((value, at) => [days[at] ?? 0, value]);
      const base = {
        name: line.name,
        xAxisIndex: i,
        yAxisIndex: i,
        color: paint(line.color),
        ...(stacked ? { stack: `panel${i}` } : {}),
        data,
      };
      return bars
        ? { ...base, type: "bar", barMaxWidth: 10 }
        : {
            ...base,
            type: "line",
            showSymbol: days.length === 1,
            symbolSize: 5,
            lineStyle: { width: stacked ? 1 : 1.5, color: paint(line.color) },
            ...(stacked ? { areaStyle: { color: paint(line.color), opacity: 0.5 } } : {}),
          };
    }),
  );
  return {
    ...frame(paint, OVER_TIME.top, paper, undefined, placing),
    title: panels.map((panel, i) => ({
      text: panel.name ?? "",
      top: top(i) - PANEL.title + 4,
      left: 0,
      textStyle: { fontSize: 12, fontWeight: 600, color: paint("var(--ink)") },
    })),
    grid: grids,
    xAxis: panels.map((_, i) => dayAxis(i, span.min, span.max, datesWritten(days), paint, placing)),
    yAxis: panels.map((_, i) => briefAxis(i, paint)),
    axisPointer: { link: [{ xAxisIndex: "all" }] },
    dataZoom: zoom(
      panels.map((_, i) => i),
      multiplesHeight(panels.length) - 30,
      paint,
      paper,
    ),
    series,
  };
}

// Bars over the first breakdown, stacked or side by side.
export function categoryOption(
  bars: BarResult,
  grouped: boolean,
  paint: Paint,
  paper = false,
): ChartOption {
  return barsOption(bars, paint, paper, grouped);
}

// A ring of the first breakdown's values.
export function ringOptionOf(answer: Answer, paint: Paint, paper = false): ChartOption {
  const { ring, parts } = ringOf(answer);
  return ringOption(ring, paint, paper, parts);
}

// The cells of a heatmap: the first breakdown across, the second down, the
// first measure in each.
export function heatOf(answer: Answer): { across: string[]; down: string[]; cells: number[][] } {
  const at = columnsOf(answer, false);
  const [a, b] = at.breakdowns;
  const m = at.measures[0] ?? -1;
  const across: string[] = [];
  const down: string[] = [];
  const cells: number[][] = [];
  for (const row of answer.rows ?? []) {
    const x = said(row?.[a ?? -1]);
    const y = said(row?.[b ?? -1]);
    if (!across.includes(x)) across.push(x);
    if (!down.includes(y)) down.push(y);
    cells.push([across.indexOf(x), down.indexOf(y), count(row?.[m])]);
  }
  return { across, down, cells };
}

// The height of a heatmap of so many rows.
export function heatHeight(rows: number): number {
  return 60 + Math.max(3, rows) * 28;
}

// One cell under hover.
type HoveredCell = { value?: unknown };

// A heatmap: a cell per pair of values, shaded by its count and labeled with
// it.
export function heatOption(answer: Answer, paint: Paint, paper = false): ChartOption {
  const { across, down, cells } = heatOf(answer);
  const most = Math.max(1, ...cells.map((cell) => cell[2] ?? 0));
  const base = frame(paint, 0, paper);
  const text = { color: paint("var(--faint)"), fontFamily: paint("var(--mono)"), fontSize: 9.5 };
  return {
    ...base,
    tooltip: {
      ...(base.tooltip as object),
      trigger: "item",
      formatter: (params: unknown) => {
        const [x, y, n] = ((params as HoveredCell).value ?? []) as number[];
        return `${encoded(across[x ?? 0] ?? "")} · ${encoded(down[y ?? 0] ?? "")} <b>${(n ?? 0).toLocaleString()}</b>`;
      },
    },
    toolbox: {
      ...(base.toolbox as object),
      feature: { saveAsImage: { title: "Save image", backgroundColor: paint("var(--surface)") } },
    },
    grid: { top: 10, bottom: 40, left: 110, right: EDGES.right, outerBoundsMode: "none" },
    xAxis: {
      type: "category",
      data: across,
      axisLabel: { ...text, interval: 0, hideOverlap: true },
      axisTick: { show: false },
    },
    yAxis: { type: "category", data: down, axisLabel: text, axisTick: { show: false } },
    visualMap: {
      show: false,
      min: 0,
      max: most,
      inRange: { color: [paint("var(--surface)"), paint("var(--accent)")] },
    },
    series: [
      {
        type: "heatmap",
        name: "Count",
        data: cells,
        label: { show: true, fontSize: 10, color: paint("var(--ink)") },
        itemStyle: { borderColor: paint("var(--line)"), borderWidth: 1 },
      },
    ],
  };
}

// What a chart shows, for a screen reader: how it is drawn and over what.
export function chartLabel(type: ChartType, answer: Answer): string {
  const rows = answer.rows?.length ?? 0;
  return `${type} chart of ${rows.toLocaleString()} rows: ${(answer.columns ?? []).map((c) => c.name).join(", ")}`;
}
