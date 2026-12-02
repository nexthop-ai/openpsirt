// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Answer } from "../../api/chartQuery";
import { type ChartType, MOST_PANELS } from "../builder";
import {
  type ChartOption,
  type Paint,
  type Series,
  AS_DATED,
  EDGES,
  barSpan,
  briefAxis,
  datesWritten,
  dayAxis,
  dayOf,
  encoded,
  frame,
  monthsPlaced,
  zoom,
} from "../chartbase";
import { type Display, token } from "./definition";

// Small multiples and heatmaps: the two drawings of two breakdowns.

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

function words(cell: unknown): string {
  return cell === null || cell === undefined ? "" : String(cell);
}

type Line = { name: string; key: string; values: (number | null)[] };

// A panel of lines over the periods, named by the value of the second
// breakdown it holds.
type Panel = { name: string; lines: Line[] };

// An answer over time broken down twice as panels: a line a value of the
// first breakdown, a panel a value of the second, each named by its label.
function panelsOf(answer: Answer): { periods: string[]; panels: Panel[] } {
  const columns = answer.columns ?? [];
  const [, first, second] = columns.map((_, i) => i).filter((i) => columns[i]?.kind !== "count");
  const measure = columns.findIndex((column) => column.kind === "count");
  const periods = [...new Set((answer.rows ?? []).map((row) => words(row?.[0])))].sort();
  const step = new Map(periods.map((period, i) => [period, i]));
  const panels = new Map<string, Map<string, Line>>();
  for (const row of answer.rows ?? []) {
    const p = words(row?.[second ?? -1]);
    const v = words(row?.[first ?? -1]);
    const lines = panels.get(p) ?? new Map<string, Line>();
    panels.set(p, lines);
    const line = lines.get(v) ?? {
      key: v,
      name: columns[first ?? -1]?.labels?.[v] ?? v,
      values: periods.map(() => 0),
    };
    lines.set(v, line);
    const cell = row?.[measure];
    const i = step.get(words(row?.[0])) ?? 0;
    line.values[i] =
      cell === null ? null : (line.values[i] ?? 0) + (typeof cell === "number" ? cell : 0);
  }
  return {
    periods,
    panels: [...panels.entries()].map(([name, lines]) => ({
      name: columns[second ?? -1]?.labels?.[name] ?? name,
      lines: [...lines.values()],
    })),
  };
}

// How many panels an answer broken down twice holds, drawn or not.
export function panelCount(answer: Answer): number {
  return panelsOf(answer).panels.length;
}

const PANEL = { plot: 120, title: 26 } as const;
const TOP = 30;

// The height of small multiples of so many panels.
export function multiplesHeight(panels: number): number {
  return TOP + panels * (PANEL.plot + PANEL.title) + 40;
}

// Small multiples: a panel a value of the second breakdown, each with a line
// a value of the first, on one time axis that zooms and hovers together.
export function multiplesOption(
  answer: Answer,
  show: ChartType,
  display: Display,
  paint: Paint,
  paper = false,
): ChartOption {
  const plot = panelsOf(answer);
  const panels = plot.panels.slice(0, MOST_PANELS);
  const dated = plot.periods.map((period) => dayOf(period));
  const { at, placing } =
    answer.query?.every?.unit === "month"
      ? monthsPlaced(dated)
      : { at: (day: number) => day, placing: AS_DATED };
  const days = dated.map(at);
  const bars = show === "bars" || show === "stacked";
  const stacked = show === "area" || show === "stacked";
  const span =
    bars || days.length === 1 ? barSpan(days) : { min: days[0] ?? 0, max: days.at(-1) ?? 0 };
  const top = (i: number) => TOP + i * (PANEL.plot + PANEL.title) + PANEL.title;
  const keys = [...new Set(panels.flatMap((panel) => panel.lines.map((line) => line.key)))];
  const colorOf = (key: string) => {
    const named = display.series?.[key]?.color;
    return paint(named ? token(named) : (PALETTE[keys.indexOf(key) % PALETTE.length] ?? ""));
  };
  const series = panels.flatMap((panel, i) =>
    panel.lines.map((line): Series => {
      const data = line.values.map((value, at) => [days[at] ?? 0, value]);
      const base = {
        name: line.name,
        xAxisIndex: i,
        yAxisIndex: i,
        color: colorOf(line.key),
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
            lineStyle: { width: stacked ? 1 : 1.5, color: colorOf(line.key) },
            ...(stacked ? { areaStyle: { color: colorOf(line.key), opacity: 0.5 } } : {}),
          };
    }),
  );
  return {
    ...frame(paint, TOP, paper, undefined, placing),
    title: panels.map((panel, i) => ({
      text: panel.name,
      top: top(i) - PANEL.title + 4,
      left: 0,
      textStyle: { fontSize: 12, fontWeight: 600, color: paint("var(--ink)") },
    })),
    grid: panels.map((_, i) => ({
      top: top(i),
      height: PANEL.plot - 20,
      ...EDGES,
      outerBoundsMode: "none" as const,
    })),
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

// The cells of a heatmap: the first breakdown across, the second down, the
// first count in each, each value by its label.
export function heatOf(answer: Answer): { across: string[]; down: string[]; cells: number[][] } {
  const columns = answer.columns ?? [];
  const [a, b] = columns
    .map((_, i) => i)
    .filter((i) => columns[i]?.kind !== "count" && !(i === 0 && answer.query?.every));
  const m = columns.findIndex((column) => column.kind === "count");
  const across: string[] = [];
  const down: string[] = [];
  const cells: number[][] = [];
  for (const row of answer.rows ?? []) {
    const x = columns[a ?? -1]?.labels?.[words(row?.[a ?? -1])] ?? words(row?.[a ?? -1]);
    const y = columns[b ?? -1]?.labels?.[words(row?.[b ?? -1])] ?? words(row?.[b ?? -1]);
    if (!across.includes(x)) across.push(x);
    if (!down.includes(y)) down.push(y);
    const n = row?.[m];
    cells.push([across.indexOf(x), down.indexOf(y), typeof n === "number" ? n : 0]);
  }
  return { across, down, cells };
}

// The height of a heatmap of so many rows.
export function heatHeight(rows: number): number {
  return 60 + Math.max(3, rows) * 28;
}

type HoveredCell = { value?: unknown };

// A heatmap: a cell a pair of values, shaded by its count and labeled with it.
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
