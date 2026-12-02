// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { ChartQuery } from "../api/chartQuery";
import { TEXT_LIMIT } from "./queryText";

// What the chart builder draws a query as, which types a query's shape takes,
// when a second query may share its time axis, and how a chart travels in its
// link. Pure, so each rule is tested without a screen.

// How a chart is drawn. A table of the answer is always drawn beneath it;
// "table" draws nothing else.
export type ChartType =
  "lines" | "area" | "bars" | "stacked" | "ring" | "heatmap" | "number" | "table";

// The words each type is offered under.
export const TYPE_WORDS: Record<ChartType, string> = {
  lines: "Lines",
  area: "Stacked area",
  bars: "Bars",
  stacked: "Stacked bars",
  ring: "Ring",
  heatmap: "Heatmap",
  number: "Number",
  table: "Table only",
};

// The types a layer after the first is drawn as, each on its own y axis.
export const LAYER_TYPES: readonly ChartType[] = ["lines", "bars"];

// What a query's answer is shaped as: whether it runs over periods, whether
// a period holds the rows whose moment falls in it, and how many breakdowns
// and measures it holds. One period, as what is open now, is no time axis.
export type Shape = {
  overTime: boolean;
  event: boolean;
  breakdowns: number;
  measures: number;
};

// The shape of a tree, given whether its time column is an event column.
export function shapeOf(tree: ChartQuery, event: boolean): Shape {
  const every = tree.every;
  return {
    overTime: !!every && every.last !== 1,
    event: !!every && event,
    breakdowns: tree.by?.length ?? 0,
    measures: tree.measures?.length ?? 0,
  };
}

// The most panels small multiples draw; more is a table.
export const MOST_PANELS = 12;

// Whether a shape is drawn as small multiples: two breakdowns over time, a
// panel per value of the second.
export function multiples(shape: Shape): boolean {
  return shape.overTime && shape.breakdowns === 2;
}

// The types a shape may be drawn as, in the order offered.
export function typesFor(shape: Shape): ChartType[] {
  const { overTime, event, breakdowns, measures } = shape;
  if (breakdowns > 2) return ["table"];
  const out: ChartType[] = [];
  if (overTime) {
    out.push("lines");
    if (breakdowns > 0) out.push("area");
    if (event) out.push("bars");
    if (event && (breakdowns > 0 || measures > 1)) out.push("stacked");
  } else {
    if (breakdowns > 0) out.push("bars");
    if (breakdowns === 2 || (breakdowns === 1 && measures > 1)) out.push("stacked");
    if (breakdowns === 1) out.push("ring");
    if (breakdowns === 2) out.push("heatmap");
    if (breakdowns === 0) out.push("number");
  }
  out.push("table");
  return out;
}

// The type a shape is drawn as unless another is picked: lines over time,
// bars by a breakdown, a number with neither.
export function defaultType(shape: Shape): ChartType {
  return typesFor(shape)[0] ?? "table";
}

// The type drawn: the one asked where the shape takes it, the default
// otherwise.
export function typeDrawn(asked: string | undefined, shape: Shape): ChartType {
  const offered = typesFor(shape);
  return offered.find((type) => type === asked) ?? defaultType(shape);
}

// Why a query cannot be drawn as a layer over the first, or null where it
// can. Layers share one time axis, so both run over the same periods.
export function layerRefusal(first: ChartQuery, layer: ChartQuery): string | null {
  const a = first.every;
  const b = layer.every;
  if (!a || a.last === 1) return "Layers need a chart over time. Set Over on the first query.";
  if (!b || b.last === 1) return "A layer needs Over, like the first query.";
  if ((first.by?.length ?? 0) > 1) return "A chart of panels takes no layer.";
  if ((layer.by?.length ?? 0) > 1) return "A layer takes one breakdown at most.";
  if (a.unit !== b.unit) return `A layer counts every ${a.unit}, like the first query.`;
  if ((a.since ?? "") !== (b.since ?? "") || (a.last ?? 0) !== (b.last ?? 0)) {
    return "A layer covers the same window as the first query.";
  }
  return null;
}

// One query of a chart as its link carries it: the text and the type.
export type Linked = { text: string; show: string };

// Whether a text is past what the server reads.
export function tooLong(text: string): boolean {
  return [...text].length > TEXT_LIMIT;
}

// The query parameters a chart travels in: each query's text, then its type,
// in drawing order.
export function chartParams(layers: Linked[]): URLSearchParams {
  const out = new URLSearchParams();
  for (const layer of layers) {
    out.append("q", layer.text);
    out.append("show", layer.show);
  }
  return out;
}

// The queries a link carries, in drawing order; a type missing at the end is
// left to the shape.
export function linkedLayers(params: URLSearchParams): Linked[] {
  const shows = params.getAll("show");
  return params.getAll("q").map((text, i) => ({ text, show: shows[i] ?? "" }));
}
