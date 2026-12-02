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

// Where what holds now is counted for a query's table: here, where Over
// offers Now; on open findings, for a table of their moves; or nowhere, for
// the code finding tables, which open findings do not hold.
export type NowAt = "here" | "open" | "none";

// What a query's answer is shaped as: whether it runs over periods, or over
// one period alone, whether a period holds the rows whose moment falls in
// it, how many breakdowns and measures it holds, and where Now is. One
// period, as what is open now, is no time axis.
export type Shape = {
  overTime: boolean;
  onePeriod: boolean;
  event: boolean;
  breakdowns: number;
  measures: number;
  now: NowAt;
};

// The shape of a tree, given whether its time column is an event column and
// where its table counts what holds now.
export function shapeOf(tree: ChartQuery, event: boolean, now: NowAt): Shape {
  const every = tree.every;
  return {
    overTime: !!every && every.last !== 1,
    onePeriod: every?.last === 1,
    event: !!every && event,
    breakdowns: tree.by?.length ?? 0,
    measures: tree.measures?.length ?? 0,
    now,
  };
}

// The most panels small multiples draw; more is a table.
export const MOST_PANELS = 12;

// Whether a shape is drawn as small multiples: two breakdowns over time, a
// panel per value of the second.
export function multiples(shape: Shape): boolean {
  return shape.overTime && shape.breakdowns === 2;
}

// Every type, in the order the form lists them.
export const TYPES: readonly ChartType[] = [
  "lines",
  "area",
  "bars",
  "stacked",
  "ring",
  "heatmap",
  "number",
  "table",
];

// One thing a type needs of a shape, the words saying what to change to have
// it, and the shape that change makes, or null where no change on this table
// meets it. The rule and its words sit together, so a note never says a
// change the rule does not take. Over says the Over change that alone meets
// it on the shape, so the form can make it.
type Need = {
  holds: (shape: Shape) => boolean;
  change: (shape: Shape) => string;
  made: (shape: Shape) => Shape | null;
  over?: (shape: Shape) => "now" | "every" | null;
};

// Words asking for a number of breakdowns from a shape holding another.
function breakdownWords(have: number, want: number): string {
  if (want > have) {
    if (want - have === 2) return "add two breakdowns";
    return have === 0 ? "add a breakdown" : "add a second breakdown";
  }
  if (want === 0) return "remove the breakdowns";
  return have - want === 1 ? "remove a breakdown" : "remove two breakdowns";
}

// Over already on a period with Last at 1 is one period, so it is Last that
// changes.
const OVER_TIME: Need = {
  holds: (shape) => shape.overTime,
  change: (shape) =>
    shape.onePeriod ? "set Last above 1" : "set Over to Every day, week or month",
  made: (shape) => ({ ...shape, overTime: true, onePeriod: false }),
  over: () => "every",
};
// A table of moves offers no Now, so what holds now is open findings; the
// code finding tables have no Now anywhere.
const NOW: Need = {
  holds: (shape) => !shape.overTime,
  change: (shape) =>
    shape.now === "here"
      ? "set Over to Now"
      : shape.now === "open"
        ? "set From to Open findings and Over to Now"
        : "not for code findings, which are counted over time only",
  made: (shape) =>
    shape.now === "none"
      ? null
      : { ...shape, overTime: false, onePeriod: false, event: false, now: "here" },
  over: (shape) => (shape.now === "here" ? "now" : null),
};
const EVENTS: Need = {
  holds: (shape) => shape.event,
  change: (shape) =>
    shape.now === "none"
      ? "count new and fixed code findings"
      : "count new and fixed findings, or open findings by Date opened",
  made: (shape) => ({ ...shape, event: true }),
};
const breakdownsBetween = (least: number, most: number): Need => ({
  holds: (shape) => shape.breakdowns >= least && shape.breakdowns <= most,
  change: (shape) => breakdownWords(shape.breakdowns, shape.breakdowns < least ? least : most),
  made: (shape) => ({ ...shape, breakdowns: Math.min(most, Math.max(least, shape.breakdowns)) }),
});
const TWO_MEASURES: Need = {
  holds: (shape) => shape.measures > 1,
  change: () => "add a second COUNT in the text",
  made: (shape) => ({ ...shape, measures: 2 }),
};
const SPLIT: Need = {
  holds: (shape) => shape.breakdowns > 0 || shape.measures > 1,
  change: () => "add a breakdown",
  made: (shape) => ({ ...shape, breakdowns: Math.max(1, shape.breakdowns) }),
};

// What each type needs: any one of its lists, every need in it holding.
const NEEDS: Record<ChartType, Need[][]> = {
  lines: [[OVER_TIME, breakdownsBetween(0, 2)]],
  area: [[OVER_TIME, breakdownsBetween(1, 2)]],
  bars: [
    [NOW, breakdownsBetween(1, 2)],
    [OVER_TIME, EVENTS, breakdownsBetween(0, 2)],
  ],
  stacked: [
    [NOW, breakdownsBetween(2, 2)],
    [NOW, breakdownsBetween(1, 1), TWO_MEASURES],
    [OVER_TIME, EVENTS, breakdownsBetween(0, 2), SPLIT],
  ],
  ring: [[NOW, breakdownsBetween(1, 1)]],
  heatmap: [[NOW, breakdownsBetween(2, 2)]],
  number: [[NOW, breakdownsBetween(0, 0)]],
  table: [[]],
};

// What a shape lacks to be drawn as a type: the needs of the nearest way to
// it that do not hold, none where the shape takes the type.
// A way no change on this table reaches counts as farthest.
export function lacking(type: ChartType, shape: Shape): Need[] {
  const ways = NEEDS[type].map((way) => way.filter((need) => !need.holds(shape)));
  const far = (way: Need[]) =>
    way.some((need) => need.made(shape) === null) ? Infinity : way.length;
  return ways.reduce<Need[]>((best, way) => (far(way) < far(best) ? way : best), ways[0] ?? []);
}

// What to change to draw a shape as a type, in words, or null where it draws
// as one already: "Heatmap: set Over to Now and add a second breakdown".
export function typeNote(type: ChartType, shape: Shape): string | null {
  const lack = lacking(type, shape);
  if (lack.length === 0) return null;
  // A need nothing here meets is the whole note; the rest would not help.
  const out = lack.find((need) => need.made(shape) === null);
  const said = out ? [out] : lack;
  return `${TYPE_WORDS[type]}: ${said.map((need) => need.change(shape)).join(" and ")}`;
}

// The change to Over that alone draws a shape as a type, where Over is all
// it lacks.
export function overFor(type: ChartType, shape: Shape): "now" | "every" | null {
  const lack = lacking(type, shape);
  const [only] = lack;
  return lack.length === 1 ? (only?.over?.(shape) ?? null) : null;
}

// The types a shape may be drawn as, in the order offered.
export function typesFor(shape: Shape): ChartType[] {
  return TYPES.filter((type) => lacking(type, shape).length === 0);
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
  if (!b || b.last === 1) return "Set Over on this layer too.";
  if ((first.by?.length ?? 0) > 1) return "Can't add layers to a chart split into panels.";
  if ((layer.by?.length ?? 0) > 1) return "A layer can have one breakdown at most.";
  if (a.unit !== b.unit) return `Use every ${a.unit} here, like the first query.`;
  if ((a.since ?? "") !== (b.since ?? "") || (a.last ?? 0) !== (b.last ?? 0)) {
    return "Use the same date range as the first query.";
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
