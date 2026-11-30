// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import {
  type ChartOption,
  type Paint,
  type Series,
  EDGES,
  barSpan,
  briefAxis,
  datesClear,
  datesWritten,
  dayAxis,
  dayOf,
  frame,
  namedAxis,
  zoom,
} from "./chartbase";
import { type Result, counts, result, values } from "./result";
import { BANDS, BAND_WORDS, COLORS, folded } from "./severities";
import { type Step, settled } from "./trend";

// A total split into parts over time, stacked so the top edge is the total and
// each band a part's share of it. A flat total with a rising critical share is
// getting worse, and one line cannot show that.

// One part of a stacked chart: the key each row counts it under, the words
// the legend and hover name it by, and the token it is drawn in.
export type StackPart = { key: string; label: string; color: string };

type StackNotes = { parts: StackPart[] };

export type StackResult = Result<StackNotes>;

// Rows over days, or over named steps such as releases, as a result: the day
// or the name, then a count per part.
export function stackResult(
  rows: ({ at?: string; label?: string } & Record<string, number | string | undefined>)[],
  parts: StackPart[],
): StackResult {
  const named = rows.length > 0 && rows.every((row) => row.label !== undefined);
  return result(
    [named ? { name: "step", type: "text" } : { name: "day", type: "date" }],
    parts.map((part) => ({ name: part.key, type: "count" as const })),
    rows.map((row) => [
      (named ? row.label : row.at) ?? "",
      ...parts.map((part) => {
        const count = row[part.key];
        return typeof count === "number" ? count : 0;
      }),
    ]),
    { parts },
  );
}

// The severity bands as parts, in the ladder's order and tokens.
export const SEVERITY_PARTS: StackPart[] = BANDS.map((band) => ({
  key: band,
  label: BAND_WORDS[band],
  color: COLORS[band],
}));

// Open by severity over the trend's steps, from the first holding anything,
// each band folded the way the server ranks it. A step carrying a label, as a
// release does, is named by it.
export function mixResult(points: (Step & { at?: string; label?: string })[]): StackResult {
  return stackResult(
    settled(points).map((p) => ({
      at: p.at,
      ...(p.label !== undefined ? { label: p.label } : {}),
      ...folded(p.by_severity ?? {}),
    })),
    SEVERITY_PARTS,
  );
}

// What the chart shows, for a screen reader: each part at the last step.
export function stackLabel(stack: StackResult, what: string): string {
  const steps = stack.rows.length;
  const parts = stack.notes.parts
    .map((part) => `${part.label} ${(counts(stack, part.key).at(-1) ?? 0).toLocaleString()}`)
    .join(", ");
  return `${what} over ${steps} steps; at the last, ${parts}`;
}

// The plot and where its slider sits, in pixels.
export const STACKED = { top: 30, plot: 130, slider: 186, height: 216 } as const;

// The chart's option, from the result, whether its days sit to scale in time
// as build dates do, the page's token values, and whether it is drawn for
// paper. Steps named rather than
// dated sit evenly, each named under the axis.
export function stackOption(
  stack: StackResult,
  timed: boolean,
  paint: Paint,
  paper = false,
): ChartOption {
  const named = stack.columns[0]?.type === "text";
  const steps = values(stack, named ? "step" : "day");
  const days = named ? [] : steps.map((day) => dayOf(String(day)));
  const at = (i: number) => (named ? i : days[i]);
  // One day is spread across a day of axis, so it has somewhere to sit.
  const { min, max } =
    days.length === 1 ? barSpan(days) : { min: days[0] ?? 0, max: days.at(-1) ?? 0 };
  const series: Series[] = stack.notes.parts.map((part) => {
    const column = counts(stack, part.key);
    return {
      type: "line",
      name: part.label,
      stack: "total",
      showSymbol: steps.length === 1,
      symbolSize: 5,
      color: paint(part.color),
      lineStyle: { width: 1, color: paint(part.color) },
      areaStyle: { color: paint(part.color), opacity: 0.5 },
      data: named ? column : column.map((count, i) => [at(i), count]),
    };
  });
  return {
    ...frame(paint, STACKED.top, paper),
    grid: { top: STACKED.top, height: STACKED.plot, ...EDGES, outerBoundsMode: "none" },
    xAxis: named
      ? namedAxis(0, steps.map(String), paint)
      : dayAxis(0, min, max, timed ? datesClear(days, min, max) : datesWritten(days), paint),
    yAxis: briefAxis(0, paint),
    dataZoom: zoom([0], STACKED.slider, paint, paper, named),
    series,
  };
}
