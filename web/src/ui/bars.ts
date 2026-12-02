// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import {
  type ChartOption,
  type Paint,
  type Series,
  EDGES,
  briefAxis,
  frame,
  namedAxis,
  zoom,
} from "./chartbase";
import { type Result, counts, values } from "./result";
import type { StackPart } from "./stack";

// A count at each release or build, side by side, every one named under the
// axis. Bars rather than a line: a release is a frozen point, and a line
// between two draws a path nothing traveled. The gap between two releases is
// months on a calendar and one step here, which is the reason the axis exists.
// The order is the server's, so the bars do not move between requests.

type BarNotes = { parts: StackPart[] };

export type BarResult = Result<BarNotes>;

// The plot and where its slider sits, in pixels.
const BARS = { top: 30, plot: 130, slider: 196, height: 226 } as const;

// The chart's option, from the result, the page's token values and whether
// it is drawn for paper. A part stacks on the one before it, or stands beside
// it where grouped; a lone part with nothing in it still draws a sliver, so
// its release is visibly there. The steps are the first column, whatever it
// names.
export function barsOption(
  bars: BarResult,
  paint: Paint,
  paper = false,
  grouped = false,
  area = false,
): ChartOption {
  const names = values(bars, bars.columns[0]?.name ?? "").map(String);
  const lone = bars.notes.parts.length === 1;
  // As an area, the parts stack between evenly spaced steps, each step a
  // value of the first breakdown, such as a release.
  const series: Series[] = bars.notes.parts.map((part) =>
    area
      ? {
          type: "line",
          name: part.label,
          stack: "total",
          showSymbol: names.length === 1,
          color: paint(part.color),
          lineStyle: { width: 1, color: paint(part.color) },
          areaStyle: { color: paint(part.color), opacity: 0.5 },
          data: counts(bars, part.key),
        }
      : {
          type: "bar",
          name: part.label,
          ...(grouped ? {} : { stack: "total" }),
          barMaxWidth: 48,
          ...(lone ? { barMinHeight: 1 } : {}),
          color: paint(part.color),
          data: counts(bars, part.key),
        },
  );
  return {
    ...frame(paint, BARS.top, paper),
    grid: { top: BARS.top, height: BARS.plot, ...EDGES, outerBoundsMode: "none" },
    xAxis: namedAxis(0, names, paint, !area),
    yAxis: briefAxis(0, paint),
    dataZoom: zoom([0], BARS.slider, paint, paper, true),
    series,
  };
}
