// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Body } from "../api/client";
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
import { type Result, counts, result, values } from "./result";
import { folded } from "./severities";
import { SEVERITY_PARTS, type StackPart } from "./stack";

// A count at each release or build, side by side, every one named under the
// axis. Bars rather than a line: a release is a frozen point, and a line
// between two draws a path nothing traveled. The gap between two releases is
// months on a calendar and one step here, which is the reason the axis exists.
// The order is the server's, so the bars do not move between requests.

type BarNotes = { parts: StackPart[] };

export type BarResult = Result<BarNotes>;

// The server's own shape of a release in a product's comparison.
type Release = Body<"ReleaseBody">;

// Releases as a result: the name, then the one count each shipped with.
export function releasesResult(
  points: { branch_or_tag?: string; branch_or_tag_name?: string; open?: number }[],
  counted: string,
): BarResult {
  return result(
    [{ name: "release", type: "text" }],
    [{ name: "open", type: "count" }],
    points.map((point) => [point.branch_or_tag_name || point.branch_or_tag || "", point.open ?? 0]),
    { parts: [{ key: "open", label: counted, color: "var(--accent)" }] },
  );
}

// Builds as a result: the build by its branch or tag and variant, then open
// by severity band, folded the way the server ranks it.
export function acrossResult(releases: Release[]): BarResult {
  return result(
    [{ name: "release", type: "text" }],
    SEVERITY_PARTS.map((part) => ({ name: part.key, type: "count" as const })),
    releases.map((release) => {
      const bands = folded(release.by_severity ?? {});
      return [
        [release.branch_or_tag, release.variant].filter(Boolean).join(" · "),
        ...SEVERITY_PARTS.map((part) => bands[part.key] ?? 0),
      ];
    }),
    { parts: SEVERITY_PARTS },
  );
}

// What the chart shows, for a screen reader: each release and its total.
export function barsLabel(bars: BarResult, what: string): string {
  const names = values(bars, bars.columns[0]?.name ?? "");
  const totals = names.map((_, i) =>
    bars.notes.parts.reduce((sum, part) => sum + (counts(bars, part.key)[i] ?? 0), 0),
  );
  return `${what} in each release: ${names
    .map((name, i) => `${String(name)} ${(totals[i] ?? 0).toLocaleString()}`)
    .join(", ")}`;
}

// The plot and where its slider sits, in pixels.
export const BARS = { top: 30, plot: 130, slider: 196, height: 226 } as const;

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
): ChartOption {
  const names = values(bars, bars.columns[0]?.name ?? "").map(String);
  const lone = bars.notes.parts.length === 1;
  const series: Series[] = bars.notes.parts.map((part) => ({
    type: "bar",
    name: part.label,
    ...(grouped ? {} : { stack: "total" }),
    barMaxWidth: 48,
    ...(lone ? { barMinHeight: 1 } : {}),
    color: paint(part.color),
    data: counts(bars, part.key),
  }));
  return {
    ...frame(paint, BARS.top, paper),
    grid: { top: BARS.top, height: BARS.plot, ...EDGES, outerBoundsMode: "none" },
    xAxis: namedAxis(0, names, paint),
    yAxis: briefAxis(0, paint),
    dataZoom: zoom([0], BARS.slider, paint, paper, true),
    series,
  };
}
