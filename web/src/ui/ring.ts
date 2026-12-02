// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { type ChartOption, type Paint, encoded, frame } from "./chartbase";
import { type Result, counts, result, values } from "./result";
import { folded } from "./severities";
import { SEVERITY_PARTS, type StackPart } from "./stack";

// The open count right now, by severity band, as a ring. A ring on its own
// says what somebody already knows, so the legend beside it carries each
// band's count.

export type RingResult = Result<Record<string, never>>;

// The bands something is open in, folded the way the server ranks them, each
// with its count.
export function ringResult(bySeverity: Record<string, number>): RingResult {
  const bands = folded(bySeverity);
  return result(
    [{ name: "band", type: "text" }],
    [{ name: "open", type: "count" }],
    SEVERITY_PARTS.filter((part) => (bands[part.key] ?? 0) > 0).map((part) => [
      part.label,
      bands[part.key] ?? 0,
    ]),
    {},
  );
}

// What the chart shows, for a screen reader: each band and its count.
export function ringLabel(ring: RingResult): string {
  const open = counts(ring, "open");
  return `Open issues by severity: ${values(ring, "band")
    .map((band, i) => `${String(band)} ${(open[i] ?? 0).toLocaleString()}`)
    .join(", ")}`;
}

export const RING_HEIGHT = 150;

// The most characters of a name the legend's column holds.
const LEGEND_NAME = 11;

// A name as the legend's rich text takes it, cut to its column. Braces and
// the bar mark up a style, and a name comes from a scan, so each is swapped
// for a full-width form that reads the same and marks up nothing.
function plain(name: string): string {
  const short = name.length > LEGEND_NAME ? `${name.slice(0, LEGEND_NAME - 1)}…` : name;
  return short.replace(
    /[{}|]/g,
    (mark) => ({ "{": "\uFF5B", "}": "\uFF5D", "|": "\uFF5C" })[mark] ?? mark,
  );
}

// One entry of the hover readout on a slice.
type Hovered = { marker?: unknown; name?: string; value?: unknown; percent?: number };

// The chart's option, from the result, the page's token values, whether it is
// drawn for paper, and the parts it draws: the ring at the left, the legend
// with each part's count beside it. The parts are the severity bands unless
// the caller names others.
export function ringOption(
  ring: RingResult,
  paint: Paint,
  paper = false,
  parts: StackPart[] = SEVERITY_PARTS,
): ChartOption {
  const bands = values(ring, "band").map(String);
  const open = counts(ring, "open");
  const count = new Map(bands.map((band, i) => [band, open[i] ?? 0]));
  const color = new Map(parts.map((part) => [part.label, paint(part.color)]));
  const base = frame(paint, 0, paper);
  const text = { color: paint("var(--ink)"), fontFamily: paint("var(--font)"), fontSize: 12 };
  return {
    ...base,
    tooltip: {
      ...(base.tooltip as object),
      trigger: "item",
      formatter: (params: unknown) => {
        const slice = params as Hovered;
        const value = typeof slice.value === "number" ? slice.value.toLocaleString() : "";
        return `${String(slice.marker ?? "")}${encoded(slice.name ?? "")} <b>${value}</b> (${slice.percent ?? 0}%)`;
      },
    },
    legend: {
      ...(base.legend as object),
      type: bands.length > 5 ? "scroll" : "plain",
      orient: "vertical",
      top: "middle",
      left: 150,
      itemGap: 8,
      textStyle: {
        ...text,
        rich: {
          band: { ...text, width: 70 },
          n: { ...text, width: 56, align: "right", fontWeight: 600 },
        },
      },
      formatter: (band: string) =>
        `{band|${plain(band)}}{n|${(count.get(band) ?? 0).toLocaleString()}}`,
    },
    // Nothing to zoom, so the one control is the image.
    toolbox: {
      ...(base.toolbox as object),
      feature: {
        saveAsImage: { title: "Save image", backgroundColor: paint("var(--surface)") },
      },
    },
    series: [
      {
        type: "pie",
        name: "Open",
        center: [70, "50%"],
        radius: [42, 66],
        padAngle: 1,
        label: { show: false },
        data: bands.map((band, i) => ({
          name: band,
          value: open[i] ?? 0,
          itemStyle: { color: color.get(band) },
        })),
      },
    ],
  };
}
