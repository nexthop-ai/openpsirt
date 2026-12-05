// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { type ChartOption, type Paint, encoded, frame } from "./chartbase";
import { type Result, counts, values } from "./result";
import { SEVERITY_PARTS, type StackPart } from "./stack";

// The open count right now, by severity band, as a ring. A ring on its own
// says what somebody already knows, so the legend beside it carries each
// band's count.

export type RingResult = Result<Record<string, never>>;

// The most characters of a name the legend's column holds at its full width.
const LEGEND_NAME = 11;

// The layout's measures in pixels. The legend's padding, mark and the gap
// after the mark are the library's own, so the count's right edge can be
// worked out before drawing.
const EDGE = 4; // left of the ring
const RING_GAP = 14; // between the ring and the legend
const RING_MOST = 66; // the ring's outer radius with room for all of it
const RING_LEAST = 18; // the smallest ring drawn
const HOLE = 42 / 66; // the hole's share of the ring's radius
const LEGEND_PAD = 5;
const MARK = 14;
const MARK_GAP = 5;
const BAND = 70; // the name column at its full width
const COUNT = 56;

// The legend's width less its name column.
const LEGEND_REST = LEGEND_PAD + MARK + MARK_GAP + COUNT + LEGEND_PAD;

// Narrower than this, the legend sits under the ring: beside it, the ring
// and the name column would both be cut down.
const STACKED_BELOW = 240;
// Stacked, the ring's outer radius, its center from the top, the gap above
// the legend, and the gap between entries, which fit the chart's 150 pixels.
const STACKED_RADIUS = 26;
const STACKED_TOP = 30;
const STACKED_GAP = 6;
const STACKED_ITEM_GAP = 4;

type RingLayout = {
  // The ring's center from the left and from the top, and its outer radius.
  center: number;
  middle: number | string;
  radius: number;
  // Where the legend starts from the left and from the top, the widths of
  // its name and count columns, and the gap between its entries.
  legend: number;
  top: number | string;
  band: number;
  count: number;
  itemGap: number;
};

// The ring and its legend laid out across a width. The counts are what the
// legend is for, so beside the ring, the ring shrinks first, then the name
// column; in a panel narrower than STACKED_BELOW the legend goes under a
// small ring, names and counts whole. With no width given, everything is
// drawn at its full size.
function ringLayout(width = Infinity): RingLayout {
  if (width < STACKED_BELOW) {
    const band = Math.max(0, Math.min(BAND, width - LEGEND_REST));
    return {
      center: Math.round(width / 2),
      middle: STACKED_TOP,
      radius: STACKED_RADIUS,
      legend: Math.max(0, Math.floor((width - band - LEGEND_REST) / 2)),
      top: STACKED_TOP + STACKED_RADIUS + STACKED_GAP,
      band,
      count: COUNT,
      itemGap: STACKED_ITEM_GAP,
    };
  }
  const spare = Math.floor((width - EDGE - RING_GAP - BAND - LEGEND_REST) / 2);
  const radius = Math.max(RING_LEAST, Math.min(RING_MOST, spare));
  const legend = EDGE + 2 * radius + RING_GAP;
  const band = Math.max(0, Math.min(BAND, width - legend - LEGEND_REST));
  return {
    center: EDGE + radius,
    middle: "50%",
    radius,
    legend,
    top: "middle",
    band,
    count: COUNT,
    itemGap: 8,
  };
}

// A name as the legend's rich text takes it, cut to its column. Braces and
// the bar mark up a style, and a name comes from a scan, so each is swapped
// for a full-width form that reads the same and marks up nothing.
function plain(name: string, band: number): string {
  const most = Math.max(1, Math.floor((band / BAND) * LEGEND_NAME));
  const short = name.length > most ? `${name.slice(0, most - 1)}…` : name;
  return short.replace(
    /[{}|]/g,
    (mark) => ({ "{": "\uFF5B", "}": "\uFF5D", "|": "\uFF5C" })[mark] ?? mark,
  );
}

// One entry of the hover readout on a slice.
type Hovered = { marker?: unknown; name?: string; value?: unknown; percent?: number };

// The chart's option, from the result, the page's token values, whether it is
// drawn for paper, the parts it draws and the width it is drawn at: the ring
// at the left, or above in a narrow panel, the legend with each part's count
// beside it. The parts are the
// severity bands unless the caller names others.
export function ringOption(
  ring: RingResult,
  paint: Paint,
  paper = false,
  parts: StackPart[] = SEVERITY_PARTS,
  width?: number,
): ChartOption {
  const at = ringLayout(width);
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
      top: at.top,
      left: at.legend,
      padding: LEGEND_PAD,
      itemWidth: MARK,
      itemGap: at.itemGap,
      textStyle: {
        ...text,
        rich: {
          band: { ...text, width: at.band },
          n: { ...text, width: at.count, align: "right", fontWeight: 600 },
        },
      },
      formatter: (band: string) =>
        `{band|${plain(band, at.band)}}{n|${(count.get(band) ?? 0).toLocaleString()}}`,
    },
    // Nothing to zoom, so the one control is the image, in the top left
    // corner the ring leaves empty, clear of the counts.
    toolbox: {
      ...(base.toolbox as object),
      left: 0,
      right: "auto",
      feature: {
        saveAsImage: { title: "Save image", backgroundColor: paint("var(--surface)") },
      },
    },
    series: [
      {
        type: "pie",
        name: "Open",
        center: [at.center, at.middle],
        radius: [Math.round(at.radius * HOLE), at.radius],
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
