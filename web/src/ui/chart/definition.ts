// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { type ChartType, TYPES } from "../builder";

// A chart as one definition: the queries it draws, each with the type it is
// drawn as, and how it is displayed. Data is in the queries; everything else
// a chart shows is here, so a chart travels whole in its link and the builder
// opens exactly what a screen draws.

// One query of a chart: its text, the type it is drawn as, and the panel it
// is drawn in, counted from the top.
export type Layer = { q: string; show: ChartType | ""; panel?: number };

// A panel of a chart over time: its title, the name of its y axis, and
// whether its scale is fitted to what it spans rather than starting at zero.
type PanelDisplay = { title?: string; axis?: string; fit?: boolean };

// How one series is displayed, keyed by the name of its column, or by the
// value of its breakdown: its color, whether it is drawn below zero, as a
// running total, dashed or dotted, labeled with its last count at its end,
// in a panel other than its query's, or not drawn at all and listed in the
// table alone.
export type SeriesDisplay = {
  color?: Color;
  panel?: number;
  below?: boolean;
  running?: boolean;
  line?: "dashed" | "dotted";
  end?: boolean;
  hidden?: boolean;
};

// The colors a series may take: the page's tokens, so a chart follows the
// theme and a link carries no style of its own.
export const COLORS = [
  "accent",
  "ink",
  "muted",
  "faint",
  "ok",
  "wait",
  "sev-critical",
  "sev-high",
  "sev-medium",
  "sev-low",
  "series-1",
  "series-2",
  "series-3",
  "series-4",
  "series-5",
  "series-6",
  "series-7",
  "series-8",
] as const;
export type Color = (typeof COLORS)[number];

// A color the display names, as the page's token.
export function token(color: Color): string {
  return `var(--${color})`;
}

// What a chart shows besides its data.
export type Display = {
  // The heading the chart is drawn under.
  title?: string;
  // The panels of a chart over time, top to bottom.
  panels?: PanelDisplay[];
  // Each series displayed otherwise than by default.
  series?: Record<string, SeriesDisplay>;
  // The series drawn first, in this order, before the rest in the answer's.
  order?: string[];
  // The columns marked as a dashed rule on the period where they count
  // anything, with their count on hover, rather than drawn as a series.
  marks?: string[];
  // Whether the analyzer changes an answer notes are marked as rules.
  changes?: boolean;
  // Whether the chart starts at the first period counting anything, rather
  // than at the first period asked.
  fromFirst?: boolean;
  // Whether the table of the answers carries a column of what each period's
  // marks say.
  marksColumn?: boolean;
  // Whether a count in the table links to the list of what it counts.
  links?: boolean;
};

// A whole chart.
export type Definition = { layers: Layer[]; display: Display };

// The most panels a chart over time is drawn in.
export const MOST_PANELS = 4;

// The most text a display holds in a link, so a link stays a link.
const DISPLAY_LIMIT = 4096;

// A display as its link carries it: compact JSON, nothing where it holds
// nothing.
export function displayText(display: Display): string {
  const kept = sanitized(display);
  return Object.keys(kept).length === 0 ? "" : JSON.stringify(kept);
}

// Whether a display fits in a link. The form refuses an edit past it, since
// a display read back past the bound is dropped whole.
export function fitsInLink(display: Display): boolean {
  return displayText(display).length <= DISPLAY_LIMIT;
}

// A display read back from a link. Anything it does not know is left out,
// so a link edited by hand cannot carry what no form offers.
export function displayOf(text: string | null | undefined): Display {
  if (!text || text.length > DISPLAY_LIMIT) return {};
  try {
    return sanitized(JSON.parse(text) as unknown);
  } catch {
    return {};
  }
}

// A series is keyed by its value, which a scan or a tag may spell any way;
// only its length is bounded.
const MOST_KEY = 200;

function named(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= MOST_KEY;
}

// Text as typed, a space at either end included, since each keystroke is
// read back from the link; only text of spaces alone is nothing.
function words(value: unknown, most = 120): string | undefined {
  return typeof value === "string" && value.trim() !== "" ? value.slice(0, most) : undefined;
}

// The style a display gives a series, nothing where it names none. Read as
// the display's own, since a key may be any value, "constructor" included.
export function styleOf(display: Display, key: string): SeriesDisplay {
  return display.series && Object.hasOwn(display.series, key) ? (display.series[key] ?? {}) : {};
}

// The words a breakdown's value is shown by: its column's label, read as the
// column's own, or the value itself.
export function labelOf(
  column: { labels?: Record<string, string> } | undefined,
  value: string,
): string {
  const labels = column?.labels;
  return labels && Object.hasOwn(labels, value) ? (labels[value] ?? value) : value;
}

function flag(value: unknown): true | undefined {
  return value === true ? true : undefined;
}

function compact<T extends object>(value: T): T {
  return Object.fromEntries(Object.entries(value).filter(([, each]) => each !== undefined)) as T;
}

function seriesOf(value: unknown): SeriesDisplay | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const v = value as Record<string, unknown>;
  const out = compact<SeriesDisplay>({
    color: COLORS.find((each) => each === v.color),
    panel:
      typeof v.panel === "number" &&
      Number.isInteger(v.panel) &&
      v.panel >= 0 &&
      v.panel < MOST_PANELS
        ? v.panel
        : undefined,
    below: flag(v.below),
    running: flag(v.running),
    line: v.line === "dashed" || v.line === "dotted" ? v.line : undefined,
    end: flag(v.end),
    hidden: flag(v.hidden),
  });
  return Object.keys(out).length === 0 ? undefined : out;
}

function panelOf(value: unknown): PanelDisplay {
  if (typeof value !== "object" || value === null) return {};
  const v = value as Record<string, unknown>;
  return compact<PanelDisplay>({
    title: words(v.title),
    axis: words(v.axis, 60),
    fit: flag(v.fit),
  });
}

// A display with only what it knows, each value checked.
function sanitized(value: unknown): Display {
  if (typeof value !== "object" || value === null) return {};
  const v = value as Record<string, unknown>;
  const series = Object.fromEntries(
    Object.entries(typeof v.series === "object" && v.series !== null ? v.series : {})
      .filter(([name]) => named(name))
      .map(([name, each]) => [name, seriesOf(each)] as const)
      .filter((entry): entry is [string, SeriesDisplay] => entry[1] !== undefined),
  );
  const panels = Array.isArray(v.panels) ? v.panels.slice(0, MOST_PANELS).map(panelOf) : [];
  const names = (list: unknown) => (Array.isArray(list) ? list.filter(named) : []);
  const marks = names(v.marks);
  const order = names(v.order);
  return compact<Display>({
    title: words(v.title),
    panels: panels.some((panel) => Object.keys(panel).length > 0) ? panels : undefined,
    series: Object.keys(series).length > 0 ? series : undefined,
    order: order.length > 0 ? order : undefined,
    marks: marks.length > 0 ? marks : undefined,
    changes: flag(v.changes),
    fromFirst: flag(v.fromFirst),
    marksColumn: flag(v.marksColumn),
    links: flag(v.links),
  });
}

// The query parameters a chart travels in: each query's text, type and
// panel, in drawing order, then its display.
export function definitionParams(definition: Definition): URLSearchParams {
  const out = new URLSearchParams();
  for (const layer of definition.layers) {
    out.append("q", layer.q);
    out.append("show", layer.show);
    if (definition.layers.some((each) => (each.panel ?? 0) > 0)) {
      out.append("panel", String(layer.panel ?? 0));
    }
  }
  const display = displayText(definition.display);
  if (display) out.set("display", display);
  return out;
}

// The chart a link carries; a type missing at the end is left to the shape.
export function linkedDefinition(params: URLSearchParams): Definition {
  const shows = params.getAll("show");
  const panels = params.getAll("panel");
  return {
    layers: params.getAll("q").map((q, i) => {
      const show = TYPES.find((type) => type === shows[i]) ?? "";
      const panel = Number(panels[i] ?? 0);
      return {
        q,
        show,
        ...(Number.isInteger(panel) && panel > 0 && panel < MOST_PANELS ? { panel } : {}),
      };
    }),
    display: displayOf(params.get("display")),
  };
}
