// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { type KeyboardEvent, useEffect, useRef, useState } from "react";
import { BarChart, HeatmapChart, LineChart, PieChart } from "echarts/charts";
import {
  DataZoomInsideComponent,
  DataZoomSliderComponent,
  GraphicComponent,
  GridComponent,
  LegendScrollComponent,
  MarkLineComponent,
  TitleComponent,
  ToolboxComponent,
  TooltipComponent,
  VisualMapComponent,
} from "echarts/components";
import { init, use as register, type ECharts } from "echarts/core";
import { SVGRenderer } from "echarts/renderers";
import type { ChartOption, Paint } from "./chartbase";
import type { Hit } from "./chart/counted";

// A chart drawn by ECharts from an option built by a pure function.
//
// The SVG renderer, so a printed page is sharp and a test's DOM holds what was
// drawn. Imported module by module, so only the parts drawn are bundled.

register([
  BarChart,
  DataZoomInsideComponent,
  DataZoomSliderComponent,
  GraphicComponent,
  GridComponent,
  HeatmapChart,
  LegendScrollComponent,
  LineChart,
  MarkLineComponent,
  PieChart,
  SVGRenderer,
  TitleComponent,
  ToolboxComponent,
  TooltipComponent,
  VisualMapComponent,
]);

// The width drawn at where the container has none to measure, as in a test.
const UNMEASURED = 560;

// The page's value for each token, read from the root element as it stands.
function painter(root: Element): Paint {
  const style = getComputedStyle(root);
  return (token) => {
    const name = /^var\((--[\w-]+)\)$/.exec(token)?.[1];
    return (name && style.getPropertyValue(name).trim()) || token;
  };
}

// The width a chart is drawn at on paper: Letter and A4 less the page margins,
// at the 96 pixels an inch a browser prints at. A chart keeps the pixel width
// it was drawn at, so one drawn on a wide screen runs off the page.
const PAPER_WIDTH = 680;

// Calls back when the look switches on the root element, which following the
// operating system also does.
function watchLook(changed: () => void): () => void {
  const observer = new MutationObserver(changed);
  observer.observe(document.documentElement, { attributes: true, attributeFilter: ["data-look"] });
  return () => observer.disconnect();
}

// Calls back as the page goes to paper and comes back. Both the print events
// and the print media query, since browsers differ in which they send; a
// repeat of either is harmless to the caller.
function watchPrint(toPaper: () => void, back: () => void): () => void {
  let print: MediaQueryList | undefined;
  const moved = (event: MediaQueryListEvent) => (event.matches ? toPaper() : back());
  try {
    print = window.matchMedia("print");
    print.addEventListener("change", moved);
  } catch {
    // A browser without media queries still sends the print events.
  }
  window.addEventListener("beforeprint", toPaper);
  window.addEventListener("afterprint", back);
  return () => {
    print?.removeEventListener("change", moved);
    window.removeEventListener("beforeprint", toPaper);
    window.removeEventListener("afterprint", back);
  };
}

// What a reader set on the drawn chart: the zoom and the series switched off.
type Reading = { start?: number; end?: number; selected?: Record<string, boolean> };

function readingOf(drawn: ECharts): Reading {
  const option = drawn.getOption() as {
    dataZoom?: { start?: number; end?: number }[];
    legend?: { selected?: Record<string, boolean> }[];
  };
  return {
    start: option.dataZoom?.[0]?.start,
    end: option.dataZoom?.[0]?.end,
    // A chart of several panels has a legend each, so what is switched off
    // is read from all of them.
    selected: option.legend?.some((legend) => legend.selected)
      ? Object.assign({}, ...(option.legend ?? []).map((legend) => legend.selected ?? {}))
      : undefined,
  };
}

function restore(drawn: ECharts, reading: Reading) {
  if (reading.selected) {
    const legends = (drawn.getOption() as { legend?: unknown[] }).legend?.length || 1;
    drawn.setOption({
      legend: Array.from({ length: legends }, () => ({ selected: reading.selected })),
    });
  }
  if (reading.start !== undefined && reading.end !== undefined) {
    drawn.dispatchAction({ type: "dataZoom", start: reading.start, end: reading.end });
  }
}

// A series' points as the chart holds them, by its place.
type Held = { id?: string; name?: string; type?: string; data?: unknown[] };

function heldSeries(drawn: ECharts): Held[] {
  return ((drawn.getOption() as { series?: Held[] }).series ?? []).map((each) => each ?? {});
}

// A series' points, none where it draws none.
function pointsOf(series: Held | undefined): unknown[] {
  return series?.data === undefined ? [] : series.data;
}

// The x a point sits at, where it is an [x, y] pair.
function xOf(point: unknown): number | undefined {
  return Array.isArray(point) && typeof point[0] === "number" ? point[0] : undefined;
}

// An axis as the chart holds it: its kind, and its categories where it
// has them.
type Axis = { type?: string; data?: unknown[] };

// The category at a place on an axis, where the axis holds categories.
function categoryAt(axis: Axis | undefined, at: unknown): string | undefined {
  if (axis?.type !== "category" || typeof at !== "number") return undefined;
  const each = axis.data?.[at];
  const name = (each as { value?: unknown } | null)?.value ?? each;
  return name === undefined || name === null ? undefined : String(name);
}

// A place on an axis as said: a category's name, a time's day, or the value.
function placeOn(axis: Axis | undefined, at: unknown): string {
  if (at === undefined || at === null) return "";
  const category = categoryAt(axis, at);
  if (category !== undefined) return category;
  if (typeof at === "number" && axis?.type === "time") {
    return new Date(at).toISOString().slice(0, 10);
  }
  return String(at);
}

// readout is a point as a key reaches it: its series, where it sits, and
// its count. A slice names itself; a heatmap cell is its column, its row
// and the count last; a bar on a category axis is the category.
function readout(drawn: ECharts, series: Held | undefined, index: number): string {
  const axes = drawn.getOption() as { xAxis?: Axis[]; yAxis?: Axis[] };
  const held = series as (Held & { xAxisIndex?: number; yAxisIndex?: number }) | undefined;
  const x = axes.xAxis?.[held?.xAxisIndex ?? 0];
  const y = axes.yAxis?.[held?.yAxisIndex ?? 0];
  const point = pointsOf(series)[index];
  const named = (point as { name?: unknown } | null)?.name;
  const value = (point as { value?: unknown } | null)?.value ?? point;
  const said = (part: unknown) => (part === undefined || part === null ? "" : String(part));
  let parts: string[];
  if (series?.type === "pie") {
    parts = [said(named), said(value)];
  } else if (series?.type === "heatmap" && Array.isArray(value)) {
    parts = [placeOn(x, value[0]), placeOn(y, value[1]), said(value[value.length - 1])];
  } else if (Array.isArray(value)) {
    parts = [placeOn(x, value[0]), said(value[value.length - 1])];
  } else {
    // A bare count sits at its place on whichever axis holds categories.
    const category = categoryAt(x, index) ?? categoryAt(y, index);
    parts = [said(named ?? category), said(value)];
  }
  return [series?.name ?? "", ...parts].filter((part) => part).join(", ");
}

// The point of a series nearest an x, for a click on a line between points.
function nearest(series: Held | undefined, x: number): number {
  let best = -1;
  let gap = Infinity;
  pointsOf(series).forEach((point, i) => {
    const at = xOf(point);
    if (at !== undefined && Math.abs(at - x) < gap) {
      gap = Math.abs(at - x);
      best = i;
    }
  });
  return best;
}

// The series a key steps through: those drawing points a count each.
function steppable(drawn: ECharts): number[] {
  return heldSeries(drawn).flatMap((each, i) =>
    (each.data?.length ?? 0) > 0 &&
    (each.id ||
      each.type === "pie" ||
      each.type === "heatmap" ||
      each.type === "bar" ||
      each.type === "line")
      ? [i]
      : [],
  );
}

// Lets a range be dragged across the x axis rather than panning it.
function draggable(drawn: ECharts) {
  drawn.setOption({ dataZoom: [{ moveOnMouseMove: false }] });
}

// How far the pointer moves, in pixels, before a press is a drag.
const DRAG = 6;

// The band a drag shades between two x positions, or none.
function shade(drawn: ECharts, between?: [number, number]) {
  if (!between) {
    drawn.setOption({ graphic: [{ id: "range", $action: "remove" }] });
    return;
  }
  const [a, b] = between;
  drawn.setOption({
    graphic: [
      {
        id: "range",
        type: "rect",
        silent: true,
        z: 100,
        shape: { x: Math.min(a, b), y: 0, width: Math.abs(b - a), height: drawn.getHeight() },
        style: { fill: painter(document.documentElement)("var(--accent)"), opacity: 0.12 },
      },
    ],
  });
}

export function EChart({
  build,
  label,
  height,
  onPick,
  onRange,
}: {
  // The option, from the page's token values, for the screen or for paper,
  // at the width drawn. Its identity says when the data changed, so a caller
  // keeps it stable between draws of the same data.
  build: (paint: Paint, paper: boolean, width: number) => ChartOption;
  // What the chart shows, for a screen reader.
  label: string;
  height: number;
  // Called with the point clicked, or chosen by key and Enter. Absent, the
  // chart is no control.
  onPick?: (hit: Hit) => void;
  // Called with the points of every series inside a range dragged across
  // the x axis. Absent, a drag pans.
  onRange?: (hits: Hit[]) => void;
}) {
  const host = useRef<HTMLDivElement>(null);
  const chart = useRef<ECharts | null>(null);
  const built = useRef(build);
  const picked = useRef(onPick);
  const ranged = useRef(onRange);
  // The point a key last moved to, by series and index.
  const cursor = useRef<{ series: number; index: number } | null>(null);
  // What a key last moved to, said to a screen reader: the image's own
  // readout is a tooltip inside it, which none reads.
  const [said, say] = useState("");
  useEffect(() => {
    picked.current = onPick;
    ranged.current = onRange;
  }, [onPick, onRange]);

  useEffect(() => {
    const at = host.current;
    if (!at) return;
    let paper: Reading | null = null;
    const size = () => ({ width: paper ? PAPER_WIDTH : at.clientWidth || UNMEASURED, height });
    const draw = () =>
      built.current(painter(document.documentElement), paper !== null, size().width);
    const drawn = init(at, null, { renderer: "svg", ...size() });
    chart.current = drawn;
    drawn.on("click", (params) => {
      const hit = params as {
        seriesIndex?: number;
        seriesId?: string;
        dataIndex?: number;
        event?: { offsetX?: number; offsetY?: number };
      };
      if (dragged || !picked.current || hit.seriesIndex === undefined) return;
      let index = hit.dataIndex ?? -1;
      // A click on a line or its area between points names the nearest.
      if (index < 0 && hit.event?.offsetX !== undefined) {
        const [x] = drawn.convertFromPixel({ seriesIndex: hit.seriesIndex }, [
          hit.event.offsetX,
          hit.event.offsetY ?? 0,
        ]) as number[];
        if (x !== undefined) index = nearest(heldSeries(drawn)[hit.seriesIndex], x);
      }
      if (index < 0) return;
      // A click on a line carries no series id, so it is read from the series.
      picked.current({
        seriesIndex: hit.seriesIndex,
        seriesId: hit.seriesId ?? heldSeries(drawn)[hit.seriesIndex]?.id,
        dataIndex: index,
      });
    });
    // A drag across the plot: where it started, and whether it went far
    // enough to be one, which the click its release sends then ignores.
    let pressed: number | null = null;
    let dragged = false;
    const zr = drawn.getZr();
    zr.on("mousedown", (event) => {
      dragged = false;
      // A press on the slider, a legend or the toolbox is no range, and a
      // touch scrolls the page.
      const touched = (event.event as Event | undefined)?.type === "touchstart";
      pressed =
        ranged.current &&
        !touched &&
        drawn.containPixel({ gridIndex: "all" }, [event.offsetX, event.offsetY])
          ? event.offsetX
          : null;
    });
    zr.on("mousemove", (event) => {
      if (pressed === null || Math.abs(event.offsetX - pressed) < DRAG) return;
      dragged = true;
      shade(drawn, [pressed, event.offsetX]);
    });
    zr.on("mouseup", (event) => {
      const start = pressed;
      pressed = null;
      if (start === null || !dragged) return;
      shade(drawn);
      const [from, to] = [start, event.offsetX].map(
        (x) => drawn.convertFromPixel({ xAxisIndex: 0 }, x) as number,
      );
      if (!ranged.current || from === undefined || to === undefined) return;
      const hits = heldSeries(drawn).flatMap((series, seriesIndex) =>
        series.id
          ? pointsOf(series).flatMap((point, dataIndex) => {
              const x = xOf(point);
              return x !== undefined && x >= Math.min(from, to) && x <= Math.max(from, to)
                ? [{ seriesIndex, seriesId: series.id, dataIndex }]
                : [];
            })
          : [],
      );
      if (hits.length > 0) ranged.current(hits);
    });
    // Merged into what is drawn, an option turns panning back on, so a chart
    // taking ranges takes them again after each.
    const merged = () => {
      drawn.setOption(draw());
      if (ranged.current) draggable(drawn);
    };
    // A change of look keeps the zoom and the series switched off: the
    // option is merged into what is drawn, and only its colors differ.
    const unwatchLook = watchLook(merged);
    // Paper takes the light tokens, the whole span, every series and no
    // controls, at a width the page holds; what the reader had set comes back
    // with the screen.
    const unwatchPrint = watchPrint(
      () => {
        if (paper) return;
        paper = readingOf(drawn);
        drawn.resize(size());
        drawn.setOption(draw(), { notMerge: true });
      },
      () => {
        if (!paper) return;
        const reading = paper;
        paper = null;
        drawn.resize(size());
        drawn.setOption(draw(), { notMerge: true });
        if (ranged.current) draggable(drawn);
        restore(drawn, reading);
      },
    );
    let resized: ResizeObserver | undefined;
    if (typeof ResizeObserver !== "undefined") {
      // A new width builds the option again, merged as for a change of look,
      // so a chart laid out from its width, as the ring is, follows it.
      resized = new ResizeObserver(() => {
        const was = drawn.getWidth();
        drawn.resize(size());
        if (drawn.getWidth() !== was) merged();
      });
      resized.observe(at);
    }
    return () => {
      unwatchLook();
      unwatchPrint();
      resized?.disconnect();
      chart.current = null;
      drawn.dispose();
    };
  }, [height]);

  useEffect(() => {
    built.current = build;
    // New data replaces what was drawn whole, so a series no longer present
    // is not left behind.
    const drawn = chart.current;
    drawn?.setOption(build(painter(document.documentElement), false, drawn.getWidth()), {
      notMerge: true,
    });
    cursor.current = null;
    if (drawn && ranged.current) draggable(drawn);
  }, [build, height]);

  // A key moves along a series and between series, showing each point's
  // readout, and Enter opens the point as a click does.
  const stepped = (event: KeyboardEvent<HTMLDivElement>) => {
    const drawn = chart.current;
    if (!drawn || !picked.current) return;
    const all = steppable(drawn);
    if (all.length === 0) return;
    const held = heldSeries(drawn);
    const was = cursor.current ?? {
      series: all[0] ?? 0,
      index: Math.max(0, (held[all[0] ?? 0]?.data?.length ?? 1) - 1),
    };
    const place = Math.max(0, all.indexOf(was.series));
    let next: { series: number; index: number };
    switch (event.key) {
      case "ArrowLeft":
        next = { ...was, index: Math.max(0, was.index - 1) };
        break;
      case "ArrowRight":
        next = {
          ...was,
          index: Math.min((held[was.series]?.data?.length ?? 1) - 1, was.index + 1),
        };
        break;
      case "ArrowUp":
      case "ArrowDown": {
        const series =
          all[Math.min(all.length - 1, Math.max(0, place + (event.key === "ArrowUp" ? -1 : 1)))] ??
          was.series;
        next = { series, index: Math.min((held[series]?.data?.length ?? 1) - 1, was.index) };
        break;
      }
      case "Enter":
      case " ":
        event.preventDefault();
        if (cursor.current) {
          picked.current({
            seriesIndex: was.series,
            seriesId: held[was.series]?.id,
            dataIndex: was.index,
          });
        }
        return;
      default:
        return;
    }
    event.preventDefault();
    cursor.current = next;
    drawn.dispatchAction({ type: "showTip", seriesIndex: next.series, dataIndex: next.index });
    say(readout(drawn, held[next.series], next.index));
  };

  return (
    <>
      <div
        ref={host}
        className={onPick ? "echart picks" : "echart"}
        role="img"
        aria-label={label}
        style={{ height }}
        {...(onPick
          ? {
              tabIndex: 0,
              "aria-keyshortcuts": "ArrowLeft ArrowRight ArrowUp ArrowDown Enter",
              onKeyDown: stepped,
              onBlur: () => {
                cursor.current = null;
                say("");
                chart.current?.dispatchAction({ type: "hideTip" });
              },
            }
          : {})}
      />
      {onPick && (
        <span className="echart-said" aria-live="polite">
          {said}
        </span>
      )}
    </>
  );
}
