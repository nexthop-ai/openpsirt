// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useRef } from "react";
import { BarChart, LineChart, PieChart } from "echarts/charts";
import {
  DataZoomInsideComponent,
  DataZoomSliderComponent,
  GridComponent,
  LegendScrollComponent,
  MarkLineComponent,
  TitleComponent,
  ToolboxComponent,
  TooltipComponent,
} from "echarts/components";
import { init, use as register, type ECharts } from "echarts/core";
import { SVGRenderer } from "echarts/renderers";
import type { ChartOption, Paint } from "./chartbase";

// A chart drawn by ECharts from an option built by a pure function.
//
// The SVG renderer, so a printed page is sharp and a test's DOM holds what was
// drawn. Imported module by module, and only by screens drawing a chart, so the
// library is fetched with those screens and never with the first page.

register([
  BarChart,
  DataZoomInsideComponent,
  DataZoomSliderComponent,
  GridComponent,
  LegendScrollComponent,
  LineChart,
  MarkLineComponent,
  PieChart,
  SVGRenderer,
  TitleComponent,
  ToolboxComponent,
  TooltipComponent,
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
    selected: option.legend?.[0]?.selected,
  };
}

function restore(drawn: ECharts, reading: Reading) {
  if (reading.selected) drawn.setOption({ legend: { selected: reading.selected } });
  if (reading.start !== undefined && reading.end !== undefined) {
    drawn.dispatchAction({ type: "dataZoom", start: reading.start, end: reading.end });
  }
}

export function EChart({
  build,
  label,
  height,
}: {
  // The option, from the page's token values, for the screen or for paper.
  // Its identity says when the data changed, so a caller keeps it stable
  // between draws of the same data.
  build: (paint: Paint, paper: boolean) => ChartOption;
  // What the chart shows, for a screen reader.
  label: string;
  height: number;
}) {
  const host = useRef<HTMLDivElement>(null);
  const chart = useRef<ECharts | null>(null);
  const built = useRef(build);

  useEffect(() => {
    const at = host.current;
    if (!at) return;
    let paper: Reading | null = null;
    const size = () => ({ width: paper ? PAPER_WIDTH : at.clientWidth || UNMEASURED, height });
    const draw = () => built.current(painter(document.documentElement), paper !== null);
    const drawn = init(at, null, { renderer: "svg", ...size() });
    chart.current = drawn;
    // A change of look keeps the zoom and the series switched off: the
    // option is merged into what is drawn, and only its colors differ.
    const unwatchLook = watchLook(() => drawn.setOption(draw()));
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
        restore(drawn, reading);
      },
    );
    let resized: ResizeObserver | undefined;
    if (typeof ResizeObserver !== "undefined") {
      resized = new ResizeObserver(() => drawn.resize(size()));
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
    chart.current?.setOption(build(painter(document.documentElement), false), { notMerge: true });
  }, [build, height]);

  return <div ref={host} className="echart" role="img" aria-label={label} style={{ height }} />;
}
