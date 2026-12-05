// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useRef } from "react";
import { BarChart, HeatmapChart, LineChart, PieChart } from "echarts/charts";
import {
  DataZoomInsideComponent,
  DataZoomSliderComponent,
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

// A chart drawn by ECharts from an option built by a pure function.
//
// The SVG renderer, so a printed page is sharp and a test's DOM holds what was
// drawn. Imported module by module, so only the parts drawn are bundled.

register([
  BarChart,
  DataZoomInsideComponent,
  DataZoomSliderComponent,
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

export function EChart({
  build,
  label,
  height,
}: {
  // The option, from the page's token values, for the screen or for paper,
  // at the width drawn. Its identity says when the data changed, so a caller
  // keeps it stable between draws of the same data.
  build: (paint: Paint, paper: boolean, width: number) => ChartOption;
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
    const draw = () =>
      built.current(painter(document.documentElement), paper !== null, size().width);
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
      // A new width builds the option again, merged as for a change of look,
      // so a chart laid out from its width, as the ring is, follows it.
      resized = new ResizeObserver(() => {
        const was = drawn.getWidth();
        drawn.resize(size());
        if (drawn.getWidth() !== was) drawn.setOption(draw());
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
  }, [build, height]);

  return <div ref={host} className="echart" role="img" aria-label={label} style={{ height }} />;
}
