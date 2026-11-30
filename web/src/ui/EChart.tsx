// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useRef } from "react";
import { BarChart, LineChart } from "echarts/charts";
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

// Calls back whenever the tokens may have changed: the look switched on the
// root element, which following the operating system also does, or the page
// moved between screen and print, which draws in the light tokens.
function watchLook(changed: () => void): () => void {
  const observer = new MutationObserver(changed);
  observer.observe(document.documentElement, { attributes: true, attributeFilter: ["data-look"] });
  let print: MediaQueryList | undefined;
  try {
    print = window.matchMedia("print");
    print.addEventListener("change", changed);
  } catch {
    // A browser without media queries prints what the screen shows.
  }
  return () => {
    observer.disconnect();
    print?.removeEventListener("change", changed);
  };
}

export function EChart({
  build,
  label,
  height,
}: {
  // The option, from the page's token values. Its identity says when the
  // data changed, so a caller keeps it stable between draws of the same data.
  build: (paint: Paint) => ChartOption;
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
    const size = () => ({ width: at.clientWidth || UNMEASURED, height });
    const drawn = init(at, null, { renderer: "svg", ...size() });
    chart.current = drawn;
    // A change of look keeps the zoom and the series switched off: the
    // option is merged into what is drawn, and only its colors differ.
    const repaint = () => drawn.setOption(built.current(painter(document.documentElement)));
    const unwatch = watchLook(repaint);
    let resized: ResizeObserver | undefined;
    if (typeof ResizeObserver !== "undefined") {
      resized = new ResizeObserver(() => drawn.resize(size()));
      resized.observe(at);
    }
    return () => {
      unwatch();
      resized?.disconnect();
      chart.current = null;
      drawn.dispose();
    };
  }, [height]);

  useEffect(() => {
    built.current = build;
    // New data replaces what was drawn whole, so a series no longer present
    // is not left behind.
    chart.current?.setOption(build(painter(document.documentElement)), { notMerge: true });
  }, [build, height]);

  return <div ref={host} className="echart" role="img" aria-label={label} style={{ height }} />;
}
