// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type ECharts, getInstanceByDom } from "echarts/core";
import type { Paint } from "./chartbase";
import { EChart } from "./EChart";
import { mounted } from "../test/mount";

const mount = mounted();

const build = () => ({
  animation: false,
  xAxis: { type: "category" as const, data: ["a", "b"] },
  yAxis: { type: "value" as const },
  series: [{ type: "line" as const, name: "Left", data: [3, 1] }],
});

describe("a chart drawn with ECharts", () => {
  it("draws SVG into a labelled image, and lets it go when it leaves the page", () => {
    mount.render(<EChart build={build} label="Left from 3 to 1" height={200} />);
    const host = mount.host().querySelector<HTMLElement>(".echart");
    expect(host?.getAttribute("role")).toBe("img");
    expect(host?.getAttribute("aria-label")).toBe("Left from 3 to 1");
    expect(host?.querySelector("svg path")).not.toBeNull();
    expect(host && getInstanceByDom(host)).toBeTruthy();

    mount.render(null);
    expect(host && getInstanceByDom(host)).toBeUndefined();
  });
});

// A chart a reader has set: zoomed to part of its span and one series off.
const read = (paint: Paint, paper: boolean) => ({
  animation: false,
  legend: {},
  toolbox: { show: !paper },
  xAxis: { type: "value" as const },
  yAxis: { type: "value" as const },
  dataZoom: [{ type: "inside" as const }],
  series: [
    {
      type: "line" as const,
      name: "Left",
      color: paint("var(--accent)"),
      data: [
        [0, 1],
        [1, 2],
        [2, 3],
        [3, 4],
      ],
    },
    {
      type: "line" as const,
      name: "Other",
      data: [
        [0, 4],
        [1, 3],
        [2, 2],
        [3, 1],
      ],
    },
  ],
});

type Drawn = {
  series: { color?: string }[];
  dataZoom: { start: number; end: number }[];
  legend: { selected: Record<string, boolean> }[];
  toolbox: { show: boolean }[];
};

describe("a chart a reader has set", () => {
  // The accent the page holds, read through the root element's style.
  let accent = "#111111";
  const real = window.getComputedStyle.bind(window);

  afterEach(() => {
    document.documentElement.removeAttribute("data-look");
    vi.unstubAllGlobals();
  });

  function drawnSet(): ECharts {
    vi.spyOn(window, "getComputedStyle").mockImplementation((element, pseudo) =>
      element === document.documentElement
        ? ({ getPropertyValue: (name: string) => (name === "--accent" ? accent : "") } as never)
        : real(element, pseudo),
    );
    accent = "#111111";
    mount.render(<EChart build={read} label="Left" height={200} />);
    const host = mount.host().querySelector<HTMLElement>(".echart");
    const chart = host && getInstanceByDom(host);
    if (!chart) throw new Error("no chart was drawn");
    act(() => {
      chart.dispatchAction({ type: "dataZoom", start: 20, end: 60 });
      chart.dispatchAction({ type: "legendUnSelect", name: "Other" });
    });
    return chart;
  }

  const state = (chart: ECharts) => chart.getOption() as unknown as Drawn;

  it("takes the new look's colors and keeps its zoom and switched-off series", async () => {
    const chart = drawnSet();
    expect(state(chart).series[0]?.color).toBe("#111111");
    accent = "#222222";
    document.documentElement.setAttribute("data-look", "dark");
    await act(async () => {});
    expect(state(chart).series[0]?.color).toBe("#222222");
    expect(state(chart).dataZoom[0]).toMatchObject({ start: 20, end: 60 });
    expect(state(chart).legend[0]?.selected.Other).toBe(false);
  });

  it("prints whole at paper width with no controls, and comes back as it was", () => {
    const chart = drawnSet();
    act(() => void window.dispatchEvent(new Event("beforeprint")));
    expect(chart.getWidth()).toBe(680);
    expect(state(chart).toolbox[0]?.show).toBe(false);
    expect(state(chart).dataZoom[0]).toMatchObject({ start: 0, end: 100 });
    expect(state(chart).legend[0]?.selected.Other).not.toBe(false);

    act(() => void window.dispatchEvent(new Event("afterprint")));
    expect(chart.getWidth()).toBe(560);
    expect(state(chart).toolbox[0]?.show).toBe(true);
    expect(state(chart).dataZoom[0]).toMatchObject({ start: 20, end: 60 });
    expect(state(chart).legend[0]?.selected.Other).toBe(false);
  });

  it("goes to paper and back when only the print media query says so", () => {
    // A browser may send the media query's change without the print events.
    let changed: ((event: { matches: boolean }) => void) | undefined;
    vi.stubGlobal("matchMedia", (query: string) => ({
      matches: false,
      addEventListener: (_: string, listener: typeof changed) => {
        if (query === "print") changed = listener;
      },
      removeEventListener: () => {},
    }));
    const chart = drawnSet();
    act(() => changed?.({ matches: true }));
    expect(chart.getWidth()).toBe(680);
    expect(state(chart).toolbox[0]?.show).toBe(false);
    act(() => changed?.({ matches: false }));
    expect(chart.getWidth()).toBe(560);
    expect(state(chart).dataZoom[0]).toMatchObject({ start: 20, end: 60 });
  });
});

describe("a chart of several panels a reader has set", () => {
  // Two panels, each with a legend of its own series.
  const panels = () => ({
    animation: false,
    legend: [{ data: ["Left"] }, { data: ["Other"], top: 100 }],
    grid: [{ height: 60 }, { top: 120, height: 60 }],
    xAxis: [
      { type: "category" as const, data: ["a", "b"], gridIndex: 0 },
      { type: "category" as const, data: ["a", "b"], gridIndex: 1 },
    ],
    yAxis: [
      { type: "value" as const, gridIndex: 0 },
      { type: "value" as const, gridIndex: 1 },
    ],
    series: [
      { type: "line" as const, name: "Left", data: [3, 1], xAxisIndex: 0, yAxisIndex: 0 },
      { type: "line" as const, name: "Other", data: [1, 3], xAxisIndex: 1, yAxisIndex: 1 },
    ],
  });

  it("comes back from paper with a series switched off in a later panel's legend still off", () => {
    mount.render(<EChart build={panels} label="Two panels" height={200} />);
    const host = mount.host().querySelector<HTMLElement>(".echart");
    const chart = host && getInstanceByDom(host);
    if (!chart) throw new Error("no chart was drawn");
    act(() => void chart.dispatchAction({ type: "legendUnSelect", name: "Other" }));
    act(() => void window.dispatchEvent(new Event("beforeprint")));
    act(() => void window.dispatchEvent(new Event("afterprint")));
    const legends = (chart.getOption() as unknown as Drawn).legend;
    expect(legends).toHaveLength(2);
    for (const legend of legends) expect(legend.selected.Other).toBe(false);
  });
});

describe("a chart laid out from its width", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("is built at the width it is drawn at, and again when that width changes", () => {
    let width = 300;
    vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockImplementation(() => width);
    let observed: (() => void) | undefined;
    vi.stubGlobal(
      "ResizeObserver",
      class {
        constructor(callback: () => void) {
          observed = callback;
        }
        observe() {}
        disconnect() {}
      },
    );
    const widths: number[] = [];
    const sized = vi.fn((_: Paint, __: boolean, at: number) => {
      widths.push(at);
      return build();
    });
    mount.render(<EChart build={sized} label="Left" height={200} />);
    expect(widths.at(-1)).toBe(300);

    width = 170;
    act(() => observed?.());
    expect(widths.at(-1)).toBe(170);
    const calls = widths.length;
    // The same width again builds nothing.
    act(() => observed?.());
    expect(widths).toHaveLength(calls);
  });
});
