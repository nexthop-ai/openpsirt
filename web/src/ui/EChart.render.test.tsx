// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type ECharts, getInstanceByDom } from "echarts/core";
import type { Paint } from "./chartbase";
import { EChart } from "./EChart";
import { mounted } from "../test/mount";
import { withoutCanvas } from "../test/canvas";

const mount = mounted();

withoutCanvas();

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
