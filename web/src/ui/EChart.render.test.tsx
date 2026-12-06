// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type ECharts, getInstanceByDom } from "echarts/core";
import type { ChartOption, Paint } from "./chartbase";
import { EChart } from "./EChart";
import type { Hit } from "./chart/counted";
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

describe("a chart whose points open", () => {
  afterEach(() => {
    document.documentElement.removeAttribute("data-look");
  });

  // Three days of one series as [x, y] pairs, zoomed from inside the plot
  // and by a slider beneath it.
  const day = 24 * 60 * 60 * 1000;
  const days = () => ({
    animation: false,
    grid: { left: 40, right: 20, top: 20, bottom: 60 },
    xAxis: { type: "time" as const },
    yAxis: { type: "value" as const },
    dataZoom: [
      { type: "inside" as const, moveOnMouseMove: true },
      { type: "slider" as const, bottom: 10, height: 20 },
    ],
    series: [
      {
        id: "moves",
        type: "line" as const,
        name: "Fixed",
        triggerEvent: true,
        showSymbol: false,
        data: [
          [day, 3],
          [2 * day, 1],
          [3 * day, 4],
        ],
      },
    ],
  });

  function drawn(onPick: (hit: Hit) => void, onRange?: (hits: Hit[]) => void) {
    mount.render(
      <EChart build={days} label="Fixed" height={300} onPick={onPick} onRange={onRange} />,
    );
    const host = mount.host().querySelector<HTMLElement>(".echart");
    const chart = host && getInstanceByDom(host);
    if (!chart) throw new Error("no chart was drawn");
    return chart;
  }

  // The pixel a point of the series sits at.
  const at = (chart: ECharts, x: number, y: number) =>
    chart.convertToPixel({ seriesIndex: 0 }, [x, y]) as number[];

  // A press, a move and a release through the chart's own handler.
  function pressed(chart: ECharts, kind: string, x: number, y: number) {
    const handler = chart.getZr().handler as unknown as Record<string, (event: unknown) => void>;
    act(() => {
      const raw = { type: kind, preventDefault: () => {}, stopPropagation: () => {} };
      handler[kind]?.({ ...raw, zrX: x, zrY: y, offsetX: x, offsetY: y, event: raw });
    });
  }

  it("opens the point nearest a click on its line between points", () => {
    const onPick = vi.fn();
    const chart = drawn(onPick);
    const [x1 = 0, y1 = 0] = at(chart, day, 3);
    const [x2 = 0, y2 = 0] = at(chart, 2 * day, 1);
    // Three quarters of the way from the first point to the second.
    const [x, y] = [x1 + ((x2 - x1) * 3) / 4, y1 + ((y2 - y1) * 3) / 4];
    pressed(chart, "mousemove", x, y);
    pressed(chart, "mousedown", x, y);
    pressed(chart, "mouseup", x, y);
    pressed(chart, "click", x, y);
    expect(onPick).toHaveBeenCalledWith({ seriesIndex: 0, seriesId: "moves", dataIndex: 1 });
  });

  it("opens every point inside a range dragged across the plot, and nothing from a slider drag", () => {
    const onPick = vi.fn();
    const onRange = vi.fn();
    const chart = drawn(onPick, onRange);
    const [x1 = 0] = at(chart, day, 3);
    const [x2 = 0] = at(chart, 2 * day, 1);
    const [x3 = 0] = at(chart, 3 * day, 4);
    const [, middle = 0] = at(chart, day, 2);
    // From between the first two points to past the last.
    pressed(chart, "mousedown", (x1 + x2) / 2, middle);
    pressed(chart, "mousemove", x3 + 2, middle);
    pressed(chart, "mouseup", x3 + 2, middle);
    pressed(chart, "click", x3 + 2, middle);
    expect(onRange).toHaveBeenCalledWith([
      { seriesIndex: 0, seriesId: "moves", dataIndex: 1 },
      { seriesIndex: 0, seriesId: "moves", dataIndex: 2 },
    ]);
    expect(onPick).not.toHaveBeenCalled();

    onRange.mockClear();
    const slider = chart.getHeight() - 20;
    pressed(chart, "mousedown", x1, slider);
    pressed(chart, "mousemove", x2, slider);
    pressed(chart, "mouseup", x2, slider);
    expect(onRange).not.toHaveBeenCalled();
  });

  it("keeps a drag from panning after a change of look", async () => {
    const chart = drawn(vi.fn(), vi.fn());
    const panning = () =>
      (chart.getOption() as { dataZoom: { moveOnMouseMove?: boolean }[] }).dataZoom[0]
        ?.moveOnMouseMove;
    expect(panning()).toBe(false);
    document.documentElement.setAttribute("data-look", "dark");
    await act(async () => {});
    expect(panning()).toBe(false);
  });

  it("says a heatmap cell, a slice and a category bar as the chart names them", () => {
    const said = (option: ChartOption) => {
      mount.render(<EChart build={() => option} label="Open" height={300} onPick={vi.fn()} />);
      const host = mount.host().querySelector<HTMLElement>(".echart");
      act(() => {
        host?.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
      });
      return mount.host().querySelector("[aria-live]")?.textContent;
    };
    expect(
      said({
        animation: false,
        xAxis: { type: "category", data: ["Mon", "Tue"] },
        yAxis: { type: "category", data: ["north", "south"] },
        visualMap: { min: 0, max: 10, show: false },
        series: [
          {
            type: "heatmap",
            name: "Count",
            data: [
              [0, 0, 7],
              [1, 1, 3],
            ],
          },
        ],
      }),
    ).toBe("Count, Mon, north, 7");
    expect(
      said({
        animation: false,
        series: [
          {
            type: "pie",
            name: "Open",
            data: [
              { name: "Fixed", value: 4 },
              { name: "Waiting", value: 2 },
            ],
          },
        ],
      }),
    ).toBe("Open, Fixed, 4");
    expect(
      said({
        animation: false,
        xAxis: { type: "category", data: ["kernel", "libyang"] },
        yAxis: { type: "value" },
        series: [{ type: "bar", name: "Open", data: [5, 2] }],
      }),
    ).toBe("Open, kernel, 5");
  });

  it("says each point a key moves to", () => {
    const chart = drawn(vi.fn());
    expect(chart).toBeTruthy();
    const host = mount.host().querySelector<HTMLElement>(".echart");
    act(() => {
      host?.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
    });
    expect(mount.host().querySelector("[aria-live]")?.textContent).toBe("Fixed, 1970-01-03, 1");
  });
});
