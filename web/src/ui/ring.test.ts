// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { type RingResult, ringOption } from "./ring";
import { result } from "./result";
import { folded } from "./severities";
import { SEVERITY_PARTS } from "./stack";

const paint = (token: string) => token;

// The result ringOption draws, built as the renderer builds it.
// The bands something is open in, folded the way the server ranks them, each
// with its count.
function ringResult(bySeverity: Record<string, number>): RingResult {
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

describe("the open issues by severity as a ring", () => {
  it("writes each band's count beside it in the legend, and reads a slice on hover", () => {
    const option = ringOption(ringResult({ critical: 1200, low: 1 }), paint);
    const legend = option.legend as { formatter: (band: string) => string };
    expect(legend.formatter("Critical")).toBe(`{band|Critical}{n|${(1200).toLocaleString()}}`);
    const tooltip = option.tooltip as { trigger: string; formatter: (params: unknown) => string };
    expect(tooltip.trigger).toBe("item");
    expect(tooltip.formatter({ marker: "", name: "Low", value: 1, percent: 0.08 })).toBe(
      "Low <b>1</b> (0.08%)",
    );
    expect(option.series).toEqual([
      expect.objectContaining({
        type: "pie",
        data: [
          expect.objectContaining({
            name: "Critical",
            itemStyle: { color: "var(--sev-critical)" },
          }),
          expect.objectContaining({ name: "Low", itemStyle: { color: "var(--sev-low)" } }),
        ],
      }),
    ]);
  });

  it("offers the image and no zoom control, having nothing to zoom", () => {
    const option = ringOption(ringResult({ high: 1 }), paint);
    expect(Object.keys((option.toolbox as { feature: object }).feature)).toEqual(["saveAsImage"]);
    expect(option.dataZoom).toBeUndefined();
  });
});

describe("the ring on paper", () => {
  it("draws no controls", () => {
    expect(ringOption(ringResult({ high: 1 }), paint, true).toolbox).toMatchObject({ show: false });
  });

  it("writes a name from a scan into the legend as text, never as markup", () => {
    const option = ringOption(ringResult({ critical: 1 }), paint);
    const legend = option.legend as { formatter: (name: string) => string };
    const said = legend.formatter("a}{n|99999");
    // One count, the real one, and the name's marks as characters.
    expect(said.match(/\{n\|/g)).toHaveLength(1);
    expect(said).toContain("a\uFF5D\uFF5Bn\uFF5C99999");
    expect(legend.formatter("a-very-long-component-name")).toContain("a-very-lon…");
  });
});

// The narrowest a panel in a fitted grid draws its chart: the grid's 280
// pixel column, less the panel's 16 pixel padding and 1 pixel border a side.
const NARROWEST_PANEL = 280 - 2 * 16 - 2 * 1;

// The library's own measures: a box's padding, and the gap between a legend
// entry's mark and its words.
const BOX_PAD = 5;
const MARK_GAP = 5;

type Laid = {
  legend: {
    left: number;
    padding: number;
    itemWidth: number;
    textStyle: { rich: { band: { width: number }; n: { width: number } } };
  };
  toolbox: { left: number; right: string; itemSize: number };
  series: { center: [number, string]; radius: [number, number] }[];
};

describe("the ring laid out from its width", () => {
  for (const width of [NARROWEST_PANEL, 600]) {
    it(`keeps every count inside ${width} pixels and the image control clear of them`, () => {
      const option = ringOption(
        ringResult({ critical: 1_234_567, high: 2, medium: 3, low: 4 }),
        paint,
        false,
        SEVERITY_PARTS,
        width,
      ) as unknown as Laid;
      const { legend, toolbox } = option;
      const counts = legend.left + legend.padding + legend.itemWidth + MARK_GAP;
      const rich = legend.textStyle.rich;
      const countsEnd = counts + rich.band.width + rich.n.width;
      expect(rich.band.width).toBeGreaterThan(0);
      expect(countsEnd).toBeLessThanOrEqual(width);
      // The control is a column down the left edge, ending before the legend.
      expect(toolbox.left).toBe(0);
      expect(toolbox.right).toBe("auto");
      expect(toolbox.left + 2 * BOX_PAD + toolbox.itemSize).toBeLessThanOrEqual(legend.left);
      // The ring ends before the legend starts.
      const ring = option.series[0];
      if (!ring) throw new Error("no ring was drawn");
      expect(ring.center[0] + ring.radius[1]).toBeLessThan(legend.left);
    });
  }

  it("puts the legend under the ring in a 170 pixel panel, every name and count whole", () => {
    // The ring panel on Home just above the wide layout's breakpoint.
    const width = 170;
    const height = 150;
    const option = ringOption(
      ringResult({ critical: 1_234_567, high: 2_494, medium: 5_287, low: 612 }),
      paint,
      false,
      SEVERITY_PARTS,
      width,
    ) as unknown as Laid & {
      legend: { top: number; itemGap: number; formatter: (band: string) => string };
      series: { center: [number, number] }[];
    };
    const { legend, toolbox } = option;
    const rich = legend.textStyle.rich;
    // Every name the ring draws at the full column, so none is cut.
    const drawn = (option.series[0] as unknown as { data: { name: string }[] }).data;
    expect(drawn).toHaveLength(4);
    for (const { name } of drawn) {
      expect(legend.formatter(name)).toContain(`{band|${name}}`);
    }
    expect(rich.band.width).toBe(70);
    const countsEnd =
      legend.left + legend.padding + legend.itemWidth + MARK_GAP + rich.band.width + rich.n.width;
    expect(countsEnd).toBeLessThanOrEqual(width);
    // The ring sits above the legend, clear of the image control.
    const ring = option.series[0];
    if (!ring) throw new Error("no ring was drawn");
    const [x, y] = ring.center;
    expect(y + ring.radius[1]).toBeLessThanOrEqual(legend.top);
    expect(toolbox.left + 2 * BOX_PAD + toolbox.itemSize).toBeLessThan(x - ring.radius[1]);
    // Four entries of one line each, at most fourteen pixels, fit the chart.
    const entries = 4;
    expect(
      legend.top + 2 * legend.padding + entries * 14 + (entries - 1) * legend.itemGap,
    ).toBeLessThanOrEqual(height);
  });

  it("draws the ring whole where there is room, and smaller where there is not", () => {
    const radius = (width: number) =>
      (ringOption(ringResult({ high: 1 }), paint, false, SEVERITY_PARTS, width) as unknown as Laid)
        .series[0]?.radius[1];
    expect(radius(600)).toBe(66);
    expect(radius(NARROWEST_PANEL)).toBeLessThan(66);
  });
});
