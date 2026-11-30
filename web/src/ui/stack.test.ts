// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { BANDS, BAND_WORDS } from "./severities";
import type { ChartOption } from "./chartbase";
import { mixResult, stackLabel, stackOption, stackResult } from "./stack";

const at = (day: string) => Date.parse(`${day}T00:00:00Z`);

type Drawn = {
  name?: string;
  stack?: string;
  data?: unknown[];
  areaStyle?: unknown;
};

const paint = (token: string) => token;

function series(option: ChartOption): Drawn[] {
  return option.series as Drawn[];
}

const points: { at: string; open: number; by_severity: Record<string, number> }[] = [
  { at: "2026-09-01", open: 0, by_severity: {} },
  {
    at: "2026-09-09",
    open: 12848,
    by_severity: { critical: 733, high: 4100, medium: 7400, low: 600, negligible: 15 },
  },
  { at: "2026-11-17", open: 12992, by_severity: { critical: 739, high: 4120, unknown: 7500 } },
  { at: "2026-11-18", open: 6548, by_severity: { critical: 420, high: 2070, medium: 3456 } },
];

describe("severity over time", () => {
  it("stacks an area per band from the first step holding anything, folded as the server ranks", () => {
    const mix = mixResult(points);
    const option = stackOption(mix, false, paint);
    expect(series(option).map((each) => each.name)).toEqual(BANDS.map((band) => BAND_WORDS[band]));
    for (const each of series(option)) {
      expect(each.stack).toBe("total");
      expect(each.areaStyle).toBeDefined();
    }
    expect(series(option)[2]?.data).toEqual([
      [at("2026-09-09"), 7400],
      [at("2026-11-17"), 7500],
      [at("2026-11-18"), 3456],
    ]);
    expect(series(option)[3]?.data?.[0]).toEqual([at("2026-09-09"), 615]);
  });

  it("draws whole at once", () => {
    expect(stackOption(mixResult(points), true, paint).animation).toBe(false);
  });

  it("names a release under the axis in place of its date, every one", () => {
    const mix = mixResult([
      { at: "2026-09-09", label: "202305", open: 2, by_severity: { high: 2 } },
      { at: "2026-11-18", label: "202411", open: 1, by_severity: { low: 1 } },
    ]);
    const option = stackOption(mix, false, paint);
    expect(option.xAxis).toMatchObject({
      type: "category",
      data: ["202305", "202411"],
      axisLabel: { interval: 0 },
    });
    expect(series(option)[1]?.data).toEqual([2, 0]);
  });

  it("writes the dates of build dates where they clear the next", () => {
    const option = stackOption(mixResult(points), true, paint);
    const written = (option.xAxis as { axisLabel: { customValues: number[] } }).axisLabel
      .customValues;
    expect(written).toEqual([at("2026-09-09"), at("2026-11-18")]);
  });

  it("spreads one day across a day of axis, so it has somewhere to sit", () => {
    const option = stackOption(mixResult(points.slice(0, 2)), false, paint);
    const axis = option.xAxis as { min: number; max: number };
    expect(axis.max - axis.min).toBe(86_400_000);
  });
});

describe("a total split into parts", () => {
  const parts = [
    { key: "memory-safety", label: "Memory safety", color: "var(--sev-critical)" },
    { key: "other", label: "Everything else", color: "var(--sev-low)" },
  ];

  it("stacks each part by its label and says the last step to a screen reader", () => {
    const stack = stackResult(
      [
        { at: "2026-10-01", "memory-safety": 2, other: 1 },
        { at: "2026-10-02", "memory-safety": 3 },
      ],
      parts,
    );
    const option = stackOption(stack, false, paint);
    expect(series(option).map((each) => each.name)).toEqual(["Memory safety", "Everything else"]);
    expect(series(option)[1]?.data).toEqual([
      [at("2026-10-01"), 1],
      [at("2026-10-02"), 0],
    ]);
    expect(stackLabel(stack, "Not fixed")).toBe(
      "Not fixed over 2 steps; at the last, Memory safety 3, Everything else 0",
    );
  });
});

describe("a stack on paper", () => {
  it("draws no controls and no slider", () => {
    const option = stackOption(mixResult(points), false, paint, true);
    expect(option.toolbox).toMatchObject({ show: false });
    expect((option.dataZoom as { show?: boolean }[])[1]?.show).toBe(false);
  });
});
