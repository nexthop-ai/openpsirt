// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// @ts-expect-error - node's file reader, which the browser types this source is checked against do not declare
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Answer } from "../api/chartQuery";
import { BANDS } from "./severities";

// Bands named once, from the ladder.
const [critical, high, , low] = BANDS;
import {
  barsOf,
  heatOf,
  multiplesOption,
  numbersOf,
  panelsDrawn,
  plotted,
  ringOf,
  timeOption,
} from "./builderChart";

const paint = (token: string) => token;

// Each token's value in the light look and in the dark one: its first and
// last definition in the token sheet, read from where the tests run.
const sheet: string = readFileSync("src/styles/tokens.css", "utf8");
const definitions = [...sheet.matchAll(/(--[\w-]+):\s*(#[0-9a-f]+);/gi)];
const LIGHT = new Map<string, string>();
const DARK = new Map<string, string>();
for (const [, name, value] of definitions) {
  if (!LIGHT.has(`var(${name})`)) LIGHT.set(`var(${name})`, value?.toLowerCase() ?? "");
  DARK.set(`var(${name})`, value?.toLowerCase() ?? "");
}

type Column = { name: string; kind: "text" | "boolean" | "count" | "date"; label?: string };

function answerOf(
  columns: Column[],
  rows: unknown[][],
  query: Answer["query"] = {},
  notes = {},
  projection?: Answer["projection"],
): Answer {
  return {
    columns: columns.map((column) => ({ ...column, label: column.label ?? column.name })),
    rows,
    truncated: false,
    notes,
    query,
    ...(projection ? { projection } : {}),
  };
}

const OVER = { column: "as_of", unit: "day", last: 2 };

// The backlog by severity and fix released over two days.
const twoWays = answerOf(
  [
    { name: "as_of", kind: "date" },
    { name: "severity", kind: "text" },
    { name: "fix_released", kind: "boolean" },
    { name: "issues_at_components", kind: "count" },
  ],
  [
    ["2026-11-01", critical, true, 1],
    ["2026-11-01", critical, false, 2],
    ["2026-11-01", high, true, 3],
    ["2026-11-01", high, false, 4],
    ["2026-11-02", critical, true, 5],
    ["2026-11-02", critical, false, 6],
    ["2026-11-02", high, true, 7],
    ["2026-11-02", high, false, 8],
  ],
  { from: "backlog", by: ["severity", "fix_released"], every: OVER },
);

describe("an answer over time", () => {
  it("draws two breakdowns as a panel per value of the second, a line per value of the first", () => {
    const plot = plotted(twoWays);
    expect(plot.periods).toEqual(["2026-11-01", "2026-11-02"]);
    expect(plot.panels.map((panel) => panel.name)).toEqual(["true", "false"]);
    expect(plot.panels[0]?.lines.map((line) => [line.name, line.values])).toEqual([
      [critical, [1, 5]],
      [high, [3, 7]],
    ]);
    expect(plot.panels[1]?.lines.map((line) => [line.name, line.values])).toEqual([
      [critical, [2, 6]],
      [high, [4, 8]],
    ]);
    // A value keeps its color in every panel, so the legend reads for all.
    expect(plot.panels[0]?.lines[0]?.color).toBe("var(--sev-critical)");
    expect(plot.panels[1]?.lines[0]?.color).toBe("var(--sev-critical)");
  });

  it("draws each panel on its own grid, one legend switching a value off in all", () => {
    const option = multiplesOption(plotted(twoWays), "lines", paint);
    expect(option.grid).toHaveLength(2);
    expect(option.xAxis).toHaveLength(2);
    const series = option.series as { name: string; xAxisIndex: number }[];
    expect(series.map((each) => `${each.name}@${each.xAxisIndex}`)).toEqual([
      "critical@0",
      "high@0",
      "critical@1",
      "high@1",
    ]);
    expect((option.title as { text: string }[]).map((title) => title.text)).toEqual([
      "true",
      "false",
    ]);
  });

  it("moves the pointer, the zoom and the date range of every panel together", () => {
    const option = multiplesOption(plotted(twoWays), "lines", paint);
    expect(option.axisPointer).toEqual({ link: [{ xAxisIndex: "all" }] });
    const axes = option.xAxis as { min: number; max: number }[];
    expect(new Set(axes.map((axis) => `${axis.min}-${axis.max}`)).size).toBe(1);
    for (const each of option.dataZoom as { xAxisIndex: number[] }[]) {
      expect(each.xAxisIndex).toEqual([0, 1]);
    }
  });

  it("draws the first panels and says more were left to the table", () => {
    const many = answerOf(
      twoWays.columns ?? [],
      Array.from({ length: 15 }, (_, i) => ["2026-11-01", high, `p${i}`, i]),
      twoWays.query,
    );
    const { panels, more } = panelsDrawn(plotted(many));
    expect(panels).toHaveLength(12);
    expect(more).toBe(true);
    expect(panelsDrawn(plotted(twoWays)).more).toBe(false);
  });

  it("names a series by its measure where there is no breakdown, and by both where several", () => {
    const totals = answerOf(
      [
        { name: "opened_at", kind: "date" },
        { name: "findings", kind: "count" },
        { name: "issues", kind: "count" },
      ],
      [["2026-11-01", 4, 2]],
      { every: { column: "opened_at", unit: "week", last: 4 } },
    );
    expect(plotted(totals, { findings: "Findings" }).panels[0]?.lines.map((l) => l.name)).toEqual([
      "Findings",
      "issues",
    ]);
  });

  const backlog = answerOf(
    [
      { name: "as_of", kind: "date" },
      { name: "severity", kind: "text" },
      { name: "issues_at_components", kind: "count" },
    ],
    [
      ["2026-11-01", high, 10],
      ["2026-11-01", low, 5],
      ["2026-11-02", high, 8],
      ["2026-11-02", low, 4],
    ],
    { from: "backlog", by: ["severity"], every: OVER },
    {},
    {
      measure: "issues_at_components",
      name: "at_this_pace",
      label: "At this pace",
      pace: { days: 2, done: 4, added: 0, per_day: 2, converging: true },
      targets: [
        { measure: "no_fix_yet", count: 2, reached_on: "2026-11-07" },
        { count: 0, reached_on: "2026-11-08" },
      ],
      points: [],
    },
  );
  const moves = answerOf(
    [
      { name: "moved_at", kind: "date" },
      { name: "move", kind: "text" },
      { name: "moves", kind: "count" },
    ],
    [
      ["2026-11-01", "fixed", 1],
      ["2026-11-02", "fixed", 3],
    ],
    { from: "moves", by: ["move"], every: { column: "moved_at", unit: "day", last: 2 } },
  );

  it("draws each layer on its own y axis, the first on the left", () => {
    const option = timeOption(
      [
        { answer: backlog, show: "lines" },
        { answer: moves, show: "bars" },
      ],
      paint,
    );
    const axes = option.yAxis as { position: string; offset: number }[];
    expect(axes.map((axis) => axis.position)).toEqual(["left", "right"]);
    const series = option.series as { name: string; type: string; yAxisIndex: number }[];
    expect(series.filter((each) => each.yAxisIndex === 1)).toEqual([
      expect.objectContaining({ name: "fixed", type: "bar" }),
    ]);
  });

  it("draws a month to date at its month's end, named by the day it ends", () => {
    const monthly = answerOf(
      moves.columns ?? [],
      [
        ["2026-10-31", "fixed", 4],
        ["2026-11-30", "fixed", 5],
        ["2026-12-01", "fixed", 1],
      ],
      { from: "moves", by: ["move"], every: { column: "moved_at", unit: "month" } },
    );
    const option = timeOption([{ answer: monthly, show: "bars" }], paint);
    const fixed = (option.series as { name: string; data: [number, number][] }[]).find(
      (each) => each.name === "fixed",
    );
    expect(fixed?.data.map(([x]) => x)).toEqual([
      Date.UTC(2026, 9, 31),
      Date.UTC(2026, 10, 30),
      Date.UTC(2026, 11, 31),
    ]);
    const tooltip = option.tooltip as { formatter: (params: unknown) => string };
    const end = Date.UTC(2026, 11, 31);
    expect(
      tooltip.formatter([{ seriesName: "fixed", marker: "", axisValue: end, value: [end, 1] }]),
    ).toContain("2026-12-01, to date");
  });

  it("draws each layer on its own periods, which may start apart", () => {
    const later = answerOf(moves.columns ?? [], [["2026-11-02", "fixed", 3]], {
      from: "moves",
      by: ["move"],
      every: { column: "moved_at", unit: "day" },
    });
    const option = timeOption(
      [
        { answer: backlog, show: "lines" },
        { answer: later, show: "bars" },
      ],
      paint,
    );
    const fixed = (option.series as { name: string; data: [number, number][] }[]).find(
      (each) => each.name === "fixed",
    );
    expect(fixed?.data).toEqual([[Date.UTC(2026, 10, 2), 3]]);
  });

  it("draws no two series of a layered chart in one color", () => {
    const option = timeOption(
      [
        { answer: backlog, show: "lines" },
        {
          answer: answerOf(
            moves.columns ?? [],
            [
              "new",
              "returned",
              "fixed",
              "dismissed",
              "baseline",
              "returned_after_gap",
              "opened",
              "closed",
            ].map((move) => ["2026-11-02", move, 1]),
            moves.query,
          ),
          show: "bars",
        },
      ],
      paint,
    );
    // The pace is the total's dotted continuation, so it shares the total's.
    const series = (option.series as { name: string; color: string }[]).filter(
      (each) => each.name !== "At this pace",
    );
    // Every series token is drawn, beside the bands, the total and the floor.
    expect(series.length).toBe(12);
    // Tokens are compared as each look draws them, since two names can hold
    // one color.
    for (const look of [LIGHT, DARK]) {
      const drawn = series.map((each) => `${each.name} ${look.get(each.color) ?? each.color}`);
      const colors = drawn.map((each) => each.split(" ").at(-1));
      expect(new Set(colors).size, drawn.join(", ")).toBe(colors.length);
    }
  });

  it("draws the total, the pace to the no-fix floor and the floor where the answer carries them", () => {
    const option = timeOption([{ answer: backlog, show: "lines" }], paint);
    const series = option.series as {
      name: string;
      data: [number, number][];
      markLine?: { data: { yAxis: number }[] };
    }[];
    expect(series.map((each) => each.name)).toEqual([
      high,
      low,
      "Total",
      "At this pace",
      "No-fix floor",
    ]);
    expect(series[2]?.data.map((point) => point[1])).toEqual([15, 12]);
    const pace = series[3]?.data ?? [];
    expect(pace[0]?.[1]).toBe(12);
    // The line runs as far past today as the chart runs before it, a day
    // here, at two a day.
    expect(pace.at(-1)?.[1]).toBe(10);
    expect(series[4]?.markLine?.data).toEqual([{ yAxis: 2 }]);
    // Without a projection, none of the three is drawn.
    const unprojected: Answer = { ...backlog };
    delete unprojected.projection;
    const plain = timeOption([{ answer: unprojected, show: "lines" }], paint);
    expect((plain.series as { name: string }[]).map((each) => each.name)).toEqual([high, low]);
  });
});

describe("an answer without time", () => {
  const byTwo = answerOf(
    [
      { name: "ecosystem", kind: "text" },
      { name: "severity", kind: "text" },
      { name: "findings", kind: "count" },
    ],
    [
      ["deb", high, 3],
      ["deb", low, 1],
      ["golang", high, 2],
    ],
    { by: ["ecosystem", "severity"] },
  );

  it("draws a step per value of the first breakdown and a part per value of the second", () => {
    const bars = barsOf(byTwo);
    expect(bars.notes.parts.map((part) => part.label)).toEqual([high, low]);
    expect(bars.rows).toEqual([
      ["deb", 3, 1],
      ["golang", 2, 0],
    ]);
  });

  it("draws a heatmap cell per pair", () => {
    expect(heatOf(byTwo)).toEqual({
      across: ["deb", "golang"],
      down: [high, low],
      cells: [
        [0, 0, 3],
        [0, 1, 1],
        [1, 0, 2],
      ],
    });
  });

  it("draws a ring of the values holding anything", () => {
    const one = answerOf(
      [
        { name: "fix_state", kind: "text" },
        { name: "findings", kind: "count" },
      ],
      [
        ["fixed", 3],
        ["wont_fix", 0],
        ["not_fixed", 2],
      ],
      { by: ["fix_state"] },
    );
    const { ring, parts } = ringOf(one);
    expect(ring.rows).toEqual([
      ["fixed", 3],
      ["not_fixed", 2],
    ]);
    expect(parts.map((part) => part.label)).toEqual(["fixed", "not_fixed"]);
  });

  it("reads one period as what is open now", () => {
    const now = answerOf(
      [
        { name: "as_of", kind: "date" },
        { name: "severity", kind: "text" },
        { name: "issues_at_components", kind: "count" },
      ],
      [
        ["2026-11-02", high, 8],
        ["2026-11-02", low, 4],
      ],
      { from: "backlog", by: ["severity"], every: { column: "as_of", unit: "day", last: 1 } },
    );
    expect(ringOf(now).ring.rows).toEqual([
      [high, 8],
      [low, 4],
    ]);
  });

  it("states each total where there is no breakdown", () => {
    const totals = answerOf(
      [
        { name: "findings", kind: "count" },
        { name: "issues", kind: "count" },
      ],
      [[7, 3]],
    );
    expect(numbersOf(totals, { findings: "Findings", issues: "Issues" })).toEqual([
      { label: "Findings", value: 7 },
      { label: "Issues", value: 3 },
    ]);
  });
});
