// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// @ts-expect-error - node's file reader, which the browser types this source is checked against do not declare
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Answer } from "../../api/chartQuery";
import type { ChartOption } from "../chartbase";
import { BANDS } from "../severities";
import type { ChartType } from "../builder";
import type { Definition, Display } from "./definition";
import { BURN_DAYS, namedBurnAnswers } from "./burnFixture";
import { burndownChart } from "./builtins";
import { kindOf, numbersOf, optionOf, seriesOf } from "./draw";
import { heatOf, panelCount } from "./multiples";
import { tableOf } from "./table";

// Bands named once, from the ladder.
const [critical, high, , low] = BANDS;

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
  projection?: Answer["projection"],
): Answer {
  return {
    columns: columns.map((column) => ({ ...column, label: column.label ?? column.name })),
    rows,
    truncated: false,
    notes: {},
    query,
    ...(projection ? { projection } : {}),
  };
}

// A definition of layers drawn as the types given, with a display.
function chart(
  shows: (ChartType | "")[],
  display: Display = {},
  panels: number[] = [],
): Definition {
  return {
    layers: shows.map((show, i) => ({
      q: `q${i}`,
      show,
      ...(panels[i] ? { panel: panels[i] } : {}),
    })),
    display,
  };
}

type Drawn = {
  name: string;
  type: string;
  color: string;
  xAxisIndex: number;
  yAxisIndex: number;
  data: [number, number | null][];
  stack?: string;
  endLabel?: object;
  lineStyle?: { type?: string };
};

const seriesIn = (option: ChartOption | null) => (option?.series ?? []) as Drawn[];
const named = (option: ChartOption | null, name: string) =>
  seriesIn(option).find((each) => each.name === name);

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

describe("small multiples", () => {
  it("give their table the answer's own rows, each breakdown its own column", () => {
    expect(tableOf(chart(["table"]), [twoWays])).toEqual(tableOf(chart(["lines"]), [twoWays]));
    const table = tableOf(chart(["table"]), [twoWays]);
    expect(table.headings).toHaveLength(4);
    expect(table.rows).toHaveLength(8);
    expect(table.rows[4]?.map((cell) => cell.said)).toEqual(["2026-11-02", critical, "true", "5"]);
  });

  it("draw a panel per value of the second breakdown, a line per value of the first", () => {
    const option = optionOf(chart(["lines"]), [twoWays], paint);
    expect(kindOf("lines", twoWays)).toBe("multiples");
    expect(option?.grid).toHaveLength(2);
    expect(
      seriesIn(option).map((each) => [
        `${each.name}@${each.xAxisIndex}`,
        each.data.map((d) => d[1]),
      ]),
    ).toEqual([
      [`${critical}@0`, [1, 5]],
      [`${high}@0`, [3, 7]],
      [`${critical}@1`, [2, 6]],
      [`${high}@1`, [4, 8]],
    ]);
    expect((option?.title as { text: string }[]).map((title) => title.text)).toEqual([
      "true",
      "false",
    ]);
    // A value keeps its color in every panel, so one legend entry reads for all.
    const colors = seriesIn(option)
      .filter((each) => each.name === critical)
      .map((each) => each.color);
    expect(new Set(colors).size).toBe(1);
  });

  it("move the pointer, the zoom and the date range of every panel together", () => {
    const option = optionOf(chart(["lines"]), [twoWays], paint);
    expect(option?.axisPointer).toEqual({ link: [{ xAxisIndex: "all" }] });
    const axes = option?.xAxis as { min: number; max: number }[];
    expect(new Set(axes.map((axis) => `${axis.min}-${axis.max}`)).size).toBe(1);
    for (const each of option?.dataZoom as { xAxisIndex: number[] }[]) {
      expect(each.xAxisIndex).toEqual([0, 1]);
    }
  });

  it("draw the first panels and count the rest", () => {
    const many = answerOf(
      twoWays.columns ?? [],
      Array.from({ length: 15 }, (_, i) => ["2026-11-01", high, `p${i}`, i]),
      twoWays.query,
    );
    expect(optionOf(chart(["lines"]), [many], paint)?.grid).toHaveLength(12);
    expect(panelCount(many)).toBe(15);
  });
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

describe("an answer over time", () => {
  it("names a series by its count where there is no breakdown, and by value and count with several", () => {
    const totals = answerOf(
      [
        { name: "opened_at", kind: "date" },
        { name: "findings", kind: "count", label: "Findings" },
        { name: "critical_ones", kind: "count", label: "Critical ones" },
      ],
      [["2026-11-01", 4, 2]],
      { every: { column: "opened_at", unit: "week", last: 4 } },
    );
    expect(seriesOf(totals, 0).map((each) => [each.key, each.label])).toEqual([
      ["findings", "Findings"],
      ["critical_ones", "Critical ones"],
    ]);
    const both = answerOf(
      [
        { name: "as_of", kind: "date" },
        { name: "severity", kind: "text" },
        { name: "open", kind: "count", label: "Open" },
        { name: "no_fix_yet", kind: "count", label: "No fix yet" },
      ],
      [["2026-11-01", high, 4, 1]],
      { every: OVER },
    );
    expect(seriesOf(both, 0).map((each) => [each.key, each.label])).toEqual([
      [`${high}:open`, `${high} · Open`],
      [`${high}:no_fix_yet`, `${high} · No fix yet`],
    ]);
  });

  it("names every series, legend entry and heading as its query names it", () => {
    const answer = answerOf(
      [
        { name: "as_of", kind: "date", label: "Scan date" },
        { name: "open", kind: "count", label: "Open" },
        { name: "no_fix_yet", kind: "count", label: "No fix yet" },
      ],
      [["2026-11-01", 4, 1]],
      { every: OVER },
    );
    const definition = chart(["lines"], { series: { open: { running: true } } });
    const option = optionOf(definition, [answer], paint);
    const names = seriesOf(answer, 0).map((each) => each.label);
    expect(seriesIn(option).map((each) => each.name)).toEqual(names);
    expect(tableOf(definition, [answer]).headings.map((each) => each.said)).toEqual([
      "Scan date",
      "Open, running total",
      "No fix yet",
    ]);
  });

  it("draws each layer on its own y axis, the first on the left", () => {
    const option = optionOf(chart(["lines", "bars"]), [backlog, moves], paint);
    const axes = option?.yAxis as { position?: string }[];
    expect(axes.map((axis) => axis.position ?? "left")).toEqual(["left", "right"]);
    expect(seriesIn(option).filter((each) => each.yAxisIndex === 1)).toEqual([
      expect.objectContaining({ name: "fixed", type: "bar" }),
    ]);
  });

  it("draws a layer in the panel the definition names, on the same time axis", () => {
    const option = optionOf(chart(["lines", "bars"], {}, [0, 1]), [backlog, moves], paint);
    expect(option?.grid).toHaveLength(2);
    expect(named(option, "fixed")?.xAxisIndex).toBe(1);
    const axes = option?.xAxis as { min: number; max: number }[];
    expect(axes[1]).toMatchObject({ min: axes[0]?.min, max: axes[0]?.max });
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
    const option = optionOf(chart(["bars"]), [monthly], paint);
    expect(named(option, "fixed")?.data.map(([x]) => x)).toEqual([
      Date.UTC(2026, 9, 31),
      Date.UTC(2026, 10, 30),
      Date.UTC(2026, 11, 31),
    ]);
    const tooltip = option?.tooltip as { formatter: (params: unknown) => string };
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
    const option = optionOf(chart(["lines", "bars"]), [backlog, later], paint);
    expect(named(option, "fixed")?.data).toEqual([[Date.UTC(2026, 10, 2), 3]]);
  });

  it("draws no two series of a layered chart in one color", () => {
    const everyMove = answerOf(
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
    );
    const series = seriesIn(optionOf(chart(["lines", "bars"]), [backlog, everyMove], paint));
    expect(series).toHaveLength(10);
    // Tokens are compared as each look draws them, since two names can hold
    // one color.
    for (const look of [LIGHT, DARK]) {
      const drawn = series.map((each) => `${each.name} ${look.get(each.color) ?? each.color}`);
      const colors = drawn.map((each) => each.split(" ").at(-1));
      expect(new Set(colors).size, drawn.join(", ")).toBe(colors.length);
    }
  });

  it("draws the projection dotted through the server's points, in its count's color", () => {
    const projected = answerOf(
      [
        { name: "as_of", kind: "date" },
        { name: "open", kind: "count", label: "Open" },
      ],
      [
        ["2026-11-01", 15],
        ["2026-11-02", 12],
      ],
      { from: "backlog", every: OVER },
      {
        measure: "open",
        name: "at_this_pace",
        label: "At this pace",
        pace: { days: 2, from: 12, to: 8, marks: 0, per_day: 2, converging: true },
        targets: [{ count: 0, reached_on: "2026-11-08" }],
        points: [
          { at: "2026-11-02", count: 12 },
          { at: "2026-11-03", count: 10 },
        ],
      },
    );
    const option = optionOf(
      chart(["lines"], { series: { open: { color: "accent" } } }),
      [projected],
      paint,
    );
    expect(named(option, "At this pace")).toMatchObject({
      color: "var(--accent)",
      lineStyle: { type: "dotted" },
      data: [
        [Date.UTC(2026, 10, 2), 12],
        [Date.UTC(2026, 10, 3), 10],
      ],
    });
    const plain: Answer = { ...projected };
    delete plain.projection;
    expect(seriesIn(optionOf(chart(["lines"]), [plain], paint)).map((each) => each.name)).toEqual([
      "Open",
    ]);
  });

  it("draws a null as a gap, and writes it as a dash", () => {
    const gapped = answerOf(
      [
        { name: "moved_at", kind: "date", label: "Date moved" },
        { name: "changed", kind: "count", label: "Changed" },
      ],
      [
        ["2026-11-01", 2],
        ["2026-11-02", null],
      ],
      { every: { column: "moved_at", unit: "day", last: 2 } },
    );
    const definition = chart(["bars"]);
    expect(named(optionOf(definition, [gapped], paint), "Changed")?.data.map((d) => d[1])).toEqual([
      2,
      null,
    ]);
    expect(tableOf(definition, [gapped]).rows.map((row) => row[1]?.said)).toEqual(["2", "—"]);
  });

  it("draws what the display says: below zero, a running total, an end label, a line, a mark", () => {
    const answer = answerOf(
      [
        { name: "moved_at", kind: "date" },
        { name: "added", kind: "count", label: "Added" },
        { name: "done", kind: "count", label: "Done" },
        { name: "first_scan", kind: "count", label: "First scan" },
      ],
      [
        ["2026-11-01", 2, 1, 9],
        ["2026-11-02", 3, 2, 0],
      ],
      { every: { column: "moved_at", unit: "day", last: 2 } },
    );
    const option = optionOf(
      chart(["bars"], {
        series: {
          added: { running: true, end: true, line: "dashed" },
          done: { below: true },
        },
        marks: ["first_scan"],
      }),
      [answer],
      paint,
    );
    expect(named(option, "Added")).toMatchObject({
      type: "line",
      lineStyle: { type: "dashed" },
      data: [
        [Date.UTC(2026, 10, 1), 2],
        [Date.UTC(2026, 10, 2), 5],
      ],
    });
    expect(named(option, "Added")?.endLabel).toBeDefined();
    expect(named(option, "Done")).toMatchObject({ type: "bar", stack: "out" });
    expect(named(option, "Done")?.data.map((d) => d[1])).toEqual([-1, -2]);
    expect(named(option, "First scan")?.type).toBe("line");
    expect(
      (named(option, "First scan") as { markLine?: { data: { xAxis: number }[] } }).markLine?.data,
    ).toEqual([{ xAxis: Date.UTC(2026, 10, 1) }]);
  });
});

// The burndown's three panels over each of its projections: what is left,
// the day's flows, and added and done.
const BURNDOWNS = Object.entries(namedBurnAnswers(BURN_DAYS)).map(([name, answers]) => ({
  name,
  option: optionOf(burndownChart([], "", name !== "zero"), [answers.backlog, answers.moves], paint),
}));

type Legend = { type?: string; orient?: string; top?: number; data?: string[] };
type Grid = { top: number; height: number };

const legendsOf = (option: ChartOption | null) => (option?.legend ?? []) as Legend[];

// A legend's line: 11 px text and the library's 5 px padding above and below.
const LEGEND_LINE = 24;

// A title's line: 12 px text and the same padding.
const TITLE_LINE = 22;

describe("a chart of several panels over time", () => {
  it("covers some charts", () => expect(BURNDOWNS.length).toBeGreaterThan(0));

  for (const { name, option } of BURNDOWNS) {
    it(`lists in each panel's legend exactly that panel's series and marks, projection ${name}`, () => {
      const grids = (option?.grid ?? []) as Grid[];
      const legends = legendsOf(option);
      expect(grids.length).toBe(3);
      expect(legends.length).toBe(grids.length);
      legends.forEach((legend, panel) => {
        const own = [
          ...new Set(
            seriesIn(option)
              .filter((each) => each.xAxisIndex === panel)
              .map((each) => each.name),
          ),
        ];
        expect(own.length).toBeGreaterThan(0);
        expect(legend.data).toEqual(own);
      });
      expect(legends[0]?.data).toContain("First scan or returned after a gap");
      expect(legends[2]?.data).toEqual(["Added", "Done"]);
    });

    it(`lists every series in exactly one legend, projection ${name}`, () => {
      const names = [...new Set(seriesIn(option).map((each) => each.name))];
      expect(names.length).toBeGreaterThan(0);
      const listed = legendsOf(option).flatMap((legend) => legend.data ?? []);
      for (const each of names) {
        expect(
          listed.filter((entry) => entry === each),
          each,
        ).toHaveLength(1);
      }
      expect(listed.length).toBe(names.length);
    });

    it(`lays each legend on one line that scrolls, projection ${name}`, () => {
      const legends = legendsOf(option);
      expect(legends.length).toBeGreaterThan(1);
      for (const legend of legends) {
        expect(legend.type).toBe("scroll");
        expect(legend.orient).toBe("horizontal");
      }
    });

    it(`keeps each legend clear of every panel, just above its own, projection ${name}`, () => {
      const grids = (option?.grid ?? []) as Grid[];
      const legends = legendsOf(option);
      expect(legends.length).toBe(grids.length);
      legends.forEach((legend, panel) => {
        const top = legend.top ?? 0;
        const bottom = top + LEGEND_LINE;
        for (const grid of grids) {
          expect(bottom <= grid.top || top >= grid.top + grid.height, `legend ${panel}`).toBe(true);
        }
        const own = grids[panel];
        const above = grids[panel - 1];
        expect(own && bottom <= own.top).toBe(true);
        expect(!above || top >= above.top + above.height).toBe(true);
      });
    });
  }

  it("sets a lone panel's title above its legend, and the legend just above the panel", () => {
    const option = optionOf(chart(["lines"], { panels: [{ title: "Open" }] }), [backlog], paint);
    const legend = option?.legend as Legend;
    const title = option?.title as { top: number };
    const grid = (option?.grid as Grid[])[0];
    expect(title.top + TITLE_LINE).toBeLessThanOrEqual(legend.top ?? 0);
    expect(grid && (legend.top ?? 0) + LEGEND_LINE).toBeLessThanOrEqual(grid?.top ?? 0);
  });

  it("sets a panel's title above its legend", () => {
    const option = BURNDOWNS[0]?.option ?? null;
    const title = option?.title as { top: number } | undefined;
    const legend = legendsOf(option)[2];
    expect(title && legend && title.top + TITLE_LINE <= (legend.top ?? 0)).toBe(true);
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
    const option = optionOf(chart(["stacked"]), [byTwo], paint);
    expect(kindOf("stacked", byTwo)).toBe("bars");
    expect(seriesIn(option).map((each) => [each.name, each.data])).toEqual([
      [high, [3, 2]],
      [low, [1, 0]],
    ]);
  });

  it("leaves a count the display keeps to the table out of the bars", () => {
    const counted = answerOf(
      [
        { name: "release", kind: "text" },
        { name: "open_issues", kind: "count", label: "Open issues" },
        { name: "no_fix_yet", kind: "count", label: "No fix yet" },
        { name: "fixable", kind: "count", label: "Fixable" },
      ],
      [
        ["v1", 4, 3, 1],
        ["v2", 2, 2, 0],
      ],
      { by: ["release"] },
    );
    const stacked = optionOf(
      chart(["stacked"], { series: { open_issues: { hidden: true } } }),
      [counted],
      paint,
    );
    expect(seriesIn(stacked).map((each) => [each.name, each.data])).toEqual([
      ["No fix yet", [3, 2]],
      ["Fixable", [1, 0]],
    ]);
    const totals = optionOf(
      chart(["bars"], { series: { no_fix_yet: { hidden: true }, fixable: { hidden: true } } }),
      [counted],
      paint,
    );
    expect(seriesIn(totals).map((each) => each.name)).toEqual(["Open issues"]);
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
    const option = optionOf(chart(["ring"]), [one], paint);
    const ring = seriesIn(option)[0] as unknown as { data: { name: string; value: number }[] };
    expect(ring.data.map((each) => [each.name, each.value])).toEqual([
      ["fixed", 3],
      ["not_fixed", 2],
    ]);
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
    expect(kindOf("ring", now)).toBe("ring");
    const ring = seriesIn(optionOf(chart(["ring"]), [now], paint))[0] as unknown as {
      data: { name: string; value: number }[];
    };
    expect(ring.data.map((each) => [each.name, each.value])).toEqual([
      [high, 8],
      [low, 4],
    ]);
    const bars = seriesIn(optionOf(chart(["bars"]), [now], paint));
    expect(bars.map((each) => each.data)).toEqual([[8, 4]]);
  });

  it("states each total where there is no breakdown", () => {
    const totals = answerOf(
      [
        { name: "findings", kind: "count", label: "Findings" },
        { name: "issues", kind: "count", label: "Issues" },
      ],
      [[7, 3]],
    );
    expect(numbersOf(totals)).toEqual([
      { label: "Findings", column: "findings", value: 7 },
      { label: "Issues", column: "issues", value: 3 },
    ]);
  });
});
