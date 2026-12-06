// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import type { Answer } from "../../api/chartQuery";
import type { ChartType } from "../builder";
import {
  chartListable,
  countedOfHit,
  countedOfNumber,
  countedOfRange,
  countedOfRow,
  lineAcross,
  rangeListable,
} from "./counted";
import type { Definition, Display } from "./definition";
import { optionOf } from "./draw";
import { tableOf } from "./table";
import { BANDS } from "../severities";

// Bands named once, from the ladder.
const [critical, high] = BANDS;

type Column = { name: string; kind: "text" | "boolean" | "count" | "date" };

function answerOf(columns: Column[], rows: unknown[][], query: Answer["query"]): Answer {
  return {
    columns: columns.map((column) => ({ ...column, label: column.name })),
    rows,
    truncated: false,
    notes: {},
    query,
  };
}

function chart(shows: (ChartType | "")[], display: Display = {}): Definition {
  return { layers: shows.map((show, i) => ({ q: `q${i}`, show })), display };
}

const daily = { column: "moved_at", unit: "day", last: 3 } as const;

// Moves by day broken down by move: fixed and new on two days.
const moves = answerOf(
  [
    { name: "moved_at", kind: "date" },
    { name: "move", kind: "text" },
    { name: "moves", kind: "count" },
  ],
  [
    ["2026-03-01", "fixed", 2],
    ["2026-03-01", "new", 1],
    ["2026-03-02", "fixed", 4],
    ["2026-03-03", "new", 5],
  ],
  { from: "moves", every: daily, by: ["move"], measures: ["moves"] },
);

type Drawn = { id?: string; data?: unknown[] };

// Every point the chart draws from a series with an id, as a hit on it.
function hitsOf(definition: Definition, answers: Answer[]) {
  const series = (optionOf(definition, answers, (t) => t)?.series ?? []) as Drawn[];
  return series.flatMap((each, seriesIndex) =>
    each.id
      ? (each.data ?? []).map((_, dataIndex) => ({ seriesIndex, seriesId: each.id, dataIndex }))
      : [],
  );
}

describe("a click on a chart over time", () => {
  it("names the layer's query, the count, the period and the series' value of each point", () => {
    const definition = chart(["bars"]);
    const opened = hitsOf(definition, [moves]).map((hit) => countedOfHit(definition, [moves], hit));
    expect(opened).toEqual([
      { text: "q0", count: "moves", from: "2026-03-01", value: ["move:fixed"] },
      { text: "q0", count: "moves", from: "2026-03-02", value: ["move:fixed"] },
      { text: "q0", count: "moves", from: "2026-03-03", value: ["move:fixed"] },
      { text: "q0", count: "moves", from: "2026-03-01", value: ["move:new"] },
      { text: "q0", count: "moves", from: "2026-03-02", value: ["move:new"] },
      { text: "q0", count: "moves", from: "2026-03-03", value: ["move:new"] },
    ]);
  });

  it("names a later layer's own query and no value where it breaks nothing down", () => {
    const backlog = answerOf(
      [
        { name: "as_of", kind: "date" },
        { name: "open", kind: "count" },
      ],
      [
        ["2026-03-01", 9],
        ["2026-03-02", 8],
      ],
      { from: "backlog", every: { column: "as_of", unit: "day", last: 2 }, measures: ["open"] },
    );
    const definition = chart(["lines", "bars"]);
    const opened = hitsOf(definition, [backlog, moves])
      .map((hit) => countedOfHit(definition, [backlog, moves], hit))
      .filter((each) => each?.text === "q0");
    expect(opened).toEqual([
      { text: "q0", count: "open", from: "2026-03-01", value: [] },
      { text: "q0", count: "open", from: "2026-03-02", value: [] },
    ]);
  });

  it("opens nothing on a running total, which counts no period of its own", () => {
    const definition = chart(["lines"], { series: { fixed: { running: true } } });
    const opened = hitsOf(definition, [moves]).map((hit) => countedOfHit(definition, [moves], hit));
    expect(opened.filter((each) => each?.value?.[0] === "move:fixed")).toEqual([]);
    expect(opened.filter((each) => each?.value?.[0] === "move:new")).toHaveLength(3);
  });

  it("opens a chart by build date or of code findings as any other", () => {
    const built = { ...moves, query: { ...moves.query, every: { ...daily, column: "built_at" } } };
    const code = { ...moves, query: { ...moves.query, from: "code_moves" } };
    for (const answer of [built, code]) {
      expect(chartListable(chart(["bars"]), [answer])).toBe(true);
      expect(rangeListable(chart(["bars"]), [answer])).toBe(true);
      const definition = chart(["bars"]);
      const opened = hitsOf(definition, [answer]).map((hit) =>
        countedOfHit(definition, [answer], hit),
      );
      expect(opened[0]).toEqual({
        text: "q0",
        count: "moves",
        from: "2026-03-01",
        value: ["move:fixed"],
      });
    }
  });
});

// What was open at each of three days, as the burndown's line draws it.
const open = answerOf(
  [
    { name: "as_of", kind: "date" },
    { name: "open", kind: "count" },
  ],
  [
    ["2026-02-28", 10],
    ["2026-03-01", 9],
    ["2026-03-02", 6],
    ["2026-03-03", 11],
  ],
  { from: "backlog", every: { column: "as_of", unit: "day", last: 4 }, measures: ["open"] },
);

describe("a range dragged across moves", () => {
  it("is every move of the periods inside it, from the first to the last", () => {
    const definition = chart(["bars"]);
    expect(rangeListable(definition, [moves])).toBe(true);
    expect(countedOfRange(definition, [moves], "2026-02-01", "2026-03-02")).toEqual({
      text: "q0",
      from: "2026-03-01",
      through: "2026-03-02",
      change: true,
    });
    expect(countedOfRange(definition, [moves], "2026-03-03", "2026-03-03")).toEqual({
      text: "q0",
      from: "2026-03-03",
      through: "2026-03-03",
      change: true,
    });
    expect(countedOfRange(definition, [moves], "2026-04-01", "2026-04-02")).toBe(undefined);
  });

  it("moves the line beside it from the day before the range to its last", () => {
    const definition = chart(["lines", "bars"]);
    const asked = countedOfRange(definition, [open, moves], "2026-03-01", "2026-03-02");
    expect(asked?.text).toBe("q1");
    expect(lineAcross(definition, [open, moves], asked ?? { text: "" })).toEqual({
      label: "open",
      was: 10,
      is: 6,
      since: "2026-02-28",
      to: "2026-03-02",
    });
  });

  it("claims no line broken down, or whose ends draw nothing", () => {
    const definition = chart(["lines", "bars"]);
    const bySeverity = {
      ...open,
      columns: [
        { name: "as_of", kind: "date", label: "as_of" },
        { name: "severity", kind: "text", label: "severity" },
        { name: "open", kind: "count", label: "open" },
      ],
      rows: [["2026-03-01", "high", 9]],
    } as Answer;
    const asked = { text: "q1", from: "2026-03-01", through: "2026-03-02", change: true };
    expect(lineAcross(definition, [bySeverity, moves], asked)).toBe(undefined);
    expect(lineAcross(definition, [open, moves], { ...asked, from: "2026-02-28" })).toBe(undefined);
  });
});

describe("a range dragged across a backlog", () => {
  it("compares the snapshots at its ends, or opens one alone", () => {
    const definition = chart(["lines"]);
    expect(rangeListable(definition, [open])).toBe(true);
    const asked = countedOfRange(definition, [open], "2026-03-01", "2026-03-03");
    expect(asked).toEqual({
      text: "q0",
      count: "open",
      from: "2026-03-01",
      through: "2026-03-03",
      change: true,
    });
    expect(lineAcross(definition, [open], asked ?? { text: "" })).toMatchObject({
      was: 9,
      is: 11,
      since: "2026-03-01",
    });
    expect(countedOfRange(definition, [open], "2026-03-02", "2026-03-02")).toEqual({
      text: "q0",
      count: "open",
      from: "2026-03-02",
    });
  });

  it("is no range on a chart of neither moves nor a backlog", () => {
    const opened = { ...moves, query: { ...moves.query, from: "open_findings" } };
    expect(rangeListable(chart(["bars"]), [opened])).toBe(false);
  });
});

describe("a click on a chart of what is open", () => {
  // Open findings by severity and fix, as one snapshot of no period.
  const open = answerOf(
    [
      { name: "severity", kind: "text" },
      { name: "fix_released", kind: "boolean" },
      { name: "findings", kind: "count" },
    ],
    [
      [critical, true, 3],
      [critical, false, 1],
      [high, true, 2],
    ],
    { from: "open_findings", by: ["severity", "fix_released"], measures: ["findings"] },
  );

  it("names a bar's step and part", () => {
    const definition = chart(["stacked"]);
    expect(countedOfHit(definition, [open], { seriesIndex: 1, dataIndex: 0 })).toEqual({
      text: "q0",
      count: "findings",
      from: undefined,
      value: ["severity:critical", "fix_released:false"],
    });
    expect(countedOfHit(definition, [open], { seriesIndex: 0, dataIndex: 1 })).toEqual({
      text: "q0",
      count: "findings",
      from: undefined,
      value: ["severity:high", "fix_released:true"],
    });
  });

  it("names a heatmap's cell by both values", () => {
    expect(countedOfHit(chart(["heatmap"]), [open], { seriesIndex: 0, dataIndex: 1 })).toEqual({
      text: "q0",
      count: "findings",
      from: undefined,
      value: ["severity:critical", "fix_released:false"],
    });
  });

  it("names a ring's slice by its value", () => {
    const bySeverity = answerOf(
      [
        { name: "severity", kind: "text" },
        { name: "findings", kind: "count" },
      ],
      [
        [critical, 0],
        [high, 2],
      ],
      { from: "open_findings", by: ["severity"], measures: ["findings"] },
    );
    // A slice of nothing is not drawn, so the first slice is high.
    expect(countedOfHit(chart(["ring"]), [bySeverity], { seriesIndex: 0, dataIndex: 0 })).toEqual({
      text: "q0",
      count: "findings",
      from: undefined,
      value: ["severity:high"],
    });
  });

  it("names a number by its count", () => {
    const totals = answerOf([{ name: "issues", kind: "count" }], [[4]], {
      from: "open_findings",
      measures: ["issues"],
    });
    expect(countedOfNumber(chart(["number"]), totals, "issues")).toEqual({
      text: "q0",
      count: "issues",
      from: undefined,
    });
  });

  it("names a row of a table by every value in it", () => {
    expect(countedOfRow("q0", open, ["high", true, 2], "findings")).toEqual({
      text: "q0",
      count: "findings",
      from: undefined,
      value: ["severity:high", "fix_released:true"],
    });
  });
});

describe("small multiples", () => {
  it("names a line by its value and its panel's", () => {
    const twice = answerOf(
      [
        { name: "moved_at", kind: "date" },
        { name: "move", kind: "text" },
        { name: "severity", kind: "text" },
        { name: "moves", kind: "count" },
      ],
      [
        ["2026-03-01", "fixed", "high", 2],
        ["2026-03-02", "new", "low", 1],
      ],
      { from: "moves", every: daily, by: ["move", "severity"], measures: ["moves"] },
    );
    // Panel high holds fixed; panel low holds new, the second series.
    expect(countedOfHit(chart(["lines"]), [twice], { seriesIndex: 1, dataIndex: 1 })).toEqual({
      text: "q0",
      count: "moves",
      from: "2026-03-02",
      value: ["move:new", "severity:low"],
    });
  });
});

describe("a chart's table", () => {
  it("links each count over time to what it counted", () => {
    const table = tableOf(chart(["bars"]), [moves]);
    const fixed = table.rows[1]?.[1];
    expect(fixed?.said).toBe("4");
    expect(fixed?.to).toBe(
      "/analytics/counted?text=q0&count=moves&from=2026-03-02&value=move%3Afixed",
    );
  });

  it("links back to the screen it was read on, with the count as drawn", () => {
    const table = tableOf(chart(["bars"]), [moves], "/analytics/findings-burndown");
    const fixed = table.rows[1]?.[1];
    expect(fixed?.to).toBe(
      "/analytics/counted?text=q0&count=moves&from=2026-03-02&value=move%3Afixed" +
        "&back=%2Fanalytics%2Ffindings-burndown",
    );
    expect(fixed?.state).toMatchObject({ count: 4 });
  });
});
