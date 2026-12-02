// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import type { ChartQuery } from "../api/chartQuery";
import {
  type Shape,
  chartParams,
  defaultType,
  layerRefusal,
  linkedLayers,
  shapeOf,
  tooLong,
  typeDrawn,
  typesFor,
} from "./builder";
import { TEXT_LIMIT } from "./queryText";

const shape = (over: Partial<Shape>): Shape => ({
  overTime: false,
  event: false,
  breakdowns: 0,
  measures: 1,
  ...over,
});

describe("the types a query's shape takes", () => {
  it.each([
    ["no breakdown, no time", shape({}), ["number", "table"]],
    ["one breakdown, no time", shape({ breakdowns: 1 }), ["bars", "ring", "table"]],
    [
      "one breakdown and two measures, no time",
      shape({ breakdowns: 1, measures: 2 }),
      ["bars", "stacked", "ring", "table"],
    ],
    ["two breakdowns, no time", shape({ breakdowns: 2 }), ["bars", "stacked", "heatmap", "table"]],
    ["over a snapshot column", shape({ overTime: true }), ["lines", "table"]],
    [
      "a breakdown over a snapshot column",
      shape({ overTime: true, breakdowns: 1 }),
      ["lines", "area", "table"],
    ],
    [
      "flows per period",
      shape({ overTime: true, event: true, breakdowns: 1 }),
      ["lines", "area", "bars", "stacked", "table"],
    ],
    [
      "a total of flows per period",
      shape({ overTime: true, event: true }),
      ["lines", "bars", "table"],
    ],
    ["three breakdowns", shape({ breakdowns: 3 }), ["table"]],
    ["three breakdowns over time", shape({ overTime: true, breakdowns: 3 }), ["table"]],
  ])("%s", (_, given, offered) => {
    expect(typesFor(given)).toEqual(offered);
  });

  it("defaults to lines over time, bars by a breakdown, and a number with neither", () => {
    expect(defaultType(shape({ overTime: true, breakdowns: 1 }))).toBe("lines");
    expect(defaultType(shape({ breakdowns: 1 }))).toBe("bars");
    expect(defaultType(shape({}))).toBe("number");
    expect(defaultType(shape({ breakdowns: 3 }))).toBe("table");
  });

  it("draws the type asked only where the shape takes it", () => {
    expect(typeDrawn("ring", shape({ breakdowns: 1 }))).toBe("ring");
    expect(typeDrawn("ring", shape({ breakdowns: 2 }))).toBe("bars");
    expect(typeDrawn("heatmap", shape({ overTime: true }))).toBe("lines");
    expect(typeDrawn("", shape({}))).toBe("number");
  });

  it("reads one period as no time axis, so what is open now is a ring", () => {
    const now: ChartQuery = {
      from: "backlog",
      measures: ["issues_at_components"],
      by: ["severity"],
      every: { column: "as_of", unit: "day", last: 1 },
    };
    expect(shapeOf(now, false).overTime).toBe(false);
    expect(typeDrawn("ring", shapeOf(now, false))).toBe("ring");
    expect(shapeOf({ ...now, every: { column: "as_of", unit: "day", last: 30 } }, false)).toEqual({
      overTime: true,
      event: false,
      breakdowns: 1,
      measures: 1,
    });
  });
});

describe("a layer over the first query", () => {
  const backlog: ChartQuery = {
    from: "backlog",
    measures: ["issues_at_components"],
    by: ["severity"],
    every: { column: "as_of", unit: "day", last: 30 },
  };
  const moves: ChartQuery = {
    from: "moves",
    measures: ["moves"],
    by: ["move"],
    every: { column: "moved_at", unit: "day", last: 30 },
  };

  it("shares the time axis of a query over the same periods", () => {
    expect(layerRefusal(backlog, moves)).toBeNull();
  });

  it.each([
    [
      "a first query with no time",
      { ...backlog, every: undefined },
      moves,
      "Layers need a chart over time. Set Over on the first query.",
    ],
    [
      "a first query of one period",
      { ...backlog, every: { column: "as_of", unit: "day", last: 1 } },
      moves,
      "Layers need a chart over time. Set Over on the first query.",
    ],
    [
      "a layer with no time",
      backlog,
      { measures: ["findings"], by: ["severity"] },
      "A layer needs Over, like the first query.",
    ],
    [
      "another unit",
      backlog,
      { ...moves, every: { column: "moved_at", unit: "week", last: 30 } },
      "A layer counts every day, like the first query.",
    ],
    [
      "another window",
      backlog,
      { ...moves, every: { column: "moved_at", unit: "day", last: 12 } },
      "A layer covers the same window as the first query.",
    ],
    [
      "a window from a day against one of so many days",
      backlog,
      { ...moves, every: { column: "moved_at", unit: "day", since: "2026-11-01" } },
      "A layer covers the same window as the first query.",
    ],
    [
      "a first query of panels",
      { ...backlog, by: ["severity", "fix_released"] },
      moves,
      "A chart of panels takes no layer.",
    ],
    [
      "a layer of two breakdowns",
      backlog,
      { ...moves, by: ["move", "severity"] },
      "A layer takes one breakdown at most.",
    ],
  ])("is refused for %s", (_, first, layer, said) => {
    expect(layerRefusal(first, layer)).toBe(said);
  });
});

describe("a chart's link", () => {
  it("carries each query's text and type, in order, and reads back the same", () => {
    const layers = [
      {
        text: "SELECT severity, COUNT(*) FROM open_findings WHERE product = 'a&b=c?d#e' GROUP BY severity",
        show: "ring",
      },
      {
        text: "SELECT moved_at, move, COUNT(*) FROM moves EVERY moved_at DAY GROUP BY move",
        show: "bars",
      },
    ];
    const params = chartParams(layers);
    expect(params.getAll("q")).toHaveLength(2);
    expect(linkedLayers(new URLSearchParams(params.toString()))).toEqual(layers);
  });

  it("leaves a missing type to the shape", () => {
    expect(linkedLayers(new URLSearchParams("q=SELECT+COUNT(*)+FROM+open_findings"))).toEqual([
      { text: "SELECT COUNT(*) FROM open_findings", show: "" },
    ]);
  });

  it("holds a text to the server's limit in characters, not in code units", () => {
    expect(tooLong("x".repeat(TEXT_LIMIT))).toBe(false);
    expect(tooLong("x".repeat(TEXT_LIMIT + 1))).toBe(true);
    // A character outside the basic plane is two code units and one character.
    expect(tooLong("\u{1F600}".repeat(TEXT_LIMIT))).toBe(false);
    expect(tooLong("\u{1F600}".repeat(TEXT_LIMIT + 1))).toBe(true);
  });
});
