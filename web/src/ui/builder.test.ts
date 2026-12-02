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
  TYPES,
  lacking,
  overFor,
  shapeOf,
  tooLong,
  typeDrawn,
  typeNote,
  typesFor,
} from "./builder";
import { TEXT_LIMIT } from "./queryText";

const shape = (over: Partial<Shape>): Shape => ({
  now: "here",
  overTime: false,
  onePeriod: false,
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
    expect(shapeOf(now, false, "here").overTime).toBe(false);
    expect(shapeOf(now, false, "here").onePeriod).toBe(true);
    expect(typeDrawn("ring", shapeOf(now, false, "here"))).toBe("ring");
    expect(
      shapeOf({ ...now, every: { column: "as_of", unit: "day", last: 30 } }, false, "here"),
    ).toEqual({
      overTime: true,
      onePeriod: false,
      event: false,
      breakdowns: 1,
      measures: 1,
      now: "here",
    });
  });
});

describe("what a type needs of a shape", () => {
  // Every shape a query can take: with or without time, over an event column
  // or not, none to three breakdowns, one or two measures.
  // Over offers Now on open findings alone, so a table read over time is
  // over periods, or one period where its text says so.
  const shapes = [false, true].flatMap((overTime) =>
    [false, true].flatMap((event) =>
      [0, 1, 2, 3].flatMap((breakdowns) =>
        [1, 2].flatMap((measures) =>
          (["here", "open", "none"] as const)
            .filter((now) => now === "here" || overTime)
            .map((now) => shape({ overTime, event, breakdowns, measures, now })),
        ),
      ),
    ),
  );

  it("lists every type, and says nothing of one the shape takes", () => {
    expect(TYPES).toHaveLength(8);
    for (const given of shapes) {
      for (const type of TYPES) {
        expect(typeNote(type, given) === null, `${type} ${JSON.stringify(given)}`).toBe(
          typesFor(given).includes(type),
        );
      }
    }
  });

  it("names changes that, made, draw the type", () => {
    let noted = 0;
    for (const given of shapes) {
      for (const type of TYPES) {
        const lack = lacking(type, given);
        if (lack.length === 0) continue;
        noted++;
        const made = lack.reduce<Shape | null>((at, need) => (at ? need.made(at) : null), given);
        if (!made) {
          // Nothing on this table draws it, and the note says so alone.
          expect(typeNote(type, given)).toMatch(/: not for code findings, [^,]*only$/);
          continue;
        }
        expect(typesFor(made), `${typeNote(type, given)} from ${JSON.stringify(given)}`).toContain(
          type,
        );
      }
    }
    expect(noted).toBeGreaterThan(0);
  });

  it.each([
    [
      "heatmap",
      shape({ overTime: true, breakdowns: 1 }),
      "Heatmap: set Over to Now and add a second breakdown",
    ],
    ["ring", shape({ overTime: true, breakdowns: 1 }), "Ring: set Over to Now"],
    ["ring", shape({}), "Ring: add a breakdown"],
    ["lines", shape({ breakdowns: 1 }), "Lines: set Over to Every day, week or month"],
    ["area", shape({}), "Stacked area: set Over to Every day, week or month and add a breakdown"],
    ["number", shape({ breakdowns: 2 }), "Number: remove the breakdowns"],
    ["lines", shape({ overTime: true, breakdowns: 3 }), "Lines: remove a breakdown"],
    ["bars", shape({ overTime: true, breakdowns: 1 }), "Bars: set Over to Now"],
  ] as const)("says what %s needs", (type, given, said) => {
    expect(typeNote(type, given)).toBe(said);
  });

  it("never says to set Over to Now on a table that offers no Now", () => {
    const moves = shape({ overTime: true, event: true, breakdowns: 1, now: "open" });
    expect(typeNote("ring", moves)).toBe("Ring: set From to Open findings and Over to Now");
    expect(typeNote("heatmap", moves)).toBe(
      "Heatmap: set From to Open findings and Over to Now and add a second breakdown",
    );
    expect(overFor("ring", moves)).toBeNull();
    for (const given of shapes.filter((each) => each.now !== "here")) {
      for (const type of TYPES) {
        expect(typeNote(type, given) ?? "").not.toMatch(/^[^:]*: set Over to Now/);
        expect(typeNote(type, given) ?? "").not.toMatch(/ and set Over to Now/);
        expect(overFor(type, given)).not.toBe("now");
      }
    }
  });

  it("keeps a code finding table's notes on code findings", () => {
    const code = shape({ overTime: true, breakdowns: 1, now: "none" });
    expect(typeNote("ring", code)).toBe(
      "Ring: not for code findings, which are counted over time only",
    );
    expect(typeNote("heatmap", code)).toBe(
      "Heatmap: not for code findings, which are counted over time only",
    );
    expect(typeNote("bars", code)).toBe("Bars: count new and fixed code findings");
    for (const given of shapes.filter((each) => each.now === "none")) {
      for (const type of TYPES) {
        expect(typeNote(type, given) ?? "").not.toMatch(/Open findings|open findings/);
      }
    }
  });

  it("asks for more than one period where Over already reads a period", () => {
    const lastDay = shape({ onePeriod: true, breakdowns: 1 });
    expect(typeNote("lines", lastDay)).toBe("Lines: set Last above 1");
  });

  it("makes the change itself only where Over alone is the change", () => {
    expect(overFor("ring", shape({ overTime: true, breakdowns: 1 }))).toBe("now");
    expect(overFor("lines", shape({ breakdowns: 1 }))).toBe("every");
    expect(overFor("heatmap", shape({ overTime: true, breakdowns: 1 }))).toBeNull();
    expect(overFor("ring", shape({ breakdowns: 1 }))).toBeNull();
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
      "Set Over on this layer too.",
    ],
    [
      "another unit",
      backlog,
      { ...moves, every: { column: "moved_at", unit: "week", last: 30 } },
      "Use every day here, like the first query.",
    ],
    [
      "another window",
      backlog,
      { ...moves, every: { column: "moved_at", unit: "day", last: 12 } },
      "Use the same date range as the first query.",
    ],
    [
      "a window from a day against one of so many days",
      backlog,
      { ...moves, every: { column: "moved_at", unit: "day", since: "2026-11-01" } },
      "Use the same date range as the first query.",
    ],
    [
      "a first query of panels",
      { ...backlog, by: ["severity", "fix_released"] },
      moves,
      "Can't add layers to a chart split into panels.",
    ],
    [
      "a layer of two breakdowns",
      backlog,
      { ...moves, by: ["move", "severity"] },
      "A layer can have one breakdown at most.",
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
