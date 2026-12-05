// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import before from "./burndownBefore.json";
import { BURN_DAYS, namedBurnAnswers } from "./burnFixture";
import { burndownChart } from "./builtins";
import { optionOf } from "./draw";
import { said } from "./recorded";

// The words the burndown's query names that it named otherwise before, and
// the layout of a legend for each panel: every other part of the drawing is
// what it was.
const RENAMED: Record<string, string> = {
  Left: "Open",
  "No fix": "No fix yet",
  "First scan or gap": "First scan or returned after a gap",
  "123 left": "123 open",
  "123 no fix": "123 no fix yet",
};

function renamed(value: unknown): unknown {
  if (typeof value === "string") return RENAMED[value] ?? value;
  if (Array.isArray(value)) return value.map(renamed);
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(
      Object.entries(value).map(([key, each]) => [RENAMED[key] ?? key, renamed(each)]),
    );
  }
  return value;
}

// A drawing without where its legends, panels, titles and slider sit, which
// a legend for each panel moves, and without the id and click target a series
// opens its counts by; the tests of the drawing pin both.
function unplaced(drawn: unknown): unknown {
  const placed = new Set(["legend", "grid", "title"]);
  return Object.fromEntries(
    Object.entries(drawn as Record<string, unknown>)
      .filter(([key]) => !placed.has(key))
      .map(([key, value]) =>
        key === "series"
          ? [
              key,
              (value as Record<string, unknown>[]).map((series) =>
                Object.fromEntries(
                  Object.entries(series).filter(
                    ([field]) => field !== "id" && field !== "triggerEvent",
                  ),
                ),
              ),
            ]
          : key === "dataZoom"
            ? [
                key,
                (value as Record<string, unknown>[]).map((zoom) =>
                  Object.fromEntries(Object.entries(zoom).filter(([field]) => field !== "top")),
                ),
              ]
            : [key, value],
      ),
  );
}

describe("the burndown written as a query and a display", () => {
  const recorded = before as Record<string, unknown>;
  for (const [name, answers] of Object.entries(namedBurnAnswers(BURN_DAYS))) {
    it(`draws what the bespoke burndown drew, projection ${name}`, () => {
      const definition = burndownChart([], "", name !== "zero");
      const drawn = said(optionOf(definition, [answers.backlog, answers.moves], (t) => t) ?? {});
      expect(unplaced(drawn)).toEqual(unplaced(renamed(recorded[name])));
    });
  }
});
