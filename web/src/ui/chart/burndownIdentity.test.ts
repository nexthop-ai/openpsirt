// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import before from "./burndownBefore.json";
import { BURN_DAYS, namedBurnAnswers } from "./burnFixture";
import { burndownChart } from "./builtins";
import { optionOf } from "./draw";
import { said } from "./recorded";

// The words the burndown's query names that it named otherwise before:
// every other part of the drawing is what it was.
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

describe("the burndown written as a query and a display", () => {
  const recorded = before as Record<string, unknown>;
  for (const [name, answers] of Object.entries(namedBurnAnswers(BURN_DAYS))) {
    it(`draws what the bespoke burndown drew, projection ${name}`, () => {
      const definition = burndownChart([], "", name !== "zero");
      const drawn = said(optionOf(definition, [answers.backlog, answers.moves], (t) => t) ?? {});
      expect(drawn).toEqual(renamed(recorded[name]));
    });
  }
});
