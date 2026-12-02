// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import {
  type Definition,
  definitionParams,
  displayOf,
  displayText,
  fitsInLink,
  labelOf,
  linkedDefinition,
  styleOf,
} from "./definition";

const CHART: Definition = {
  layers: [
    {
      q: "SELECT severity, COUNT(*) FROM open_findings WHERE product = 'a&b=c?d#e' GROUP BY severity",
      show: "lines",
    },
    {
      q: "SELECT moved_at, COUNT(*) FROM moves EVERY moved_at DAY LAST 30 DAYS",
      show: "bars",
      panel: 1,
    },
  ],
  display: {
    title: "Open & moved",
    panels: [{ fit: true }, { title: "Moves", axis: "Per day" }],
    series: { open: { color: "accent", end: true }, fixed: { below: true, panel: 1 } },
    marks: ["first_scan"],
    marksColumn: true,
    links: true,
  },
};

describe("a chart's link", () => {
  it("carries each query, its type and panel, and the display, and reads back the same", () => {
    const params = definitionParams(CHART);
    expect(params.getAll("q")).toHaveLength(2);
    expect(linkedDefinition(new URLSearchParams(params.toString()))).toEqual(CHART);
  });

  it("leaves a missing type to the shape, and carries no panel or display it does not hold", () => {
    const params = new URLSearchParams("q=SELECT+COUNT(*)+FROM+open_findings");
    expect(linkedDefinition(params)).toEqual({
      layers: [{ q: "SELECT COUNT(*) FROM open_findings", show: "" }],
      display: {},
    });
    expect([...definitionParams(linkedDefinition(params)).keys()]).toEqual(["q", "show"]);
  });

  it("reads nothing a form does not offer from a display edited by hand", () => {
    expect(
      displayOf(
        JSON.stringify({
          title: "  ",
          series: {
            ["k".repeat(201)]: { color: "accent" },
            open: { color: "red", width: 9, below: "yes", line: "wavy", panel: 9 },
          },
          marks: ["ok", 3, ""],
          style: "position:fixed",
          panels: [{ height: 900 }],
        }),
      ),
    ).toEqual({ marks: ["ok"] });
    expect(displayOf("not json")).toEqual({});
    expect(displayOf("x".repeat(5000))).toEqual({});
  });

  it("keeps a series keyed by any value a scan or tag spells, and reads it as the display's own", () => {
    const display = displayOf(
      displayText({
        series: {
          "release/1.0": { color: "accent" },
          "v1.0+b": { line: "dashed" },
          "@scope/pkg name": { end: true },
          constructor: { hidden: true },
        },
      }),
    );
    expect(styleOf(display, "release/1.0")).toEqual({ color: "accent" });
    expect(styleOf(display, "v1.0+b")).toEqual({ line: "dashed" });
    expect(styleOf(display, "@scope/pkg name")).toEqual({ end: true });
    expect(styleOf(display, "constructor")).toEqual({ hidden: true });
    expect(styleOf({}, "constructor")).toEqual({});
    expect(styleOf({ series: {} }, "toString")).toEqual({});
  });

  it("keeps a space typed at the end of a title", () => {
    const typed = displayOf(
      displayText({ title: "Open ", panels: [{ title: "Moves ", axis: "Per " }] }),
    );
    expect(typed).toEqual({ title: "Open ", panels: [{ title: "Moves ", axis: "Per " }] });
  });

  it("labels a value by its column's own labels, never by what every object holds", () => {
    expect(labelOf({ labels: { v1: "Release 1" } }, "v1")).toBe("Release 1");
    expect(labelOf({ labels: { v1: "Release 1" } }, "__proto__")).toBe("__proto__");
    expect(labelOf({ labels: {} }, "constructor")).toBe("constructor");
    expect(labelOf(undefined, "toString")).toBe("toString");
  });

  it("says a display past the link's bound does not fit", () => {
    const many = Object.fromEntries(
      Array.from({ length: 200 }, (_, i) => [`series_${i}`, { color: "accent" as const }]),
    );
    expect(fitsInLink({ series: many })).toBe(false);
    expect(fitsInLink(CHART.display)).toBe(true);
  });

  it("writes nothing for an empty display", () => {
    expect(displayText({ series: {}, panels: [{}] })).toBe("");
  });
});
