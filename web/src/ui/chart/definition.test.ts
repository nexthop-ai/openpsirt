// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import {
  type Definition,
  definitionParams,
  displayOf,
  displayText,
  linkedDefinition,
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
            "bad name!": { color: "accent" },
            open: { color: "red", width: 9, below: "yes" },
          },
          marks: ["ok", 3, "<script>"],
          style: "position:fixed",
          panels: [{ height: 900 }],
        }),
      ),
    ).toEqual({ marks: ["ok"] });
    expect(displayOf("not json")).toEqual({});
    expect(displayOf("x".repeat(5000))).toEqual({});
  });

  it("writes nothing for an empty display", () => {
    expect(displayText({ series: {}, panels: [{}] })).toBe("");
  });
});
