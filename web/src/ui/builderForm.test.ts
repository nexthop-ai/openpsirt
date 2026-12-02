// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import type { ChartQuery } from "../api/chartQuery";
import { CATALOG } from "../test/queryCatalog";
import { BANDS } from "./severities";
import {
  breakdowns,
  chips,
  moreBreakdowns,
  moreFilters,
  eventColumn,
  firstTree,
  nextLayer,
  withBy,
  withEvery,
  withMeasure,
  withTable,
  withValue,
  withoutValue,
} from "./builderForm";

describe("the builder's form", () => {
  it("opens on what is open now in the scope, each level a filter", () => {
    expect(firstTree({ product: "sonic", branch_or_tag: "master" })).toEqual({
      measures: ["issues_at_components"],
      by: ["severity"],
      where: [
        { field: "product", values: ["sonic"] },
        { field: "branch_or_tag", values: ["master"] },
      ],
    });
    expect(firstTree({})).toEqual({ measures: ["issues_at_components"], by: ["severity"] });
  });

  it("moves to a table over time with its measure and a window, keeping what it offers", () => {
    const tree: ChartQuery = {
      measures: ["findings"],
      by: ["severity", "ecosystem"],
      where: [
        { field: "product", values: ["sonic"] },
        { field: "exploited", values: [true] },
      ],
      sort: { by: "findings", descending: true },
      limit: 10,
    };
    expect(withTable(CATALOG, tree, "backlog")).toEqual({
      from: "backlog",
      measures: ["issues_at_components"],
      by: ["severity"],
      where: [{ field: "product", values: ["sonic"] }],
      every: { column: "as_of", unit: "day", last: 30 },
    });
  });

  it("moves back to open findings with no time and no table named", () => {
    const backlog = withTable(CATALOG, firstTree({}), "backlog");
    expect(withTable(CATALOG, backlog, "open_findings")).toEqual({
      measures: ["issues_at_components"],
      by: ["severity"],
    });
  });

  it("keeps the window asked when the table changes", () => {
    const tree: ChartQuery = {
      from: "backlog",
      measures: ["issues_at_components"],
      every: { column: "as_of", unit: "week", since: "2026-06-01" },
    };
    expect(withTable(CATALOG, tree, "moves").every).toEqual({
      column: "moved_at",
      unit: "week",
      since: "2026-06-01",
    });
  });

  it("offers only the breakdowns every measure supports", () => {
    const names = breakdowns(CATALOG, { measures: ["findings"] }).map((each) => each.name);
    expect(names).toEqual(["severity", "product", "ecosystem", "release"]);
    expect(withBy(CATALOG, { measures: ["findings"] }, ["exploited", "severity"]).by).toEqual([
      "severity",
    ]);
  });

  it("drops the sort and limit EVERY refuses, and a sort on a breakdown gone", () => {
    const tree: ChartQuery = {
      measures: ["findings"],
      by: ["product"],
      sort: { by: "product" },
      limit: 5,
    };
    expect(withBy(CATALOG, tree, [])).toEqual({ measures: ["findings"], limit: 5 });
    expect(withEvery(CATALOG, tree, { column: "opened_at", unit: "week", last: 12 })).toEqual({
      measures: ["findings"],
      by: ["product"],
      every: { column: "opened_at", unit: "week", last: 12 },
    });
    expect(withMeasure(CATALOG, tree, "issues_at_components")).toEqual({
      ...tree,
      measures: ["issues_at_components"],
    });
  });

  it("adds values beside each other, one in place of another where a field takes one", () => {
    const one = withValue(CATALOG, { measures: ["findings"] }, "product", "sonic");
    const two = withValue(CATALOG, one, "product", "openpsirt");
    expect(two.where).toEqual([{ field: "product", values: ["sonic", "openpsirt"] }]);
    expect(withValue(CATALOG, two, "product", "sonic").where).toEqual(two.where);
    const yes = withValue(CATALOG, two, "exploited", true);
    expect(withValue(CATALOG, yes, "exploited", false).where?.[1]).toEqual({
      field: "exploited",
      values: [false],
    });
  });

  it("keeps a band and every worse one where the table filters so", () => {
    const backlog = withTable(CATALOG, firstTree({}), "backlog");
    const high = withValue(CATALOG, backlog, "severity", "high");
    expect(high.where).toEqual([{ field: "severity", values: BANDS.slice(0, 2) }]);
    expect(chips(CATALOG, high)).toEqual([
      { field: "severity", label: "severity", value: "high", said: "high and worse" },
    ]);
    expect(withoutValue(CATALOG, high, "severity", "high").where).toBeUndefined();
  });

  it("draws a chip per value and removes one value at a time", () => {
    const tree = firstTree({ product: "sonic", branch_or_tag: "master", variant: "broadcom" });
    const both = withValue(CATALOG, tree, "severity", "high");
    const said = chips(CATALOG, withValue(CATALOG, both, "severity", "low"));
    expect(said.map((chip) => `${chip.label}: ${chip.said}`)).toEqual([
      "product: sonic",
      "branch_or_tag: master",
      "variant: broadcom",
      "severity: high",
      "severity: low",
    ]);
    const less = withoutValue(
      CATALOG,
      withValue(CATALOG, both, "severity", "low"),
      "severity",
      "high",
    );
    expect(less.where?.at(-1)).toEqual({ field: "severity", values: ["low"] });
    // A branch and a variant name nothing without their product.
    expect(withoutValue(CATALOG, tree, "product", "sonic").where).toBeUndefined();
  });

  it("lays the backlog's moves over it, by move, on the same periods", () => {
    const backlog: ChartQuery = {
      from: "backlog",
      measures: ["issues_at_components"],
      by: ["severity"],
      where: [
        { field: "product", values: ["sonic"] },
        { field: "dismissed", values: [false] },
      ],
      every: { column: "as_of", unit: "day", since: "2026-09-01" },
    };
    expect(nextLayer(CATALOG, backlog)).toEqual({
      from: "moves",
      measures: ["moves"],
      by: ["move"],
      where: [{ field: "product", values: ["sonic"] }],
      every: { column: "moved_at", unit: "day", since: "2026-09-01" },
    });
  });

  it("knows an event column from a snapshot", () => {
    expect(
      eventColumn(CATALOG, { from: "moves", every: { column: "moved_at", unit: "day" } }),
    ).toBe(true);
    expect(eventColumn(CATALOG, { from: "backlog", every: { column: "as_of", unit: "day" } })).toBe(
      false,
    );
    expect(eventColumn(CATALOG, { every: { column: "opened_at", unit: "day" } })).toBe(true);
  });

  it("names the least band kept, whatever order the text named the bands in", () => {
    const tree: ChartQuery = {
      from: "backlog",
      measures: ["issues_at_components"],
      where: [{ field: "severity", values: [...BANDS.slice(0, 2)].reverse() }],
      every: { column: "as_of", unit: "day", last: 30 },
    };
    expect(chips(CATALOG, tree).map((chip) => chip.said)).toEqual([`${BANDS[1]} and worse`]);
  });

  it("says a boolean's value in the words the form offers it in", () => {
    const tree: ChartQuery = {
      measures: ["findings"],
      where: [
        { field: "product", values: ["sonic"] },
        { field: "exploited", values: [false] },
      ],
    };
    expect(chips(CATALOG, tree).map((chip) => chip.said)).toEqual(["sonic", "No"]);
    expect(chips(CATALOG, withValue(CATALOG, tree, "exploited", true)).at(-1)?.said).toBe("Yes");
  });

  it("drops what needs one product with the product, and offers it only beside one", () => {
    const scoped = firstTree({ product: "sonic", branch_or_tag: "master", variant: "broadcom" });
    const withRelease = withBy(CATALOG, scoped, ["severity", "release"]);
    expect(withRelease.by).toEqual(["severity", "release"]);
    const without = withoutValue(CATALOG, withRelease, "product", "sonic");
    expect(without.where).toBeUndefined();
    expect(without.by).toEqual(["severity"]);
    expect(moreBreakdowns(CATALOG, without).map((field) => field.name)).toEqual([
      "product",
      "ecosystem",
    ]);
    expect(moreBreakdowns(CATALOG, scoped).map((field) => field.name)).toContain("release");
  });

  it("offers a table split one way no second breakdown, and keeps its first", () => {
    const code: ChartQuery = {
      from: "code_findings",
      measures: ["code_findings"],
      by: ["tier"],
      every: { column: "as_of", unit: "day", last: 30 },
    };
    expect(moreBreakdowns(CATALOG, code)).toEqual([]);
    expect(withBy(CATALOG, code, ["tier", "series"]).by).toEqual(["tier"]);
    expect(moreBreakdowns(CATALOG, { ...code, by: [] }).map((field) => field.name)).toEqual([
      "tier",
      "series",
    ]);
  });

  it("drops a filter refining another with the one it refines", () => {
    const tree: ChartQuery = {
      from: "backlog",
      measures: ["issues_at_components"],
      where: [
        { field: "beneath", values: ["libnl"] },
        { field: "beneath_version", values: ["3.7.0"] },
      ],
      every: { column: "as_of", unit: "day", last: 30 },
    };
    expect(withoutValue(CATALOG, tree, "beneath", "libnl").where).toBeUndefined();
  });

  it("offers no filter needing one product without one, nor one refining a filter not held", () => {
    const backlog: ChartQuery = {
      from: "backlog",
      measures: ["issues_at_components"],
      every: { column: "as_of", unit: "day", last: 30 },
    };
    const offeredNames = (tree: ChartQuery) => moreFilters(CATALOG, tree).map((each) => each.name);
    expect(offeredNames(backlog)).not.toContain("branch_or_tag");
    expect(offeredNames(backlog)).not.toContain("beneath_version");
    const narrowed: ChartQuery = {
      ...backlog,
      where: [
        { field: "product", values: ["sonic"] },
        { field: "beneath", values: ["libnl"] },
      ],
    };
    expect(offeredNames(narrowed)).toContain("branch_or_tag");
    expect(offeredNames(narrowed)).toContain("beneath_version");
  });

  it("leaves out over a time column what the column lacks", () => {
    const backlog: ChartQuery = {
      from: "backlog",
      measures: ["issues_at_components"],
      by: ["severity", "fix_released"],
      where: [{ field: "dismissed", values: [false] }],
      every: { column: "as_of", unit: "day", last: 30 },
    };
    const built = withEvery(CATALOG, backlog, { column: "built_at", unit: "day", last: 30 });
    expect(built.by).toEqual(["severity"]);
    expect(built.where).toBeUndefined();
    expect(moreBreakdowns(CATALOG, built).map((field) => field.name)).not.toContain("dismissed");
    expect(moreFilters(CATALOG, built).map((field) => field.name)).not.toContain("dismissed");
  });

  it("gives a table read over a window only a window, where none was held", () => {
    const fromStart: ChartQuery = {
      from: "backlog",
      measures: ["issues_at_components"],
      every: { column: "as_of", unit: "day" },
    };
    expect(withTable(CATALOG, fromStart, "code_findings").every).toEqual({
      column: "as_of",
      unit: "day",
      last: 30,
    });
    expect(withTable(CATALOG, fromStart, "moves").every).toEqual({
      column: "moved_at",
      unit: "day",
    });
  });
});
