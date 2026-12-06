// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import type { ChartQuery } from "../api/chartQuery";
import { CATALOG } from "../test/queryCatalog";
import { BANDS } from "./severities";
import pairs from "./queryTexts.json";
import { queryText } from "./queryText";
import {
  countedFields,
  type CountForm,
  countsOf,
  projectable,
  withCounts,
  withProject,
  breakdowns,
  columnsOf,
  fromOf,
  firstLast,
  leftOut,
  nowOffered,
  periodOf,
  summaryOf,
  tables,
  withColumn,
  withFrom,
  withNow,
  withPeriod,
  chips,
  moreBreakdowns,
  moreFilters,
  eventColumn,
  firstTree,
  nextLayer,
  scoped,
  withBy,
  withEvery,
  withTable,
  withExclude,
  withValue,
  withoutValue,
} from "./builderForm";

// What is open now by severity, narrowed to a scope.
const openNow = (scope: Record<string, string>): ChartQuery =>
  scoped({ measures: ["issues_at_components"], by: ["severity"] }, scope);

describe("the builder's form", () => {
  it("opens on open findings every week of the last twelve, each level of the scope a filter", () => {
    expect(firstTree({ product: "sonic", branch_or_tag: "master" })).toEqual({
      from: "backlog",
      measures: ["issues_at_components"],
      by: ["severity"],
      where: [
        { field: "product", values: ["sonic"] },
        { field: "branch_or_tag", values: ["master"] },
      ],
      every: { column: "as_of", unit: "week", last: 12 },
    });
    expect(firstTree({}).where).toBeUndefined();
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
      every: { column: "as_of", unit: "week", last: 12 },
    });
  });

  it("moves back to open findings with no time and no table named", () => {
    const backlog = withTable(CATALOG, openNow({}), "backlog");
    expect(withTable(CATALOG, backlog, "open_findings")).toEqual({
      measures: ["issues_at_components"],
      by: ["severity"],
    });
  });

  it("reads a table read now with no periods, broken down by its leading field first", () => {
    const tree: ChartQuery = {
      from: "code_findings",
      measures: ["code_findings"],
      by: ["tier"],
      where: [{ field: "product", values: ["sonic"] }],
      every: { column: "as_of", unit: "week", last: 12 },
    };
    expect(withTable(CATALOG, tree, "code_releases")).toEqual({
      from: "code_releases",
      measures: ["code_findings"],
      by: ["release", "tier"],
      where: [{ field: "product", values: ["sonic"] }],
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

  it("leaves a filter's values out and back in, through every value added or removed", () => {
    const kernel = withValue(CATALOG, openNow({ product: "sonic" }), "component", "linux");
    const out = withExclude(CATALOG, kernel, "component", true);
    expect(out.where?.at(-1)).toEqual({ field: "component", values: ["linux"], exclude: true });
    const two = withValue(CATALOG, out, "component", "linux-libc-dev");
    expect(two.where?.at(-1)).toEqual({
      field: "component",
      values: ["linux", "linux-libc-dev"],
      exclude: true,
    });
    expect(withoutValue(CATALOG, two, "component", "linux").where?.at(-1)).toEqual({
      field: "component",
      values: ["linux-libc-dev"],
      exclude: true,
    });
    expect(
      chips(CATALOG, two)
        .filter((chip) => chip.field === "component")
        .map((chip) => [chip.said, chip.exclude, chip.excludes]),
    ).toEqual([
      ["not linux", true, true],
      ["not linux-libc-dev", true, true],
    ]);
    expect(withExclude(CATALOG, two, "component", false).where?.at(-1)).toEqual({
      field: "component",
      values: ["linux", "linux-libc-dev"],
    });
    expect(queryText(two)).toContain("component NOT IN ('linux', 'linux-libc-dev')");
  });

  it("offers no Not on a field that only keeps, and drops a value left out there", () => {
    const yes = withValue(CATALOG, openNow({}), "exploited", true);
    expect(chips(CATALOG, yes).at(-1)?.excludes).toBe(false);
    const backlog = withTable(CATALOG, openNow({ product: "sonic" }), "backlog");
    expect(chips(CATALOG, backlog)[0]?.excludes).toBe(false);
    const left = {
      ...backlog,
      where: [{ field: "product", values: ["sonic"], exclude: true }],
    };
    expect(withValue(CATALOG, left, "severity", "high").where).toEqual([
      { field: "severity", values: BANDS.slice(0, 2) },
    ]);
  });

  it("drops a start where the new table's field takes none", () => {
    const backlog = withTable(CATALOG, openNow({}), "backlog");
    const started = {
      ...backlog,
      where: [{ field: "component", values: ["linux-image-*", "openssl"] }],
    };
    expect(withTable(CATALOG, started, "backlog").where).toEqual(started.where);
    expect(withTable(CATALOG, started, "code_findings").where).toEqual([
      { field: "component", values: ["openssl"] },
    ]);
    const alone = { ...backlog, where: [{ field: "component", values: ["linux-image-*"] }] };
    expect(withTable(CATALOG, alone, "code_findings").where).toBeUndefined();
  });

  it("takes a product left out as no one product for a branch", () => {
    const tree = openNow({ product: "sonic", branch_or_tag: "master" });
    const out = withExclude(CATALOG, tree, "product", true);
    expect(out.where).toEqual([{ field: "product", values: ["sonic"], exclude: true }]);
  });

  it("keeps a band and every worse one where the table filters so", () => {
    const backlog = withTable(CATALOG, openNow({}), "backlog");
    const high = withValue(CATALOG, backlog, "severity", "high");
    expect(high.where).toEqual([{ field: "severity", values: BANDS.slice(0, 2) }]);
    expect(chips(CATALOG, high)).toEqual([
      {
        field: "severity",
        label: "severity",
        value: "high",
        said: "high and worse",
        exclude: false,
        excludes: false,
      },
    ]);
    expect(withoutValue(CATALOG, high, "severity", "high").where).toBeUndefined();
  });

  it("draws a chip per value and removes one value at a time", () => {
    const tree = openNow({ product: "sonic", branch_or_tag: "master", variant: "broadcom" });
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
    const narrowed = openNow({ product: "sonic", branch_or_tag: "master", variant: "broadcom" });
    const withRelease = withBy(CATALOG, narrowed, ["severity", "release"]);
    expect(withRelease.by).toEqual(["severity", "release"]);
    const without = withoutValue(CATALOG, withRelease, "product", "sonic");
    expect(without.where).toBeUndefined();
    expect(without.by).toEqual(["severity"]);
    expect(moreBreakdowns(CATALOG, without).map((field) => field.name)).toEqual([
      "product",
      "ecosystem",
    ]);
    expect(moreBreakdowns(CATALOG, narrowed).map((field) => field.name)).toContain("release");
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

describe("Over, whatever From says", () => {
  // Open findings now in one product with one more filter the backlog does
  // not take, and the same over time as the backlog answers it.
  const now: ChartQuery = {
    measures: ["issues_at_components"],
    by: ["severity"],
    where: [{ field: "product", values: ["sonic"] }],
  };
  const weekly: ChartQuery = {
    from: "backlog",
    measures: ["issues_at_components"],
    by: ["severity"],
    where: [{ field: "product", values: ["sonic"] }],
    every: { column: "as_of", unit: "week", last: 12 },
  };

  it("moves open findings now to the backlog on a period, and back on Now", () => {
    expect(periodOf(now)).toBe("now");
    expect(withPeriod(CATALOG, now, "week")).toEqual(weekly);
    expect(periodOf(weekly)).toBe("week");
    expect(withNow(CATALOG, weekly)).toEqual(now);
    expect(withPeriod(CATALOG, now, "day").every).toEqual({
      column: "as_of",
      unit: "day",
      last: 30,
    });
  });

  it("writes each side as a text the server reads back to it", () => {
    // Each text is in the shared fixture, which the server's own test parses
    // back to its tree, so the switch round-trips form to text and back.
    const held = new Map(pairs.map((pair) => [pair.text, pair.tree]));
    for (const tree of [now, weekly]) {
      expect(held.get(queryText(tree)), queryText(tree)).toEqual(tree);
    }
  });

  it("keeps every breakdown and filter the backlog takes, and says which it left out", () => {
    const wider: ChartQuery = {
      ...now,
      by: ["severity", "ecosystem"],
      where: [...(now.where ?? []), { field: "exploited", values: [true] }],
    };
    const moved = withPeriod(CATALOG, wider, "week");
    expect(moved).toEqual(weekly);
    expect(leftOut(CATALOG, wider, moved)).toEqual(["ecosystem", "exploited"]);
    expect(leftOut(CATALOG, now, withPeriod(CATALOG, now, "week"))).toEqual([]);
  });

  it("names a count the backlog does not take among what it left out", () => {
    const findings: ChartQuery = { ...now, measures: ["findings"] };
    const moved = withPeriod(CATALOG, findings, "week");
    expect(moved.measures).toEqual(["issues_at_components"]);
    expect(leftOut(CATALOG, findings, moved)).toEqual(["Findings"]);
  });

  it("names no count where another is picked on the same table", () => {
    const findings: ChartQuery = { ...now, measures: ["findings"] };
    expect(leftOut(CATALOG, findings, { ...findings, measures: ["issues_at_components"] })).toEqual(
      [],
    );
  });

  it("starts each unit's window where the catalog says", () => {
    // Windows no constant holds, so a window read from anywhere but the
    // catalog fails.
    const odd = {
      ...CATALOG,
      units: (CATALOG.units ?? []).map((unit) => ({ ...unit, window: unit.window + 1 })),
    };
    expect(firstLast(odd, "day")).toBe(31);
    expect(firstLast(odd, "week")).toBe(13);
    expect(firstLast(odd, "month")).toBe(13);
    expect(withPeriod(odd, now, "week").every?.last).toBe(13);
    expect(withPeriod(odd, now, "month").every).toEqual({
      column: "as_of",
      unit: "month",
      last: 13,
    });
  });

  it("changes the unit of a trend and keeps its window, bounded by the unit's most", () => {
    const days = { ...weekly, every: { column: "as_of", unit: "day", last: 400 } };
    expect(withPeriod(CATALOG, days, "week").every).toEqual({
      column: "as_of",
      unit: "week",
      last: 104,
    });
    expect(withPeriod(CATALOG, weekly, "day").every).toEqual({
      column: "as_of",
      unit: "day",
      last: 12,
    });
  });

  it("offers Now on open findings alone, and reads one day on another table as a period", () => {
    const moves: ChartQuery = {
      from: "moves",
      measures: ["moves"],
      by: ["move"],
      every: { column: "moved_at", unit: "day", last: 1 },
    };
    expect(nowOffered(CATALOG, now)).toBe(true);
    expect(nowOffered(CATALOG, weekly)).toBe(true);
    expect(nowOffered(CATALOG, moves)).toBe(false);
    expect(nowOffered(CATALOG, { from: "code_findings" })).toBe(false);
    expect(periodOf(moves)).toBe("day");
    expect(periodOf({ ...weekly, every: { column: "as_of", unit: "day", last: 1 } })).toBe("day");
  });

  it("counts open findings by the date each opened beside the backlog's columns", () => {
    expect(columnsOf(CATALOG, weekly).map((time) => `${time.table}.${time.name}`)).toEqual([
      "backlog.as_of",
      "backlog.built_at",
      "open_findings.opened_at",
    ]);
    const opened = withColumn(CATALOG, weekly, "open_findings", "opened_at");
    expect(opened).toEqual({
      measures: ["issues_at_components"],
      by: ["severity"],
      where: [{ field: "product", values: ["sonic"] }],
      every: { column: "opened_at", unit: "week", last: 12 },
    });
    expect(fromOf(CATALOG, opened)).toBe("open_findings");
    expect(withColumn(CATALOG, opened, "backlog", "as_of")).toEqual(weekly);
  });
});

describe("From", () => {
  it("offers open findings once, and says what each table answers", () => {
    expect(tables(CATALOG).map((table) => table.name)).toEqual([
      "open_findings",
      "moves",
      "code_findings",
      "code_releases",
    ]);
    expect(tables(CATALOG).every((table) => table.summary !== "")).toBe(true);
    expect(fromOf(CATALOG, { from: "backlog" })).toBe("open_findings");
    expect(summaryOf(CATALOG, { from: "backlog" })).toBe(CATALOG.tables?.[0]?.summary);
    expect(summaryOf(CATALOG, {})).toBe(CATALOG.summary);
  });

  it("keeps a trend a trend on moving to open findings, and what holds now now", () => {
    const moves: ChartQuery = {
      from: "moves",
      measures: ["moves"],
      every: { column: "moved_at", unit: "week", last: 12 },
    };
    expect(withFrom(CATALOG, moves, "open_findings")).toEqual({
      from: "backlog",
      measures: ["issues_at_components"],
      every: { column: "as_of", unit: "week", last: 12 },
    });
    expect(withFrom(CATALOG, withNow(CATALOG, moves), "open_findings")).toEqual({
      measures: ["findings"],
    });
  });
});

describe("the counts and the projection", () => {
  const backlog: ChartQuery = {
    from: "backlog",
    measures: ["issues_at_components"],
    every: { column: "as_of", unit: "day", last: 30 },
  };

  it("reads a count's condition and name, and holds a bare count as its measure", () => {
    const tree = withCounts(CATALOG, backlog, [
      { measure: "issues_at_components", field: "", values: [], as: "open" },
      {
        measure: "issues_at_components",
        field: "fix_released",
        values: ["false"],
        as: "no_fix_yet",
      },
      { measure: "issues_at_components", field: "", values: [], as: "" },
    ]);
    expect(tree.measures).toEqual([
      { measure: "issues_at_components", as: "open" },
      {
        measure: "issues_at_components",
        where: [{ field: "fix_released", values: [false] }],
        as: "no_fix_yet",
      },
      "issues_at_components",
    ]);
    expect(countsOf(tree)[1]).toEqual({
      measure: "issues_at_components",
      field: "fix_released",
      values: ["false"],
      as: "no_fix_yet",
    });
  });

  it("holds every value of a count's condition, added and removed", () => {
    const moves: ChartQuery = {
      from: "moves",
      measures: [
        { measure: "moves", where: [{ field: "move", values: ["new", "returned"] }], as: "added" },
      ],
      every: { column: "moved_at", unit: "day", last: 30 },
    };
    const [added] = countsOf(moves);
    if (!added) throw new Error("no count read");
    expect(added.values).toEqual(["new", "returned"]);
    expect(withCounts(CATALOG, moves, [{ ...added, as: "arrived" }]).measures).toEqual([
      { measure: "moves", where: [{ field: "move", values: ["new", "returned"] }], as: "arrived" },
    ]);
    expect(
      withCounts(CATALOG, moves, [{ ...added, values: ["new", "returned", "fixed"] }]).measures,
    ).toEqual([
      {
        measure: "moves",
        where: [{ field: "move", values: ["new", "returned", "fixed"] }],
        as: "added",
      },
    ]);
    expect(withCounts(CATALOG, moves, [{ ...added, values: ["returned"] }]).measures).toEqual([
      { measure: "moves", where: [{ field: "move", values: ["returned"] }], as: "added" },
    ]);
  });

  it("keeps a count's condition leaving values out through an edit of its values", () => {
    const worse: ChartQuery = {
      ...backlog,
      measures: [
        {
          measure: "issues_at_components",
          where: [{ field: "severity", values: ["low"], exclude: true }],
          as: "worse",
        },
      ],
    };
    const [count] = countsOf(worse);
    if (!count) throw new Error("no count read");
    expect(count.exclude).toBe(true);
    expect(withCounts(CATALOG, worse, [{ ...count, values: BANDS.slice(2) }]).measures).toEqual([
      {
        measure: "issues_at_components",
        where: [{ field: "severity", values: BANDS.slice(2), exclude: true }],
        as: "worse",
      },
    ]);
  });

  it("keeps a count's further conditions through an edit of another count", () => {
    const both: ChartQuery = {
      ...backlog,
      measures: [
        { measure: "issues_at_components", as: "open" },
        {
          measure: "issues_at_components",
          where: [
            { field: "severity", values: ["critical"] },
            { field: "fix_released", values: [true] },
          ],
          as: "crit_fixable",
        },
      ],
    };
    const counts = countsOf(both);
    const renamed = withCounts(
      CATALOG,
      both,
      counts.map((count, i) => (i === 0 ? { ...count, as: "left" } : count)),
    );
    expect(renamed.measures?.[1]).toEqual(both.measures?.[1]);
    const [, crit] = counts;
    if (!crit) throw new Error("no second count");
    expect(
      withCounts(CATALOG, both, [counts[0] as CountForm, { ...crit, field: "", values: [] }])
        .measures?.[1],
    ).toEqual({
      measure: "issues_at_components",
      where: [{ field: "fix_released", values: [true] }],
      as: "crit_fixable",
    });
  });

  it("offers a condition on the fields the table counts by", () => {
    expect(countedFields(CATALOG, backlog).map((field) => field.name)).toEqual([
      "severity",
      "fix_released",
      "dismissed",
    ]);
  });

  it("projects only by scan date with no breakdown, and drops a projection whose count goes", () => {
    const named = withCounts(CATALOG, backlog, [
      { measure: "issues_at_components", field: "", values: [], as: "open" },
      {
        measure: "issues_at_components",
        field: "fix_released",
        values: ["false"],
        as: "no_fix_yet",
      },
    ]);
    expect(projectable(named)).toBe(true);
    expect(projectable({ ...named, by: ["severity"] })).toBe(false);
    expect(projectable({ ...named, every: { column: "built_at", unit: "day" } })).toBe(false);
    const projected = withProject(named, {
      measure: "open",
      toward: [{ measure: "no_fix_yet" }, { count: 0 }],
    });
    expect(withBy(CATALOG, projected, ["severity"]).project).toBeUndefined();
    const left = withCounts(CATALOG, projected, countsOf(projected).slice(0, 1));
    expect(left.project).toBeUndefined();
    expect(withProject(projected, undefined).project).toBeUndefined();
  });
});
