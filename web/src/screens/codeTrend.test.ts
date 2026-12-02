// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { codeQueries, codeStepsOf, markerSaid, partsOf, type CodePoint } from "./codeTrend";

describe("the tiers a trend is split by", () => {
  it("draws a tier the trend counts and has no name for, after the named ones", () => {
    const points: CodePoint[] = [
      {
        at: "2026-11-01",
        not_fixed: 6,
        opened: 0,
        fixed: 0,
        split: { "memory-safety": 1, other: 2, crypto: 3 },
      },
    ];
    expect(partsOf(points, "tier")).toEqual([
      "memory-safety",
      "input",
      "resource",
      "other",
      "crypto",
    ]);
  });
});

describe("the queries a trend of code findings asks", () => {
  it("sends every narrowing as a condition on both tables, and the one window it names", () => {
    const narrowing = {
      product: "sonic",
      branch_or_tag: "master",
      variant: "broadcom",
      series: "semgrep/default",
      method: "sast",
      component: "frr",
      component_version: "10.2",
      beneath: "frr",
      beneath_version: "10.2",
      beneath_ecosystem: "deb",
      beneath_namespace: "debian",
    };
    const { findings, moves } = codeQueries(narrowing, "week", 26, "series");
    const conditions = Object.entries(narrowing).map(([field, value]) => ({
      field,
      values: [value],
    }));
    expect(findings.where).toEqual(conditions);
    expect(moves.where).toEqual(conditions);
    expect(findings.by).toEqual(["series"]);
    expect(findings.every).toEqual({ column: "as_of", unit: "week", last: 26 });
    expect(moves.every).toEqual({ column: "moved_at", unit: "week", last: 26 });
  });

  it("asks from the earliest day the server answers where no window is known", () => {
    // The code finding tables refuse a query bounded by neither LAST nor SINCE.
    const { findings, moves } = codeQueries({ product: "sonic" }, "month", undefined, "tier");
    const since = new Date(Date.now() - 729 * 86_400_000).toISOString().slice(0, 10);
    expect(findings.every).toEqual({ column: "as_of", unit: "month", since });
    expect(moves.every).toEqual({ column: "moved_at", unit: "month", since });
  });

  it("reads each period's not fixed as its split's sum, and its moves", () => {
    const steps = codeStepsOf(
      {
        columns: [
          { name: "as_of", kind: "date", label: "as_of" },
          { name: "tier", kind: "text", label: "tier" },
          { name: "code_findings", kind: "count", label: "code_findings" },
        ],
        rows: [
          ["2026-11-01", "memory-safety", 1],
          ["2026-11-01", "other", 2],
        ],
        truncated: false,
        query: {},
        notes: {},
      },
      {
        columns: [
          { name: "moved_at", kind: "date", label: "moved_at" },
          { name: "move", kind: "text", label: "move" },
          { name: "code_moves", kind: "count", label: "code_moves" },
        ],
        rows: [
          ["2026-11-01", "opened", 4],
          ["2026-11-01", "fixed", 5],
        ],
        truncated: false,
        query: {},
        notes: {},
      },
    );
    expect(steps).toEqual([
      {
        at: "2026-11-01",
        not_fixed: 3,
        opened: 4,
        fixed: 5,
        split: { "memory-safety": 1, other: 2 },
      },
    ]);
  });
});

describe("a marker saying a run is not comparable", () => {
  it("says why in words, and that it was for another reason where none is given", () => {
    const marker = {
      at: "2026-11-01",
      product: "sonic",
      series: "semgrep/default",
      change: "not-comparable" as const,
      builds: 1,
    };
    expect(markerSaid({ ...marker, reason: "incomplete" })).toBe(
      "semgrep/default: not comparable, didn't finish",
    );
    expect(markerSaid(marker)).toBe("semgrep/default: not comparable, for another reason");
    expect(markerSaid({ ...marker, reason: "added-later" as never })).toBe(
      "semgrep/default: not comparable, for another reason",
    );
  });
});
