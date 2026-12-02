// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import type { Answer } from "../api/chartQuery";
import { releasesOf, stepsOf } from "./trendSteps";

const answer = (columns: string[], rows: unknown[][]): Answer =>
  ({
    columns: columns.map((name) => ({ name, kind: "count" })),
    rows,
    truncated: false,
    query: {},
    notes: {},
  }) as unknown as Answer;

describe("a trend's steps from two chart queries", () => {
  it("sums the backlog by band, splits new and fixed by band, and draws no dismissal", () => {
    const steps = stepsOf(
      answer(
        ["as_of", "severity", "issues_at_components"],
        [
          ["2026-10-02", "high", 3],
          ["2026-10-02", "low", 1],
          ["2026-10-01", "high", 2],
        ],
      ),
      answer(
        ["moved_at", "move", "severity", "moves"],
        [
          ["2026-10-02", "new", "high", 1],
          ["2026-10-02", "fixed", "low", 2],
          ["2026-10-02", "dismissed", "high", 4],
          ["2026-10-02", "returned_after_gap", "high", 1],
        ],
      ),
    );
    expect(steps).toEqual([
      { at: "2026-10-01", open: 2, by_severity: { high: 2 } },
      {
        at: "2026-10-02",
        open: 4,
        by_severity: { high: 3, low: 1 },
        new: 1,
        new_by_severity: { high: 1 },
        corrected: 2,
        corrected_by_severity: { low: 2 },
        restored: 1,
      },
    ]);
  });

  it("reads releases newest first and keeps the most asked, oldest first", () => {
    const releases = answer(
      ["release", "severity", "issues_at_components"],
      [
        ["v3", "high", 1],
        ["v2", "critical", 2],
        ["v2", "high", 1],
        ["v1", "low", 5],
      ],
    );
    expect(releasesOf(releases, 2)).toEqual([
      { branch_or_tag: "v2", open: 3, by_severity: { critical: 2, high: 1 } },
      { branch_or_tag: "v3", open: 1, by_severity: { high: 1 } },
    ]);
  });
});
