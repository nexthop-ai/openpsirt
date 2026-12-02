// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import {
  type Burndown,
  type Projection,
  burnLabel,
  burndownOf,
  burndownOption,
  burndownQueries,
  paceWords,
  projectionEnd,
  running,
} from "./burndown";
import type { Answer } from "../api/chartQuery";
import { queryText } from "./queryText";
import { type ChartOption, faded } from "./chartbase";
import { BANDS } from "./severities";

const MOVES = ["new", "returned", "fixed", "dismissed", "returned_after_gap", "baseline"] as const;

// One day as the chart reads it: what is left, the no-fix floor, each move,
// and what was left in each band.
type BurnPoint = {
  at: string;
  bands: Record<string, number>;
  left: number;
  no_fix: number;
} & Record<(typeof MOVES)[number], number>;

const point = (at: string, left: number, of: Partial<BurnPoint> = {}): BurnPoint => ({
  at,
  left,
  bands: {},
  no_fix: 0,
  new: 0,
  returned: 0,
  fixed: 0,
  dismissed: 0,
  returned_after_gap: 0,
  baseline: 0,
  ...of,
});

// The two answers the screen asks for, as the server sends them: the backlog
// a day by band and fix, and the moves a day. What is left beyond the bands
// named is held under no band, so it is in the total and on no band's line.
function burndown(
  points: BurnPoint[],
  projection: Projection,
  notes: { since?: string; start?: number; start_no_fix?: number } = {},
): Burndown {
  const backlog: Answer = {
    columns: [
      { name: "as_of", kind: "date", label: "Scan date" },
      { name: "open", kind: "count", label: "Open" },
      { name: "no_fix_yet", kind: "count", label: "No fix yet" },
      ...BANDS.map((band) => ({ name: band, kind: "count" as const, label: band })),
    ],
    rows: points.map((p) => [p.at, p.left, p.no_fix, ...BANDS.map((band) => p.bands[band] ?? 0)]),
    truncated: false,
    query: {},
    notes: { day_0: notes.since ?? points[0]?.at ?? "" },
    projection: {
      measure: "open",
      name: "at_this_pace",
      label: "At this pace",
      start: notes.start ?? 0,
      pace: {
        days: projection.days,
        done: projection.done,
        added: projection.added,
        per_day: projection.per_day,
        converging: projection.converging,
      },
      targets: [
        {
          ...(projection.to_floor ? { measure: "no_fix_yet", start: notes.start_no_fix ?? 0 } : {}),
          count: projection.target,
          ...(projection.reached_on ? { reached_on: projection.reached_on } : {}),
        },
      ],
      points: [],
    },
  };
  const named = { baseline: "first_scan" } as Record<string, string>;
  const moves: Answer = {
    columns: [
      { name: "moved_at", kind: "date", label: "Date moved" },
      ...MOVES.map((move) => ({ name: named[move] ?? move, kind: "count" as const, label: move })),
    ],
    rows: points.map((p) => [p.at, ...MOVES.map((move) => p[move])]),
    truncated: false,
    query: {},
    notes: {},
  };
  return burndownOf(backlog, moves);
}

const pace = (of: Partial<Projection>): Projection => ({
  to_floor: true,
  target: 0,
  days: 14,
  done: 0,
  added: 0,
  per_day: 0,
  converging: false,
  ...of,
});

const at = (day: string) => Date.parse(`${day}T00:00:00Z`);

// The option the screen draws, with every token left as written.
function drawn(points: BurnPoint[], projection: Projection, start = 0): ChartOption {
  return burndownOption(burndown(points, projection, { start }), (token) => token);
}

type Drawn = {
  name?: string;
  data?: [number, number][];
  markLine?: { data?: { xAxis: number }[] };
};

function series(option: ChartOption, name: string): Drawn | undefined {
  return (option.series as Drawn[]).find((each) => each.name === name);
}

function axes(option: ChartOption): { min?: unknown; max?: unknown }[] {
  return option.xAxis as { min?: unknown; max?: unknown }[];
}

describe("the projection's words", () => {
  it("names the day zero is reached where done outruns added", () => {
    expect(paceWords(pace({ converging: true, per_day: 2, reached_on: "2026-12-01" }), 40)).toBe(
      "zero by 2026-12-01 at this pace",
    );
  });

  it("says it takes more than ten years where the server names no day", () => {
    expect(paceWords(pace({ converging: true, per_day: 0.01 }), 40)).toBe(
      "more than ten years to zero at this pace",
    );
  });

  it("names the day only what has no fix is left, where the floor is the target", () => {
    expect(
      paceWords(pace({ converging: true, per_day: 2, target: 12, reached_on: "2026-12-01" }), 40),
    ).toBe("only the 12 with no fix left by 2026-12-01 at this pace");
  });

  it("says nothing with a fix is left where what is left is at the floor", () => {
    expect(paceWords(pace({ converging: true, per_day: 2, target: 40 }), 40)).toBe(
      "nothing with a fix is left",
    );
  });

  it("says it takes more than ten years to the floor where the server names no day", () => {
    expect(paceWords(pace({ converging: true, per_day: 0.01, target: 3 }), 40)).toBe(
      "more than ten years to the no-fix floor at this pace",
    );
  });

  it("says the backlog grows by about the net a day where added outruns done", () => {
    expect(paceWords(pace({ per_day: -2.34 }), 40)).toBe(
      "not converging: backlog growing about 2.3 a day",
    );
  });

  it("says added keeps pace where the net is zero", () => {
    expect(paceWords(pace({ per_day: 0 }), 40)).toBe("not converging: added keeps pace with done");
  });
});

describe("the dotted line", () => {
  const last = { at: at("2026-11-05"), left: 10 };

  it("ends at zero on the day it reaches it, inside the chart", () => {
    const end = projectionEnd(
      last,
      pace({ converging: true, per_day: 2, reached_on: "2026-11-10" }),
      at("2026-11-09") + 86_400_000 * 4,
    );
    expect(end).toEqual({ at: at("2026-11-10"), left: 0 });
  });

  it("ends at the right edge at what it would show there, where zero is past it", () => {
    const end = projectionEnd(
      last,
      pace({ converging: true, per_day: 1, reached_on: "2026-11-15" }),
      at("2026-11-09"),
    );
    expect(end).toEqual({ at: at("2026-11-09"), left: 6 });
  });

  it("ends at the floor on the day it reaches it, where the floor is the target", () => {
    const end = projectionEnd(
      last,
      pace({ converging: true, per_day: 2, target: 4, reached_on: "2026-11-08" }),
      at("2026-11-20"),
    );
    expect(end).toEqual({ at: at("2026-11-08"), left: 4 });
  });

  it("stops at the floor at the right edge, where it would pass it there", () => {
    const end = projectionEnd(
      last,
      pace({ converging: true, per_day: 2, target: 7 }),
      at("2026-11-09"),
    );
    expect(end).toEqual({ at: at("2026-11-09"), left: 7 });
  });

  it("is not drawn where what is left is at the floor", () => {
    expect(
      projectionEnd(last, pace({ converging: true, per_day: 2, target: 10 }), at("2026-11-09")),
    ).toBeNull();
  });

  it("is not drawn where the backlog does not converge", () => {
    expect(projectionEnd(last, pace({ per_day: -1 }), at("2026-11-09"))).toBeNull();
  });
});

describe("the running totals", () => {
  it("count new and returned as added, fixed and dismissed as done, from zero", () => {
    expect(
      running([
        point("2026-11-01", 5, { new: 2, returned: 1, fixed: 1 }),
        point("2026-11-02", 4, { new: 1, dismissed: 2, returned_after_gap: 9, baseline: 9 }),
      ]),
    ).toEqual([
      { at: "2026-11-01", added: 3, done: 1 },
      { at: "2026-11-02", added: 4, done: 3 },
    ]);
  });
});

describe("the burndown as a result", () => {
  it("puts the day before the measures and the projection in the notes", () => {
    const projection = pace({ converging: true, per_day: 1 });
    const answer = burndown([point("2026-11-01", 2, { bands: { high: 2 } })], projection, {
      since: "2026-11-01",
      start: 3,
      start_no_fix: 1,
    });
    expect(answer.columns[0]).toEqual({ name: "day", role: "breakdown", type: "date" });
    expect(answer.columns.slice(1).every((column) => column.role === "measure")).toBe(true);
    expect(answer.rows[0]?.slice(0, 2)).toEqual(["2026-11-01", 2]);
    expect(answer.rows[0]?.slice(-4)).toEqual([0, 2, 0, 0]);
    expect(answer.notes).toEqual({
      since: "2026-11-01",
      start: 3,
      start_no_fix: 1,
      projection,
      chosen: [],
      more_chosen: false,
    });
  });
});

describe("the burndown chart", () => {
  it("puts today at one place in every panel, where the dotted line widens the chart", () => {
    const option = drawn(
      [point("2026-10-01", 10), point("2026-10-05", 8, { fixed: 2 })],
      pace({ converging: true, per_day: 0.5, reached_on: "2026-10-21" }),
      10,
    );
    const [left, flows, totals] = axes(option);
    expect(flows).toMatchObject({ min: left?.min, max: left?.max });
    expect(totals).toMatchObject({ min: left?.min, max: left?.max });
    const today = series(option, "Left")?.data?.at(-1)?.[0];
    expect(series(option, "Done")?.data?.at(-1)?.[0]).toBe(today);
    expect(series(option, "Fixed")?.data?.at(-1)?.[0]).toBe(today);
    // The dotted line runs past today, so today is not the right edge.
    expect(Number(left?.max)).toBeGreaterThan(Number(today));
  });

  it("runs every panel half a day past day 0 and today, so the bars at either end stay whole", () => {
    const option = drawn([point("2026-10-01", 10), point("2026-10-02", 9, { fixed: 1 })], pace({}));
    for (const axis of axes(option)) {
      expect(axis).toMatchObject({
        min: at("2026-10-01") - 43_200_000,
        max: at("2026-10-02") + 43_200_000,
      });
    }
  });

  it("ends the dotted line where the projection says, at most as far again as is drawn", () => {
    const points = [point("2026-10-01", 20), point("2026-10-05", 18)];
    const ahead = pace({ converging: true, per_day: 1, reached_on: "2026-10-23" });
    const option = drawn(points, ahead);
    const end = projectionEnd({ at: at("2026-10-05"), left: 18 }, ahead, at("2026-10-09"));
    expect(end).toEqual({ at: at("2026-10-09"), left: 14 });
    expect(series(option, "At this pace")?.data?.at(-1)).toEqual([end?.at, end?.left]);
    expect(series(option, "At this pace")?.data?.[0]).toEqual([at("2026-10-05"), 18]);
    expect(axes(option)[0]?.max).toBe(end?.at);
  });

  it("says nothing is left when nothing is, whatever the projection says", () => {
    const points = [point("2026-10-01", 4), point("2026-10-02", 0)];
    const ahead = pace({ converging: true, per_day: 2, done: 4, reached_on: "2026-10-02" });
    const said = burnLabel(
      burndown(points, ahead, {
        since: "2026-10-01",
        start: 4,
        start_no_fix: 0,
      }),
    );
    expect(said).toContain("nothing is left");
    expect(said).not.toContain("at this pace");
    expect(series(drawn(points, ahead, 4), "At this pace")?.data).toEqual([]);
  });

  it("draws the no-fix floor as a line, and the dotted line down to it", () => {
    const points = [point("2026-09-25", 20, { no_fix: 6 }), point("2026-10-05", 18, { no_fix: 8 })];
    const option = drawn(
      points,
      pace({ converging: true, per_day: 2, target: 8, reached_on: "2026-10-10" }),
    );
    expect(series(option, "No fix")?.data).toEqual([
      [at("2026-09-25"), 6],
      [at("2026-10-05"), 8],
    ]);
    expect(series(option, "At this pace")?.data?.at(-1)).toEqual([at("2026-10-10"), 8]);
    const said = burnLabel(
      burndown(
        points,
        pace({ converging: true, per_day: 2, target: 8, reached_on: "2026-10-10" }),
        {
          since: "2026-09-25",
          start: 20,
          start_no_fix: 6,
        },
      ),
    );
    expect(said).toContain("over 2 days, 8 of them with no fix;");
    expect(said).toContain("only the 8 with no fix left by 2026-10-10");
  });

  it("draws no no-fix line where nothing has gone without a fix", () => {
    expect(series(drawn([point("2026-10-01", 4)], pace({})), "No fix")).toBeUndefined();
  });

  it("draws a line for each band holding anything", () => {
    const option = drawn(
      [
        point("2026-10-01", 4, { bands: { critical: 1, medium: 2, low: 1 } }),
        point("2026-10-02", 3, { bands: { critical: 1, medium: 2 } }),
      ],
      pace({}),
    );
    const names = (option.series as Drawn[]).map((each) => each.name);
    // Each band drawn, by the name its legend entry carries.
    const drawnBands = BANDS.filter((band) =>
      names.includes(band.replace(/^./, (c) => c.toUpperCase())),
    );
    expect(drawnBands).toEqual(BANDS.filter((band) => band !== "high"));
    expect(series(option, "Medium")?.data).toEqual([
      [at("2026-10-01"), 2],
      [at("2026-10-02"), 2],
    ]);
  });

  it("asks the undismissed backlog's counts projected to what has no fix, and a count a move", () => {
    const where = [{ field: "product", values: ["sonic"] }];
    const asked = burndownQueries(where, "2026-10-01");
    expect(queryText(asked.backlog)).toBe(
      "SELECT as_of, COUNT(*) AS open, COUNT(*) WHERE fix_released = FALSE AS no_fix_yet, " +
        "COUNT(*) WHERE severity = 'critical' AS critical, COUNT(*) WHERE severity = 'high' AS high, " +
        "COUNT(*) WHERE severity = 'medium' AS medium, COUNT(*) WHERE severity = 'low' AS low " +
        "FROM backlog WHERE product = 'sonic' AND dismissed = FALSE EVERY as_of DAY SINCE DATE '2026-10-01' " +
        "PROJECT open TOWARD no_fix_yet, 0 PACE LAST 14 DAYS AS at_this_pace",
    );
    expect(queryText(asked.moves)).toBe(
      "SELECT moved_at, COUNT(*) WHERE move = 'new' AS new, COUNT(*) WHERE move = 'returned' AS returned, " +
        "COUNT(*) WHERE move = 'fixed' AS fixed, COUNT(*) WHERE move = 'dismissed' AS dismissed, " +
        "COUNT(*) WHERE move = 'baseline' AS first_scan, " +
        "COUNT(*) WHERE move = 'returned_after_gap' AS returned_after_gap " +
        "FROM moves WHERE product = 'sonic' EVERY moved_at DAY SINCE DATE '2026-10-01'",
    );
    expect(burndownQueries(where, "", false).backlog.project?.toward).toEqual([{ count: 0 }]);
    expect(burndownQueries(where, "").backlog.every).toEqual({ column: "as_of", unit: "day" });
  });

  it("sums what is left and the floor from the backlog, and reads the target asked", () => {
    const b = burndown(
      [point("2026-10-01", 5, { no_fix: 2, bands: { critical: 1, high: 2 } })],
      pace({ to_floor: false, target: 0, reached_on: "2026-11-01", converging: true }),
    );
    expect(b.rows[0]?.slice(0, 3)).toEqual(["2026-10-01", 5, 2]);
    expect(b.notes.projection).toMatchObject({
      to_floor: false,
      target: 0,
      reached_on: "2026-11-01",
    });
  });

  it("draws what left the backlog beneath the zero rule and what arrived above it", () => {
    const option = drawn(
      [point("2026-10-01", 4, { new: 3, returned: 1, fixed: 2, dismissed: 1 })],
      pace({}),
    );
    expect(series(option, "New")?.data).toEqual([[at("2026-10-01"), 3]]);
    expect(series(option, "Returned")?.data).toEqual([[at("2026-10-01"), 1]]);
    expect(series(option, "Fixed")?.data).toEqual([[at("2026-10-01"), -2]]);
    expect(series(option, "Dismissed")?.data).toEqual([[at("2026-10-01"), -1]]);
    // In and out share the day's place rather than standing side by side.
    expect(series(option, "Fixed")).toMatchObject({ barGap: "-100%" });
  });

  it("marks a first scan with a rule, and says its count on hover", () => {
    const option = drawn(
      [point("2026-10-01", 9, { baseline: 9 }), point("2026-10-02", 9)],
      pace({}),
    );
    expect(series(option, "First scan or gap")?.markLine?.data).toEqual([
      { xAxis: at("2026-10-01") },
    ]);
    const tooltip = option.tooltip as { formatter: (params: unknown) => string };
    const hovered = (day: string) =>
      tooltip.formatter([
        { seriesName: "Left", marker: "", axisValue: at(day), value: [at(day), 9] },
      ]);
    expect(hovered("2026-10-01")).toContain("First scan: 9");
    expect(hovered("2026-10-02")).not.toContain("First scan");
  });

  it("reads every series on the hovered day, and none that has no point there", () => {
    const tooltip = drawn([point("2026-10-01", 9)], pace({})).tooltip as {
      formatter: (params: unknown) => string;
    };
    const day = at("2026-10-01");
    const said = tooltip.formatter([
      { seriesName: "Left", marker: "", axisValue: day, value: [day, 9] },
      { seriesName: "Fixed", marker: "", axisValue: day, value: [day, -2] },
      { seriesName: "At this pace", marker: "", axisValue: day, value: [day + 86_400_000, 8] },
    ]);
    expect(said).toBe("2026-10-01<br>Left <b>9</b><br>Fixed <b>2</b>");
  });

  it("draws whole at once and zooms and hovers every panel together", () => {
    const option = drawn([point("2026-10-01", 9)], pace({}));
    expect(option.animation).toBe(false);
    expect(option.dataZoom).toEqual([
      expect.objectContaining({ type: "inside", xAxisIndex: [0, 1, 2], zoomOnMouseWheel: "ctrl" }),
      expect.objectContaining({ type: "slider", xAxisIndex: [0, 1, 2] }),
    ]);
    expect(option.axisPointer).toEqual({ link: [{ xAxisIndex: "all" }] });
  });

  it("writes a date every few days and under the last, and the day zero is reached", () => {
    const points = Array.from({ length: 30 }, (_, i) =>
      point(new Date(at("2026-10-01") + i * 86_400_000).toISOString().slice(0, 10), 30 - i),
    );
    const option = drawn(points, pace({ converging: true, per_day: 1, reached_on: "2026-11-20" }));
    const written = (axis: unknown) =>
      (axis as { axisLabel: { customValues: number[] } }).axisLabel.customValues.map((day) =>
        new Date(day).toISOString().slice(5, 10),
      );
    const [left, flows, totals] = axes(option);
    // Every fourth day of thirty; the 29th is left out a day before the 30th.
    expect(written(flows)).toEqual([
      "10-01",
      "10-05",
      "10-09",
      "10-13",
      "10-17",
      "10-21",
      "10-25",
      "10-30",
      "11-20",
    ]);
    expect(written(totals)).toEqual(written(flows));
    expect(written(left)).toEqual([]);
  });

  it("names the day and a count under the crosshair, in UTC", () => {
    const option = drawn([point("2026-10-05", 9)], pace({}));
    expect(option.useUTC).toBe(true);
    const label = (
      option.tooltip as {
        axisPointer: {
          label: { formatter: (p: { axisDimension: string; value: number | string }) => string };
        };
      }
    ).axisPointer.label.formatter;
    expect(label({ axisDimension: "x", value: at("2026-10-05") })).toBe("2026-10-05");
    expect(label({ axisDimension: "y", value: -1.53 })).toBe("2");
    // A category, such as a release on another chart's axis, as it is written.
    expect(label({ axisDimension: "x", value: "v1.0" })).toBe("v1.0");
  });

  it("lets a swipe inside the plot scroll the page", () => {
    const [inside] = drawn([point("2026-10-01", 9)], pace({})).dataZoom as object[];
    expect(inside).toMatchObject({ type: "inside", preventDefaultMouseMove: false });
  });

  it("prints with no controls and its legend whole", () => {
    const option = burndownOption(
      burndown([point("2026-10-01", 9)], pace({})),
      (token) => token,
      true,
    );
    expect(option.toolbox).toMatchObject({ show: false });
    expect(option.legend).toMatchObject({ type: "plain" });
    expect((option.dataZoom as object[])[1]).toMatchObject({ type: "slider", show: false });
  });
});

describe("a faded color", () => {
  it("gives a token's hex value an alpha and keeps anything else", () => {
    expect(faded("#2f5fd8", 0.12)).toBe("rgba(47, 95, 216, 0.12)");
    expect(faded("var(--accent)", 0.12)).toBe("var(--accent)");
  });
});
