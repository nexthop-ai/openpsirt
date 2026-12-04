// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { type Projection, paceWords } from "./burndown";
import type { Answer } from "../api/chartQuery";
import { queryText } from "./queryText";
import { type ChartOption, faded } from "./chartbase";
import { burndownChart, burndownQueries } from "./chart/builtins";
import { optionOf } from "./chart/draw";
import { BANDS } from "./severities";

// One day as the chart reads it: what is open, the no-fix floor, each move,
// and what was open in each band.
type BurnPoint = {
  at: string;
  bands: Record<string, number>;
  left: number;
  no_fix: number;
  new: number;
  returned: number;
  fixed: number;
  dismissed: number;
  baseline: number;
  returned_after_gap: number;
};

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

const readable = (name: string) => name.replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase());
const count = (name: string) => ({ name, kind: "count" as const, label: readable(name) });

// The two answers the screen asks for, as the server sends them: the backlog
// a day with its counts by band and with no fix yet, and the moves a day with
// a count each, the projection's line given as the server draws it.
function answers(
  points: BurnPoint[],
  projection: Projection,
  line: { at: string; count: number }[] = [],
): Answer[] {
  const backlog: Answer = {
    columns: [
      { name: "as_of", kind: "date", label: "Scan date" },
      count("open"),
      ...BANDS.map(count),
      count("no_fix_yet"),
    ],
    rows: points.map((p) => [p.at, p.left, ...BANDS.map((band) => p.bands[band] ?? 0), p.no_fix]),
    truncated: false,
    query: {
      from: "backlog",
      measures: ["issues_at_components"],
      every: { column: "as_of", unit: "day" },
    },
    notes: { day_0: points[0]?.at ?? "" },
    projection: {
      measure: "open",
      name: "at_this_pace",
      label: "At this pace",
      pace: {
        days: projection.days,
        from: projection.from,
        to: projection.to,
        marks: projection.marks,
        per_day: projection.per_day,
        converging: projection.converging,
      },
      targets: [
        {
          ...(projection.to_floor ? { measure: "no_fix_yet" } : {}),
          count: projection.target,
          ...(projection.reached_on ? { reached_on: projection.reached_on } : {}),
        },
      ],
      points: line,
    },
  };
  const moves: Answer = {
    columns: [
      { name: "moved_at", kind: "date", label: "Date moved" },
      ...[
        "new",
        "returned",
        "fixed",
        "dismissed",
        "first_scan",
        "returned_after_a_gap",
        "added",
        "done",
      ].map(count),
    ],
    rows: points.map((p) => [
      p.at,
      p.new,
      p.returned,
      p.fixed,
      p.dismissed,
      p.baseline,
      p.returned_after_gap,
      p.new + p.returned,
      p.fixed + p.dismissed,
    ]),
    truncated: false,
    query: { from: "moves", measures: ["moves"], every: { column: "moved_at", unit: "day" } },
    notes: {},
  };
  return [backlog, moves];
}

const pace = (of: Partial<Projection>): Projection => ({
  to_floor: true,
  target: 0,
  days: 14,
  from: 0,
  to: 0,
  marks: 0,
  per_day: 0,
  converging: false,
  ...of,
});

const at = (day: string) => Date.parse(`${day}T00:00:00Z`);

// The option the screen draws, with every token left as written.
function drawn(
  points: BurnPoint[],
  projection: Projection,
  line: { at: string; count: number }[] = [],
  paper = false,
): ChartOption {
  return (
    optionOf(burndownChart([], ""), answers(points, projection, line), (token) => token, paper) ??
    {}
  );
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

  it("says the backlog is not falling where the line is flat", () => {
    expect(paceWords(pace({ per_day: 0 }), 40)).toBe("not converging: the backlog isn't falling");
  });
});

describe("the burndown chart", () => {
  it("puts today at one place in every panel, where the dotted line widens the chart", () => {
    const option = drawn(
      [point("2026-10-01", 10), point("2026-10-05", 8, { fixed: 2 })],
      pace({ converging: true, per_day: 0.5, reached_on: "2026-10-21" }),
      [
        { at: "2026-10-05", count: 8 },
        { at: "2026-10-09", count: 6 },
      ],
    );
    const [left, flows, totals] = axes(option);
    expect(flows).toMatchObject({ min: left?.min, max: left?.max });
    expect(totals).toMatchObject({ min: left?.min, max: left?.max });
    const today = series(option, "Open")?.data?.at(-1)?.[0];
    expect(series(option, "Done")?.data?.at(-1)?.[0]).toBe(today);
    expect(series(option, "Fixed")?.data?.at(-1)?.[0]).toBe(today);
    // The dotted line runs past today, so today is not the right edge.
    expect(Number(left?.max)).toBeGreaterThan(Number(today));
    expect(left?.max).toBe(at("2026-10-09"));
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

  it("draws the dotted line through the points the server answers", () => {
    const line = [
      { at: "2026-10-05", count: 18 },
      { at: "2026-10-06", count: 17 },
    ];
    const option = drawn([point("2026-10-01", 20), point("2026-10-05", 18)], pace({}), line);
    expect(series(option, "At this pace")?.data).toEqual([
      [at("2026-10-05"), 18],
      [at("2026-10-06"), 17],
    ]);
    expect(series(drawn([point("2026-10-01", 4)], pace({})), "At this pace")?.data).toEqual([]);
  });

  it("draws the no-fix floor as a line", () => {
    const points = [point("2026-09-25", 20, { no_fix: 6 }), point("2026-10-05", 18, { no_fix: 8 })];
    expect(series(drawn(points, pace({})), "No fix yet")?.data).toEqual([
      [at("2026-09-25"), 6],
      [at("2026-10-05"), 8],
    ]);
  });

  it("draws no no-fix line where nothing has gone without a fix", () => {
    expect(series(drawn([point("2026-10-01", 4)], pace({})), "No fix yet")).toBeUndefined();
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
    const drawnBands = BANDS.filter((band) => names.includes(readable(band)));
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
      "SELECT as_of, COUNT(*) AS open, " +
        "COUNT(*) FILTER (WHERE severity = 'critical') AS critical, COUNT(*) FILTER (WHERE severity = 'high') AS high, " +
        "COUNT(*) FILTER (WHERE severity = 'medium') AS medium, COUNT(*) FILTER (WHERE severity = 'low') AS low, " +
        "COUNT(*) FILTER (WHERE fix_released = FALSE) AS no_fix_yet " +
        "FROM backlog WHERE product = 'sonic' AND dismissed = FALSE EVERY as_of DAY SINCE DATE '2026-10-01' " +
        "PROJECT open TOWARD no_fix_yet, 0 PACE LAST 14 DAYS AS at_this_pace",
    );
    expect(queryText(asked.moves)).toBe(
      "SELECT moved_at, COUNT(*) FILTER (WHERE move = 'new') AS new, COUNT(*) FILTER (WHERE move = 'returned') AS returned, " +
        "COUNT(*) FILTER (WHERE move = 'fixed') AS fixed, COUNT(*) FILTER (WHERE move = 'dismissed') AS dismissed, " +
        "COUNT(*) FILTER (WHERE move = 'baseline') AS first_scan, " +
        "COUNT(*) FILTER (WHERE move = 'returned_after_gap') AS returned_after_a_gap, " +
        "COUNT(*) FILTER (WHERE move = 'left_not_done') AS left_not_done, " +
        "COUNT(*) FILTER (WHERE move IN ('new', 'returned')) AS added, " +
        "COUNT(*) FILTER (WHERE move IN ('fixed', 'dismissed')) AS done " +
        "FROM moves WHERE product = 'sonic' EVERY moved_at DAY SINCE DATE '2026-10-01'",
    );
    expect(burndownQueries(where, "", false).backlog.project?.toward).toEqual([
      { count: 0 },
      { measure: "no_fix_yet" },
    ]);
    expect(burndownQueries(where, "").backlog.every).toEqual({ column: "as_of", unit: "day" });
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

  it("counts what was added and done from day 0 as running totals", () => {
    const option = drawn(
      [
        point("2026-10-01", 4, { new: 3, returned: 1, fixed: 2 }),
        point("2026-10-02", 4, { new: 1, dismissed: 1 }),
      ],
      pace({}),
    );
    expect(series(option, "Added")?.data).toEqual([
      [at("2026-10-01"), 4],
      [at("2026-10-02"), 5],
    ]);
    expect(series(option, "Done")?.data).toEqual([
      [at("2026-10-01"), 2],
      [at("2026-10-02"), 3],
    ]);
  });

  it("marks a first scan with a rule, and says its count on hover", () => {
    const option = drawn(
      [point("2026-10-01", 9, { baseline: 9 }), point("2026-10-02", 9)],
      pace({}),
    );
    expect(series(option, "First scan or returned after a gap")?.markLine?.data).toEqual([
      { xAxis: at("2026-10-01") },
    ]);
    const tooltip = option.tooltip as { formatter: (params: unknown) => string };
    const hovered = (day: string) =>
      tooltip.formatter([
        { seriesName: "Open", marker: "", axisValue: at(day), value: [at(day), 9] },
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
      { seriesName: "Open", marker: "", axisValue: day, value: [day, 9] },
      { seriesName: "Fixed", marker: "", axisValue: day, value: [day, -2] },
      { seriesName: "At this pace", marker: "", axisValue: day, value: [day + 86_400_000, 8] },
    ]);
    expect(said).toBe("2026-10-01<br>Open <b>9</b><br>Fixed <b>2</b>");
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

  it("writes a date every few days and under the last, and the day the target is reached", () => {
    const points = Array.from({ length: 30 }, (_, i) =>
      point(new Date(at("2026-10-01") + i * 86_400_000).toISOString().slice(0, 10), 30 - i),
    );
    const option = drawn(points, pace({ converging: true, per_day: 1, reached_on: "2026-11-20" }), [
      { at: "2026-10-30", count: 1 },
      { at: "2026-11-20", count: 0 },
    ]);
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
    const option = drawn([point("2026-10-01", 9)], pace({}), [], true);
    expect(option.toolbox).toMatchObject({ show: false });
    const legends = option.legend as object[];
    expect(legends.length).toBeGreaterThan(1);
    for (const legend of legends) expect(legend).toMatchObject({ type: "plain" });
    expect((option.dataZoom as object[])[1]).toMatchObject({ type: "slider", show: false });
  });
});

describe("a faded color", () => {
  it("gives a token's hex value an alpha and keeps anything else", () => {
    expect(faded("#2f5fd8", 0.12)).toBe("rgba(47, 95, 216, 0.12)");
    expect(faded("var(--accent)", 0.12)).toBe("var(--accent)");
  });
});
