// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import type { ChartOption } from "./chartbase";
import { tickWords } from "./chartbase";
import {
  type PacePoint,
  type PaceMark,
  ISSUE_WORDS,
  paceLabel,
  paceMarks,
  paceOption,
  paceResult,
} from "./pace";

const point = (
  at: string,
  open: number,
  fresh: number,
  corrected: number,
  returned = 0,
): PacePoint => ({ at, open, new: fresh, corrected, returned });

const at = (day: string) => Date.parse(`${day}T00:00:00Z`);

// The option the screen draws, with every token left as written.
function drawn(points: PacePoint[], timed = false, marks: PaceMark[] = []): ChartOption {
  return paceOption(paceResult(points, marks), ISSUE_WORDS, timed, (token) => token);
}

type Drawn = {
  name?: string;
  type?: string;
  stack?: string;
  barWidth?: string;
  barGap?: string;
  data?: [number, number][];
  markLine?: { data?: { xAxis: number }[] };
  endLabel?: { formatter: (point: { value: unknown }) => string };
};

function series(option: ChartOption, name: string): Drawn | undefined {
  return (option.series as Drawn[]).find((each) => each.name === name);
}

type Axis = {
  min?: number;
  max?: number;
  axisLabel?: { customValues?: number[]; formatter?: (value: number) => string };
};

function axes(option: ChartOption, which: "xAxis" | "yAxis"): Axis[] {
  return option[which] as Axis[];
}

// The dates written under the flows, as MM-DD.
function written(option: ChartOption): string[] {
  return (axes(option, "xAxis")[1]?.axisLabel?.customValues ?? []).map((day) =>
    new Date(day).toISOString().slice(5, 10),
  );
}

function hovered(option: ChartOption, day: string): string {
  const tooltip = option.tooltip as { formatter: (params: unknown) => string };
  return tooltip.formatter([
    { seriesName: "Open issues", marker: "", axisValue: at(day), value: [at(day), 1] },
  ]);
}

const builds = [
  { ...point("2026-09-09", 13062, 0, 0), baseline: 13062, first_scans: 2 },
  point("2026-11-17", 12992, 144, 0),
  point("2026-11-18", 6548, 18, 6466),
];

describe("the trend as a result", () => {
  it("starts at the first step holding anything", () => {
    const pace = paceResult([
      point("2026-01-01", 0, 0, 0),
      point("2026-01-02", 0, 0, 0),
      point("2026-01-03", 5, 1, 0),
    ]);
    expect(pace.columns[0]).toEqual({ name: "day", role: "breakdown", type: "date" });
    expect(pace.rows.map((row) => row[0])).toEqual(["2026-01-03"]);
  });

  it("holds no step where none holds anything", () => {
    expect(paceResult([point("2026-01-01", 0, 0, 0)]).rows).toEqual([]);
  });
});

describe("the trend chart", () => {
  it("places build dates to scale in time, the bars as wide as the closest two leave room for", () => {
    const option = drawn(builds, true);
    const days = series(option, "New")?.data?.map(([day]) => day);
    expect(days).toEqual([at("2026-09-09"), at("2026-11-17"), at("2026-11-18")]);
    expect(series(option, "New")?.barWidth).toBe("60%");
    // A date named where it clears the next: 11-17 sits a day before 11-18.
    expect(written(option)).toEqual(["09-09", "11-18"]);
  });

  it("runs the axis half the closest gap past the first and last steps", () => {
    const [open, flows] = axes(drawn(builds), "xAxis");
    const half = (at("2026-11-18") - at("2026-11-17")) / 2;
    expect(flows).toMatchObject({ min: at("2026-09-09") - half, max: at("2026-11-18") + half });
    expect(open).toMatchObject({ min: flows?.min, max: flows?.max });
  });

  it("draws new and returned above the zero line and corrected below, on a scale of their own", () => {
    const option = drawn([
      point("2026-01-04", 1200, 0, 0),
      point("2026-01-11", 1500, 40, 10, 2),
      point("2026-01-18", 12500, 3, 9),
    ]);
    expect(series(option, "New")?.data?.[1]).toEqual([at("2026-01-11"), 40]);
    expect(series(option, "Returned")?.data?.[1]).toEqual([at("2026-01-11"), 2]);
    expect(series(option, "Corrected")?.data?.[1]).toEqual([at("2026-01-11"), -10]);
    expect(series(option, "New")?.stack).toBe(series(option, "Returned")?.stack);
    // In and out share the day's place rather than standing side by side.
    expect(series(option, "Corrected")).toMatchObject({ barGap: "-100%" });
    expect(series(option, "Corrected")?.stack).not.toBe(series(option, "New")?.stack);
    // The flows' scale is the flows', whatever open runs to.
    expect(axes(option, "yAxis")[1]).toMatchObject({ min: -42, max: 42 });
  });

  it("leaves returned out of the legend where nothing returned", () => {
    expect(series(drawn([point("2026-01-04", 5, 1, 0)]), "Returned")).toBeUndefined();
  });

  it("names the latest open count at the line's end", () => {
    const option = drawn([point("2026-01-04", 1200, 0, 0), point("2026-01-11", 12500, 3, 9)]);
    const label = series(option, "Open issues")?.endLabel;
    expect(label?.formatter({ value: [at("2026-01-11"), 12500] })).toBe(
      `${(12500).toLocaleString()} open issues`,
    );
  });

  it("marks the first scan with a rule whose count hover reads, never a bar", () => {
    const option = drawn([
      point("2026-01-01", 0, 0, 0),
      { ...point("2026-01-03", 9800, 0, 0), baseline: 9800, first_scans: 1 },
      point("2026-01-04", 9790, 2, 12),
      point("2026-01-05", 9785, 0, 8, 3),
    ]);
    expect(series(option, "First scan or gap")?.markLine?.data).toEqual([
      { xAxis: at("2026-01-03") },
    ]);
    expect(hovered(option, "2026-01-03")).toContain(`First scan: ${(9800).toLocaleString()}`);
    expect(hovered(option, "2026-01-04")).not.toContain("First scan");
    expect(series(option, "New")?.data?.[0]).toEqual([at("2026-01-03"), 0]);
    // The bars' scale is the flows': twelve corrected is the most.
    expect(axes(option, "yAxis")[1]).toMatchObject({ min: -12, max: 12 });
  });

  it("draws no marks entry where no step carries a mark", () => {
    expect(series(drawn([point("2026-01-04", 5, 1, 0)]), "First scan or gap")).toBeUndefined();
  });

  it("fits the open scale to what open spans, in whole numbers where brief labels collide", () => {
    const option = drawn([point("2026-01-04", 8271, 1, 0), point("2026-01-05", 8290, 0, 1)]);
    const open = axes(option, "yAxis")[0];
    expect(open?.min).toBeGreaterThan(8000);
    const ticks = open?.axisLabel?.customValues ?? [];
    expect(ticks.length).toBeGreaterThan(1);
    const labels = ticks.map((tick) => open?.axisLabel?.formatter?.(tick));
    expect(labels).toEqual(ticks.map((tick) => tick.toLocaleString()));
  });

  it("writes a date every few steps and under the last, leaving out the one before it", () => {
    const days = Array.from({ length: 30 }, (_, i) =>
      point(new Date(Date.UTC(2026, 9, 12 + i)).toISOString().slice(0, 10), 100, 1, 1),
    );
    const dates = written(drawn(days));
    expect(dates.at(-1)).toBe("11-10");
    expect(dates).not.toContain("11-09");
    expect(dates[0]).toBe("10-12");
  });

  it("zooms and hovers both panels together", () => {
    const option = drawn([point("2026-01-04", 5, 1, 0)]);
    expect(option.animation).toBe(false);
    expect(option.dataZoom).toEqual([
      expect.objectContaining({ type: "inside", xAxisIndex: [0, 1] }),
      expect.objectContaining({ type: "slider", xAxisIndex: [0, 1] }),
    ]);
    expect(option.axisPointer).toEqual({ link: [{ xAxisIndex: "all" }] });
  });
});

describe("the trend's words", () => {
  it("says how the backlog moved and how often arrivals outran answers", () => {
    expect(
      paceLabel(
        paceResult([
          point("2026-01-04", 1200, 0, 0),
          point("2026-01-11", 1500, 40, 10),
          point("2026-01-18", 12500, 3, 9),
        ]),
        ISSUE_WORDS,
        "steps",
      ),
    ).toBe(
      `Open issues from ${(1200).toLocaleString()} to ${(12500).toLocaleString()} over 3 steps, with new and returned outrunning corrected in 1 of them`,
    );
  });

  it("labels a fitted axis in whole numbers where brief labels would read the same", () => {
    expect(tickWords([8270, 8290])).toEqual([(8270).toLocaleString(), (8290).toLocaleString()]);
    expect(tickWords([0, 5000])).toEqual(["0", "5.0k"]);
  });

  it("marks a return after a gap and says it beside the first scans", () => {
    const points = [
      { ...point("2026-01-01", 5, 0, 0), baseline: 5, first_scans: 1 },
      { ...point("2026-01-02", 5, 0, 0), restored: 4 },
    ];
    expect(paceMarks(points, [], 0)).toEqual([
      { step: 0, said: "First scan: 5" },
      { step: 1, said: "Returned after a gap: 4" },
    ]);
    expect(paceLabel(paceResult(points), { ...ISSUE_WORDS, what: "Open" }, "days")).toBe(
      "Open from 5 to 5 over 2 days, with new and returned outrunning corrected in 0 of them; first scans brought 5; 4 returned after a gap",
    );
  });

  it("moves a mark to the step it stays on once leading steps are dropped", () => {
    const points = [
      point("2026-01-01", 0, 0, 0),
      { ...point("2026-01-02", 5, 0, 0), baseline: 5, first_scans: 1 },
      point("2026-01-03", 5, 0, 0),
    ];
    const marks = [
      { step: 0, said: "before" },
      { step: 2, said: "a tool changed" },
    ];
    expect(paceMarks(points, marks, 1)).toEqual([
      { step: 0, said: "First scan: 5" },
      { step: 1, said: "a tool changed" },
    ]);
    const option = drawn(points, false, marks);
    expect(hovered(option, "2026-01-03")).toContain("a tool changed");
    expect(hovered(option, "2026-01-01")).not.toContain("before");
  });
});

describe("the analyzer changes' legend entry", () => {
  it("says on hover what a mark is, where the words say", () => {
    const words = { ...ISSUE_WORDS, mark: "Analyzer changed", markSaid: "A tool changed" };
    const option = paceOption(
      paceResult([point("2026-01-04", 5, 1, 0)], [{ step: 0, said: "clang: new version" }]),
      words,
      false,
      (token) => token,
    );
    const tip = (
      option.legend as { tooltip: { show: boolean; formatter: (entry: object) => string } }
    ).tooltip;
    expect(tip.show).toBe(true);
    expect(tip.formatter({ name: "Analyzer changed" })).toBe("A tool changed");
    expect(tip.formatter({ name: "New" })).toBe("New");
  });
});

describe("the trend on paper", () => {
  it("draws no controls and no slider, and a whole legend", () => {
    const option = paceOption(
      paceResult([point("2026-01-04", 5, 1, 0)]),
      ISSUE_WORDS,
      false,
      (token) => token,
      true,
    );
    expect(option.toolbox).toMatchObject({ show: false });
    expect(option.dataZoom).toEqual([
      expect.anything(),
      expect.objectContaining({ type: "slider", show: false }),
    ]);
    expect(option.legend).toMatchObject({ type: "plain" });
  });
});

describe("a mark's words on hover", () => {
  it("are written as the characters they are, never as markup", () => {
    const option = drawn([point("2026-01-04", 5, 1, 0)], false, [
      { step: 0, said: '<img src="x">: new version' },
    ]);
    expect(hovered(option, "2026-01-04")).toContain("&#60;img src=&#34;x&#34;&#62;: new version");
    expect(hovered(option, "2026-01-04")).not.toContain("<img");
  });
});

describe("a trend in calendar months", () => {
  // Three months, the last two days into its month: a time axis sizes every
  // bar from the closest two steps.
  const months = [
    point("2026-10-31", 10, 2, 1),
    point("2026-11-30", 12, 3, 1),
    point("2026-12-02", 13, 1, 0),
  ];
  const option = paceOption(paceResult(months), ISSUE_WORDS, false, (token) => token, false, true);
  const xs = (option.series as Drawn[])
    .filter((each) => each.type === "bar")
    .flatMap((each) => (each.data ?? []).map(([x]) => x));

  it("draws the month to date at its month's end, so every bar has a month's room", () => {
    expect([...new Set(xs)].sort()).toEqual([at("2026-10-31"), at("2026-11-30"), at("2026-12-31")]);
  });

  it("names the month to date by the day it ends, to date", () => {
    const tooltip = option.tooltip as { formatter: (params: unknown) => string };
    const said = tooltip.formatter([
      {
        seriesName: "Open issues",
        marker: "",
        axisValue: at("2026-12-31"),
        value: [at("2026-12-31"), 13],
      },
    ]);
    expect(said).toContain("2026-12-02, to date");
    const label = (option.xAxis as { axisLabel: { formatter: (value: number) => string } }[])[1];
    expect(label?.axisLabel.formatter(at("2026-12-31"))).toBe("12-02");
  });

  it("leaves a month that ended where it is", () => {
    const ended = paceOption(
      paceResult(months.slice(0, 2)),
      ISSUE_WORDS,
      false,
      (token) => token,
      false,
      true,
    );
    expect(hovered(ended, "2026-11-30")).toContain("2026-11-30");
    expect(hovered(ended, "2026-11-30")).not.toContain("to date");
  });
});
