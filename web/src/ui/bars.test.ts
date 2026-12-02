// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { BANDS, BAND_WORDS } from "./severities";
import type { Body } from "../api/client";
import { type BarResult, barsOption } from "./bars";
import { result } from "./result";
import { folded } from "./severities";
import { SEVERITY_PARTS } from "./stack";
import type { ChartOption } from "./chartbase";

type Drawn = { name?: string; stack?: string; barMinHeight?: number; data?: number[] };

const paint = (token: string) => token;

function series(option: ChartOption): Drawn[] {
  return option.series as Drawn[];
}

// The results barsOption draws, built as the renderer builds them.
// The server's own shape of a release in a product's comparison.
type Release = Body<"ReleaseBody">;

// Releases as a result: the name, then the one count each shipped with.
function releasesResult(
  points: { branch_or_tag?: string; branch_or_tag_name?: string; open?: number }[],
  counted: string,
): BarResult {
  return result(
    [{ name: "release", type: "text" }],
    [{ name: "open", type: "count" }],
    points.map((point) => [point.branch_or_tag_name || point.branch_or_tag || "", point.open ?? 0]),
    { parts: [{ key: "open", label: counted, color: "var(--accent)" }] },
  );
}

// Builds as a result: the build by its branch or tag and variant, then open
// by severity band, folded the way the server ranks it.
function acrossResult(releases: Release[]): BarResult {
  return result(
    [{ name: "release", type: "text" }],
    SEVERITY_PARTS.map((part) => ({ name: part.key, type: "count" as const })),
    releases.map((release) => {
      const bands = folded(release.by_severity ?? {});
      return [
        [release.branch_or_tag, release.variant].filter(Boolean).join(" · "),
        ...SEVERITY_PARTS.map((part) => bands[part.key] ?? 0),
      ];
    }),
    { parts: SEVERITY_PARTS },
  );
}

describe("the count in each release", () => {
  const releases = releasesResult(
    [
      { branch_or_tag: "202305", open: 4 },
      { branch_or_tag: "202411", branch_or_tag_name: "November", open: 0 },
    ],
    "Open issues",
  );

  it("names every release, by its display name where it has one", () => {
    expect(barsOption(releases, paint).xAxis).toMatchObject({
      type: "category",
      data: ["202305", "November"],
      axisLabel: { interval: 0 },
    });
  });

  it("draws a sliver for a release with nothing open, so it is visibly there", () => {
    expect(series(barsOption(releases, paint))).toEqual([
      expect.objectContaining({ name: "Open issues", barMinHeight: 1, data: [4, 0] }),
    ]);
  });
});

describe("the open findings at each build", () => {
  it("stacks the bands at each build, folded as the server ranks, with no sliver", () => {
    const option = barsOption(
      acrossResult([
        {
          branch_or_tag: "main",
          variant: "arm",
          kind: "branch",
          open: 6,
          by_severity: { critical: 1, unknown: 2, negligible: 3 },
        },
        { branch_or_tag: "v1", variant: "", kind: "tag", open: 5, by_severity: { high: 5 } },
      ]),
      paint,
    );
    expect(option.xAxis).toMatchObject({ data: ["main · arm", "v1"] });
    expect(series(option).map((each) => each.name)).toEqual(BANDS.map((band) => BAND_WORDS[band]));
    expect(series(option).map((each) => each.data)).toEqual([
      [1, 0],
      [0, 5],
      [2, 0],
      [3, 0],
    ]);
    expect(series(option).every((each) => each.stack === "total")).toBe(true);
    expect(series(option).some((each) => each.barMinHeight !== undefined)).toBe(false);
  });

  it("reads each band at the hovered build", () => {
    const option = barsOption(acrossResult([]), paint);
    const tooltip = option.tooltip as { formatter: (params: unknown) => string };
    expect(
      tooltip.formatter([
        { seriesName: "Critical", marker: "", axisValue: "main · arm", value: 1 },
        { seriesName: "High", marker: "", axisValue: "main · arm", value: 0 },
      ]),
    ).toBe("main · arm<br>Critical <b>1</b><br>High <b>0</b>");
  });
});

describe("bars on paper", () => {
  it("draw no controls and no slider", () => {
    const option = barsOption(
      releasesResult([{ branch_or_tag: "v1", open: 1 }], "Open"),
      paint,
      true,
    );
    expect(option.toolbox).toMatchObject({ show: false });
    expect((option.dataZoom as { show?: boolean }[])[1]?.show).toBe(false);
  });
});

describe("the hover readout over upload-supplied names", () => {
  it("writes a release's name as the characters it is, never as markup", () => {
    const option = barsOption(
      releasesResult([{ branch_or_tag: "<b>x</b>", open: 1 }], "Open"),
      paint,
    );
    const tooltip = option.tooltip as { formatter: (params: unknown) => string };
    const said = tooltip.formatter([
      { seriesName: "<img src=x>", marker: "", axisValue: "<b>x</b>", value: 1 },
    ]);
    expect(said).toBe("&#60;b&#62;x&#60;/b&#62;<br>&#60;img src=x&#62; <b>1</b>");
  });
});
