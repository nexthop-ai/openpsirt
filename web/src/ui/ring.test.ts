// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { BAND_WORDS } from "./severities";
import { ringLabel, ringOption, ringResult } from "./ring";

const paint = (token: string) => token;

describe("the open issues by severity as a ring", () => {
  it("holds only the bands something is in, folded as the server ranks", () => {
    const ring = ringResult({ critical: 2, negligible: 1 });
    expect(ring.rows).toEqual([
      [BAND_WORDS.critical, 2],
      [BAND_WORDS.low, 1],
    ]);
    expect(ringLabel(ring)).toBe("Open issues by severity: Critical 2, Low 1");
    expect(ringResult({}).rows).toEqual([]);
  });

  it("writes each band's count beside it in the legend, and reads a slice on hover", () => {
    const option = ringOption(ringResult({ critical: 1200, low: 1 }), paint);
    const legend = option.legend as { formatter: (band: string) => string };
    expect(legend.formatter("Critical")).toBe(`{band|Critical}{n|${(1200).toLocaleString()}}`);
    const tooltip = option.tooltip as { trigger: string; formatter: (params: unknown) => string };
    expect(tooltip.trigger).toBe("item");
    expect(tooltip.formatter({ marker: "", name: "Low", value: 1, percent: 0.08 })).toBe(
      "Low <b>1</b> (0.08%)",
    );
    expect(option.series).toEqual([
      expect.objectContaining({
        type: "pie",
        data: [
          expect.objectContaining({
            name: "Critical",
            itemStyle: { color: "var(--sev-critical)" },
          }),
          expect.objectContaining({ name: "Low", itemStyle: { color: "var(--sev-low)" } }),
        ],
      }),
    ]);
  });

  it("offers the image and no zoom control, having nothing to zoom", () => {
    const option = ringOption(ringResult({ high: 1 }), paint);
    expect(Object.keys((option.toolbox as { feature: object }).feature)).toEqual(["saveAsImage"]);
    expect(option.dataZoom).toBeUndefined();
  });
});

describe("the ring on paper", () => {
  it("draws no controls", () => {
    expect(ringOption(ringResult({ high: 1 }), paint, true).toolbox).toMatchObject({ show: false });
  });

  it("writes a name from a scan into the legend as text, never as markup", () => {
    const option = ringOption(ringResult({ critical: 1 }), paint);
    const legend = option.legend as { formatter: (name: string) => string };
    const said = legend.formatter("a}{n|99999");
    // One count, the real one, and the name's marks as characters.
    expect(said.match(/\{n\|/g)).toHaveLength(1);
    expect(said).toContain("a\uFF5D\uFF5Bn\uFF5C99999");
    expect(legend.formatter("a-very-long-component-name")).toContain("a-very-lon…");
  });
});
