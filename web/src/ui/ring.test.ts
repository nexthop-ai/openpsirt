// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { type RingResult, ringOption } from "./ring";
import { result } from "./result";
import { folded } from "./severities";
import { SEVERITY_PARTS } from "./stack";

const paint = (token: string) => token;

// The result ringOption draws, built as the renderer builds it.
// The bands something is open in, folded the way the server ranks them, each
// with its count.
function ringResult(bySeverity: Record<string, number>): RingResult {
  const bands = folded(bySeverity);
  return result(
    [{ name: "band", type: "text" }],
    [{ name: "open", type: "count" }],
    SEVERITY_PARTS.filter((part) => (bands[part.key] ?? 0) > 0).map((part) => [
      part.label,
      bands[part.key] ?? 0,
    ]),
    {},
  );
}

describe("the open issues by severity as a ring", () => {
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
