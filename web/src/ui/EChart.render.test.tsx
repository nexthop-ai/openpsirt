// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { getInstanceByDom } from "echarts/core";
import { EChart } from "./EChart";
import { mounted } from "../test/mount";
import { withoutCanvas } from "../test/canvas";

const mount = mounted();

withoutCanvas();

const build = () => ({
  animation: false,
  xAxis: { type: "category" as const, data: ["a", "b"] },
  yAxis: { type: "value" as const },
  series: [{ type: "line" as const, name: "Left", data: [3, 1] }],
});

describe("a chart drawn with ECharts", () => {
  it("draws SVG into a labelled image, and lets it go when it leaves the page", () => {
    mount.render(<EChart build={build} label="Left from 3 to 1" height={200} />);
    const host = mount.host().querySelector<HTMLElement>(".echart");
    expect(host?.getAttribute("role")).toBe("img");
    expect(host?.getAttribute("aria-label")).toBe("Left from 3 to 1");
    expect(host?.querySelector("svg path")).not.toBeNull();
    expect(host && getInstanceByDom(host)).toBeTruthy();

    mount.render(null);
    expect(host && getInstanceByDom(host)).toBeUndefined();
  });
});
