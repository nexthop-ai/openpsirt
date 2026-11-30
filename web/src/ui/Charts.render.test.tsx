// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { describe, expect, it } from "vitest";
import { BANDS, BAND_WORDS } from "./severities";
import { getInstanceByDom } from "echarts/core";
import { Across, Mix, Pace, Releases, Ring } from "./Charts";
import { mounted } from "../test/mount";

const mount = mounted();

const point = (at: string, open: number, fresh: number, corrected: number) => ({
  at,
  open,
  new: fresh,
  corrected,
  by_severity: { high: open },
});

// The chart drawn on the page: its label, and the names of its series.
function chart(): { label: string | null; series: string[] } {
  const host = mount.host().querySelector<HTMLElement>(".echart");
  const drawn = host ? getInstanceByDom(host) : undefined;
  const option = drawn?.getOption() as { series?: { name?: string }[] } | undefined;
  return {
    label: host?.getAttribute("aria-label") ?? null,
    series: (option?.series ?? []).map((each) => each.name ?? ""),
  };
}

// Where a day falls across the drawn chart, on one x axis.
function placed(axis: number, day: string): number {
  const host = mount.host().querySelector<HTMLElement>(".echart");
  const drawn = host ? getInstanceByDom(host) : undefined;
  return Number(drawn?.convertToPixel({ xAxisIndex: axis }, Date.parse(`${day}T00:00:00Z`)));
}

describe("the charts on a page", () => {
  it("put a day at one place in both of the trend's panels", () => {
    mount.render(
      <Pace points={[point("2026-01-04", 5, 1, 2), point("2026-01-05", 6, 3, 1)]} unit="days" />,
    );
    for (const day of ["2026-01-04", "2026-01-05"]) {
      expect(placed(1, day)).toBeCloseTo(placed(0, day), 5);
    }
  });

  it("draw the trend as a labelled image, and nothing for no steps", () => {
    mount.render(<Pace points={[point("2026-01-04", 0, 0, 0)]} />);
    expect(mount.host().querySelector(".echart")).toBeNull();
    mount.render(<Pace points={[point("2026-01-04", 5, 1, 0)]} unit="days" />);
    expect(chart().label).toBe(
      "Open issues from 5 to 5 over 1 days, with new and returned outrunning corrected in 1 of them",
    );
    expect(chart().series).toEqual(["Open issues", "New", "Corrected"]);
  });

  it("draw severity over time with an area per band", () => {
    mount.render(<Mix points={[point("2026-01-04", 5, 1, 0), point("2026-01-05", 6, 1, 0)]} />);
    expect(chart().series).toEqual(BANDS.map((band) => BAND_WORDS[band]));
    expect(chart().label).toBe(
      "Open issues by severity over 2 steps; at the last, Critical 0, High 6, Medium 0, Low 0",
    );
  });

  it("say nothing is open rather than drawing an empty ring", () => {
    mount.render(<Ring point={point("2026-01-04", 0, 0, 0)} />);
    expect(mount.host().textContent).toBe("Nothing is open.");
    mount.render(<Ring point={point("2026-01-04", 3, 0, 0)} />);
    expect(chart().label).toBe("Open issues by severity: High 3");
  });

  it("draw a bar per release, and nothing for none", () => {
    mount.render(<Releases points={[]} />);
    expect(mount.host().querySelector(".echart")).toBeNull();
    mount.render(<Releases points={[{ branch_or_tag: "v1", open: 2 }]} counts="not fixed" />);
    expect(chart().label).toBe("Not fixed in each release: v1 2");
    mount.render(<Across releases={[]} />);
    expect(mount.host().querySelector(".echart")).toBeNull();
  });
});

describe("the charts on paper", () => {
  // Every chart's option after the page goes to paper: its controls and its
  // legend as drawn.
  function printed(): { controls?: boolean; legend?: string }[] {
    act(() => void window.dispatchEvent(new Event("beforeprint")));
    return [...mount.host().querySelectorAll<HTMLElement>(".echart")].map((at) => {
      const option = getInstanceByDom(at)?.getOption() as {
        toolbox?: { show?: boolean }[];
        legend?: { type?: string }[];
      };
      return { controls: option.toolbox?.[0]?.show, legend: option.legend?.[0]?.type };
    });
  }

  const steps = [point("2026-01-04", 5, 1, 0), point("2026-01-05", 6, 1, 0)];
  const charts = {
    trend: <Pace points={steps} />,
    "severity over time": <Mix points={steps} />,
    ring: <Ring point={steps[1]} />,
    releases: <Releases points={[{ branch_or_tag: "v1", open: 2 }]} />,
  };

  for (const [name, chart] of Object.entries(charts)) {
    it(`draw the ${name} with no controls and a whole legend`, () => {
      mount.render(chart);
      expect(printed()).toEqual([{ controls: false, legend: "plain" }]);
      act(() => void window.dispatchEvent(new Event("afterprint")));
    });
  }
});
