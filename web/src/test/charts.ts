// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { getInstanceByDom } from "echarts/core";

// The charts ECharts drew on a page, read back as their labels and the
// options they were drawn from, for a screen's test to assert on what a
// chart shows without reading its drawing.

type Drawn = {
  series?: { name?: string; markLine?: { data?: { xAxis?: number | string }[] } }[];
  tooltip?: { formatter?: (params: unknown) => string }[];
};

type Chart = { label: string; option: Drawn };

export function charts(host: Element): Chart[] {
  return [...host.querySelectorAll<HTMLElement>(".echart")].map((at) => ({
    label: at.getAttribute("aria-label") ?? "",
    option: (getInstanceByDom(at)?.getOption() ?? {}) as Drawn,
  }));
}

// What hover reads on the steps a chart marks with a rule, a line each,
// without the step's date.
export function marksSaid(chart: Chart | undefined): string[] {
  const formatter = chart?.option.tooltip?.[0]?.formatter;
  const series = chart?.option.series ?? [];
  // silent-read: the rules a chart's option holds, never a request's answer.
  const rules = series.flatMap((each) => each.markLine?.data ?? []);
  return rules.flatMap((mark) =>
    formatter
      ? formatter([{ axisValue: mark.xAxis }])
          // The hint that a count opens is no mark's words.
          .replace(/<div class="tip-hint">.*?<\/div>/, "")
          .split("<br>")
          .slice(1)
      : [],
  );
}
