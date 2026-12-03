// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { ChartOption } from "../chartbase";

type Formatted = { formatter?: (value: unknown) => string };

// An option as plain data, for comparing two drawings: every function
// replaced by what it says of a sample, an end label's of a count of 123 and
// the hover readout's of each mark's day, so a label that changes is seen.
export function said(option: ChartOption): unknown {
  const series = (option.series ?? []) as {
    name?: string;
    endLabel?: Formatted;
    markLine?: { data?: { xAxis?: number }[] };
  }[];
  const ends = Object.fromEntries(
    series
      .filter((each) => typeof each.endLabel?.formatter === "function")
      .map((each) => [each.name, each.endLabel?.formatter?.({ value: [0, 123] })]),
  );
  const tooltip = option.tooltip as Formatted | undefined;
  // silent-read: a series with no mark line marks no day, which is true.
  const days = series.flatMap((each) => (each.markLine?.data ?? []).map((at) => at.xAxis));
  const readouts = days
    .filter((day): day is number => typeof day === "number")
    .map((day) => tooltip?.formatter?.([{ axisValue: day, seriesName: "Open", value: [day, 5] }]));
  const plain = JSON.parse(
    JSON.stringify(option, (_, v: unknown) => (typeof v === "function" ? "[function]" : v)),
  ) as Record<string, unknown>;
  return { ...plain, ends, readouts };
}
