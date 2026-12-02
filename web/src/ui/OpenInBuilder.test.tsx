// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { mounted, screen } from "../test/mount";
import { OpenInBuilder } from "./OpenInBuilder";

const mount = mounted();

function textsLinked(): string[] {
  const link = mount.host().querySelector<HTMLAnchorElement>("a");
  return new URL(link?.href ?? "", "http://here").searchParams.getAll("q");
}

describe("a chart's way into the builder", () => {
  it("opens the backlog's moves as the trend draws them as bars", () => {
    mount.render(
      screen(
        <OpenInBuilder
          layers={[
            {
              tree: {
                from: "moves",
                measures: ["moves"],
                by: ["move"],
                every: { column: "moved_at", unit: "day", last: 30 },
              },
              show: "bars",
            },
          ]}
        />,
      ),
    );
    expect(textsLinked()).toEqual([
      "SELECT moved_at, move, COUNT(*) FROM moves WHERE move IN ('new', 'returned', 'fixed') EVERY moved_at DAY LAST 30 DAYS GROUP BY move",
    ]);
  });

  it("leaves a filter on the move as the chart asked it", () => {
    mount.render(
      screen(
        <OpenInBuilder
          layers={[
            {
              tree: {
                from: "moves",
                measures: ["moves"],
                where: [{ field: "move", values: ["fixed"] }],
                every: { column: "moved_at", unit: "day", last: 30 },
              },
              show: "bars",
            },
          ]}
        />,
      ),
    );
    expect(textsLinked()[0]).toContain("WHERE move = 'fixed'");
  });
});
