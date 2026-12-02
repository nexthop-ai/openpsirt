// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import type { Answer } from "../../api/chartQuery";
import { answerTo, columnsOf } from "../../test/textAnswers";
import {
  acrossChart,
  arrivalsChart,
  burndownChart,
  codeDaysChart,
  codeReleasesChart,
  codeSplitChart,
  codeTrendChart,
  openNowChart,
  releasesChart,
  severityChart,
  trendChart,
} from "./builtins";
import { type Definition, definitionParams, linkedDefinition } from "./definition";
import { optionOf } from "./draw";
import { said } from "./recorded";
import { tableOf } from "./table";
import { BANDS } from "../severities";

const product = [{ field: "product", values: ["sonic"] }];
const weeks = { unit: "week", last: 3 };

// Every chart a screen draws, as the screen defines it.
const BUILT_IN: [string, Definition][] = [
  ["the burndown toward no fix yet", burndownChart(product, "2026-01-01")],
  ["the burndown toward zero", burndownChart(product, "2026-01-01", false)],
  ["open issues over time by scan date", trendChart(product, "as_of", weeks)],
  ["open issues over time by build date", trendChart(product, "built_at", weeks)],
  ["severity over time", severityChart(product, "as_of", weeks)],
  ["arrivals and departures", arrivalsChart(product, weeks)],
  ["code findings not fixed", codeTrendChart(product, weeks)],
  ["code findings by tier", codeSplitChart(product, weeks, "tier")],
  ["code findings by series", codeSplitChart(product, weeks, "series")],
  ["code findings period by period", codeDaysChart(product, weeks, "tier")],
  ["open issues by severity now", openNowChart(product)],
  ["open issues in each release", releasesChart(product, ["v1", "v2"], false)],
  ["open issues in each release by severity", releasesChart(product, ["v1", "v2"], true)],
  ["code findings not fixed in each release", codeReleasesChart(product, false)],
  ["code findings release by release", codeReleasesChart(product, true)],
  ["open findings by release", acrossChart(product, ["v1", "v2"])],
];

const PERIODS = ["2026-01-04", "2026-01-11", "2026-01-18"];

// Two values of a breakdown: the ends of the ladder, so a band's color is set.
const TWO_VALUES = [BANDS[0], BANDS[BANDS.length - 1]].map(String);

// An answer to a query's text with every column filled: each period, two
// values of each breakdown, and a different count in every cell.
function filled(text: string): Answer {
  const columns = columnsOf(text);
  let rows: Record<string, unknown>[] = [{}];
  for (const column of columns.filter((each) => each.kind !== "count")) {
    const values = column.kind === "date" ? PERIODS : TWO_VALUES;
    rows = rows.flatMap((row) => values.map((value) => ({ ...row, [column.name]: value })));
  }
  let n = 0;
  return answerTo(
    text,
    rows.map((row) => ({
      ...row,
      ...Object.fromEntries(
        columns.filter((each) => each.kind === "count").map((each) => [each.name, (n += 3)]),
      ),
    })),
  );
}

describe("a built-in chart opened in the builder", () => {
  it("covers some charts", () => expect(BUILT_IN.length).toBeGreaterThan(0));

  for (const [name, definition] of BUILT_IN) {
    it(`draws what its screen draws: ${name}`, () => {
      const opened = linkedDefinition(definitionParams(definition));
      expect(definitionParams(opened).toString()).toBe(definitionParams(definition).toString());
      const answers = definition.layers.map((layer) => filled(layer.q));
      const paint = (token: string) => token;
      expect(said(optionOf(opened, answers, paint) ?? {})).toEqual(
        said(optionOf(definition, answers, paint) ?? {}),
      );
      expect(tableOf(opened, answers)).toEqual(tableOf(definition, answers));
    });
  }
});
