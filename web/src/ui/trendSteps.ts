// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { BANDS } from "./severities";
import { labelOf } from "./chart/definition";
import { type Answer, type ChartQuery, queryCatalog, runQuery } from "../api/chartQuery";
import type { Step } from "./trend";

// One step a trend's sentences read.
type PacePoint = Step & { at?: string };

// A selection as a query's conditions: one per field named, each holding the
// one value given.
export function whereOf(
  fields: Record<string, string | undefined>,
): NonNullable<ChartQuery["where"]> {
  return Object.entries(fields)
    .filter((entry): entry is [string, string] => !!entry[1])
    .map(([field, value]) => ({ field, values: [value] }));
}

// The open-findings query release over release reads: issues at components
// on each tagged release of one product by severity, the most recent first,
// so an answer cut at its limit keeps the latest.
function releasesQuery(where: ChartQuery["where"]): ChartQuery {
  return {
    measures: ["issues_at_components"],
    by: ["release", "severity"],
    where,
    sort: { by: "release", descending: true },
  };
}

// The most releases a release chart draws: the latest, in the order they
// went out.
const RELEASES_DRAWN = 12;

// The releases a release chart draws, oldest first: the latest twelve, or
// fewer where one filter may name fewer values, since the chart names each.
export async function releasesRead(where: ChartQuery["where"]): Promise<ReleaseStep[]> {
  const [answer, catalog] = await Promise.all([runQuery(releasesQuery(where)), queryCatalog()]);
  return releasesOf(answer, Math.min(RELEASES_DRAWN, catalog.limits.filter_values));
}

// A release point: the tag, what it holds open and its split by severity.
type ReleaseStep = { branch_or_tag: string; open: number; by_severity: Record<string, number> };

// A release-over-release answer as the chart's points, the most releases
// given, oldest first.
export function releasesOf(answer: Answer, most: number): ReleaseStep[] {
  const out: ReleaseStep[] = [];
  for (const row of answer.rows ?? []) {
    const tag = String(row?.[0] ?? "");
    const band = String(row?.[1] ?? "");
    const n = typeof row?.[2] === "number" ? row[2] : 0;
    let point = out[out.length - 1];
    if (point?.branch_or_tag !== tag) {
      point = { branch_or_tag: tag, open: 0, by_severity: {} };
      out.push(point);
    }
    point.open += n;
    point.by_severity[band] = (point.by_severity[band] ?? 0) + n;
  }
  return out.slice(0, most).reverse();
}

// The column each count of a trend's answers is read into.
const STEP_NAMES: Record<
  // eslint-disable-next-line no-restricted-syntax -- keyed on the names the trend's queries give their counts, which have no generated union
  string,
  "open" | "new" | "returned" | "corrected" | "baseline" | "restored"
> = {
  open_issues: "open",
  new: "new",
  returned: "returned",
  corrected: "corrected",
  first_scan: "baseline",
  returned_after_a_gap: "restored",
};

// The steps a trend's sentences read, from the answers its chart draws: a
// step a period, or a value of the first breakdown where nothing runs over
// time. An answer split by severity is what is open by band.
export function stepsRead(answers: Answer[]): (PacePoint & { label?: string })[] {
  const steps = new Map<string, PacePoint & { label?: string }>();
  for (const answer of answers) {
    const columns = answer.columns ?? [];
    const band = columns.findIndex((column) => column.name === "severity");
    const counts = columns.flatMap((column, i) => (column.kind === "count" ? [i] : []));
    for (const row of answer.rows ?? []) {
      const key = String(row?.[0] ?? "");
      const step = steps.get(key) ?? {
        at: key,
        label: labelOf(columns[0], key),
        open: 0,
        by_severity: {},
      };
      steps.set(key, step);
      for (const i of counts) {
        const n = typeof row?.[i] === "number" ? row[i] : 0;
        if (band >= 0) {
          const named = String(row?.[band] ?? "");
          step.open = (step.open ?? 0) + n;
          step.by_severity = { ...step.by_severity, [named]: (step.by_severity?.[named] ?? 0) + n };
          continue;
        }
        const name = columns[i]?.name ?? "";
        // A band counted by a condition of its own is that band's count.
        if ((BANDS as readonly string[]).includes(name)) {
          step.by_severity = { ...step.by_severity, [name]: (step.by_severity?.[name] ?? 0) + n };
          continue;
        }
        const field = STEP_NAMES[name];
        if (field) step[field] = (step[field] ?? 0) + n;
      }
    }
  }
  return [...steps.values()];
}
