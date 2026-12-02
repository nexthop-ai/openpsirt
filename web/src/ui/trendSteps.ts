// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Answer, ChartQuery } from "../api/chartQuery";
import type { TrendStep } from "./Charts";
import type { PacePoint } from "./pace";

// One step of a trend panel, with new and corrected split by severity where
// the moves were asked so.
type TrendPoint = PacePoint & {
  new_by_severity?: Record<string, number>;
  corrected_by_severity?: Record<string, number>;
};

// The trend panels' two queries over one selection: the backlog by severity,
// dismissed issues included, and each period's moves, read at scan date or
// at build date.
type TrendColumn = "as_of" | "built_at";

// A selection as a query's conditions: one per field named, each holding the
// one value given.
export function whereOf(
  fields: Record<string, string | undefined>,
): NonNullable<ChartQuery["where"]> {
  return Object.entries(fields)
    .filter((entry): entry is [string, string] => !!entry[1])
    .map(([field, value]) => ({ field, values: [value] }));
}

// The moves column a backlog column pairs with.
const MOVED: Record<TrendColumn, string> = { as_of: "moved_at", built_at: "built_at" };

// The trend's two queries. Last is the periods asked, every period from the
// first build where it is absent. Moves by severity split new and fixed by
// the band each issue held.
export function trendQueries(
  where: ChartQuery["where"],
  column: TrendColumn,
  unit: TrendStep,
  last?: number,
  movesBySeverity = false,
): { backlog: ChartQuery; moves: ChartQuery } {
  const every = (named: string) => ({ column: named, unit, ...(last ? { last } : {}) });
  return {
    backlog: {
      from: "backlog",
      measures: ["issues_at_components"],
      by: ["severity"],
      where,
      every: every(column),
    },
    moves: {
      from: "moves",
      measures: ["moves"],
      by: movesBySeverity ? ["move", "severity"] : ["move"],
      where,
      every: every(MOVED[column]),
    },
  };
}

// What is open now, split by severity: the backlog's last day alone.
export function openNowQuery(where: ChartQuery["where"]): ChartQuery {
  return trendQueries(where, "as_of", "day", 1).backlog;
}

// The step field each move is counted under. A dismissal is no departure
// from a backlog holding dismissed issues, so it is drawn nowhere.
// eslint-disable-next-line no-restricted-syntax -- a move is a value the query catalog lists, with no generated union
const STEP_OF: Record<string, "new" | "returned" | "corrected" | "baseline" | "restored"> = {
  new: "new",
  returned: "returned",
  fixed: "corrected",
  baseline: "baseline",
  returned_after_gap: "restored",
};

// The two answers as the steps a trend panel draws: what is open at each
// period's end, split by severity, and what moved in it.
export function stepsOf(backlog: Answer, moves: Answer): TrendPoint[] {
  const steps = new Map<string, TrendPoint>();
  const step = (at: unknown): TrendPoint => {
    const key = String(at ?? "");
    const held = steps.get(key);
    if (held) return held;
    const made: TrendPoint = { at: key, open: 0, by_severity: {} };
    steps.set(key, made);
    return made;
  };
  const columns = (answer: Answer) => (answer.columns ?? []).map((c) => c.name);
  const count = (cell: unknown) => (typeof cell === "number" ? cell : 0);

  const read = columns(backlog);
  for (const row of backlog.rows ?? []) {
    const p = step(row?.[0]);
    const n = count(row?.[read.indexOf("issues_at_components")]);
    const band = String(row?.[read.indexOf("severity")] ?? "");
    p.open = (p.open ?? 0) + n;
    p.by_severity = { ...p.by_severity, [band]: (p.by_severity?.[band] ?? 0) + n };
  }
  const moved = columns(moves);
  for (const row of moves.rows ?? []) {
    const field = STEP_OF[String(row?.[moved.indexOf("move")] ?? "")];
    if (!field) continue;
    const p = step(row?.[0]);
    const n = count(row?.[moved.indexOf("moves")]);
    p[field] = count(p[field]) + n;
    const band = moved.includes("severity") ? String(row?.[moved.indexOf("severity")] ?? "") : "";
    if (band && (field === "new" || field === "corrected")) {
      const split = field === "new" ? "new_by_severity" : "corrected_by_severity";
      p[split] = { ...p[split], [band]: (p[split]?.[band] ?? 0) + n };
    }
  }
  return [...steps.values()].sort((a, b) => (a.at ?? "").localeCompare(b.at ?? ""));
}

// The open-findings query release over release reads: issues at components
// on each tagged release of one product by severity, the most recent first,
// so an answer cut at its limit keeps the latest.
export function releasesQuery(where: ChartQuery["where"]): ChartQuery {
  return {
    measures: ["issues_at_components"],
    by: ["release", "severity"],
    where,
    sort: { by: "release", descending: true },
  };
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
        label: columns[0]?.labels?.[key] ?? key,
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
        const field = STEP_NAMES[columns[i]?.name ?? ""];
        if (field) step[field] = (step[field] ?? 0) + n;
      }
    }
  }
  return [...steps.values()];
}
