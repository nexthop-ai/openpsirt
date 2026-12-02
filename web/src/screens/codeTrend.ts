// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { runQuery, type Answer, type ChartQuery } from "../api/chartQuery";
import { analyticsReportAt } from "../app/routes";
import type { TrendStep } from "../ui/Charts";
import { MOST_DAYS, windowStart } from "./analytics/Window";
import type { PaceMark, PaceWords } from "../ui/pace";
import { whereOf } from "../ui/trendSteps";

// The words a pace chart of code findings is drawn with. Its marks are
// analyzer changes: a tool, version or rule-set change, or a run that cannot be
// compared.
export const CODE_WORDS: PaceWords = {
  line: "not fixed",
  what: "Code findings not fixed",
  fresh: "new code findings",
  back: "returned",
  done: "fixed",
  mark: "Analyzer changed",
  markSaid: "A tool, version or rule-set change, or a run that can't be compared",
};

// The address of the Code findings over time page under the catalog.
const CODE_TREND = "code-findings-over-time";

// The page with a narrowing carried, as the queue and a component name one.
// A branch and a variant named here stand over the picker's, an empty one
// meaning every one; one left out leaves the picker's.
export function codeTrendAt(query: Record<string, string | undefined> = {}): string {
  return analyticsReportAt(CODE_TREND, query);
}

// What a trend of code findings is split by, as the query catalog names each.
export type TrendSplit = "tier" | "series" | "method";

// The tiers of a rule's weaknesses, highest first, as the queue orders them.
// eslint-disable-next-line no-restricted-syntax -- Keyed on the server's tier names.
export const TIERS: Record<string, string> = {
  "memory-safety": "Memory safety",
  input: "Input reaching where it shouldn't",
  resource: "Resource or error unhandled",
  other: "Everything else",
};

// One analyzer change a code finding table's answer notes.
type AnalyzerChange = NonNullable<Answer["notes"]["analyzer_changes"]>[number];

// Why a run's absences prove nothing, in a few words. Keyed by every reason
// the server gives, so one it adds is a compile error here.
export const REASONS: Record<NonNullable<AnalyzerChange["reason"]>, string> = {
  "exit-status": "exited with an error",
  incomplete: "didn't finish",
  "failure-signal": "reported a failure of its own",
  "no-coverage": "stated no coverage",
  "units-short": "analyzed fewer units than expected",
  "tool-changed": "a new tool or version",
  "rules-changed": "a new rule set",
};

// What a change names where a run stated no tool, version or rule count.
const NOT_STATED = "not stated";

// One analyzer change as a line: which series, what moved, and on how many
// builds.
export function markerSaid(m: AnalyzerChange): string {
  const builds = m.builds === 1 ? "" : ` (${m.builds.toLocaleString()} builds)`;
  const side = (value: string | undefined, unit: string) =>
    value ? `${value}${unit}` : NOT_STATED;
  const between = (unit = "") =>
    m.from || m.to ? ` from ${side(m.from, unit)} to ${side(m.to, unit)}` : "";
  switch (m.change) {
    case "tool":
      return `${m.series}: tool changed${between()}${builds}`;
    case "tool-version":
      return `${m.series}: new version${between()}${builds}`;
    case "rules":
      return `${m.series}: rule set changed${between(" rules")}${builds}`;
    case "not-comparable": {
      // A page loaded before the server added a reason holds no words for it.
      const words: Record<string, string | undefined> = REASONS;
      return `${m.series}: not comparable, ${words[m.reason ?? ""] ?? "for another reason"}${builds}`;
    }
  }
}

// The narrowing a trend of code findings is asked with, by the query
// catalog's field names. No product reads every product whose security
// testing material the reader reads.
type CodeNarrowing = {
  product?: string;
  branch_or_tag?: string;
  variant?: string;
  series?: string;
  method?: string;
  component?: string;
  component_version?: string;
  beneath?: string;
  beneath_version?: string;
  beneath_ecosystem?: string;
  beneath_namespace?: string;
};

// The periods a code finding trend is asked over: the window, or with none,
// every period from the earliest day the server answers. The code finding
// tables refuse a query bounded by neither.
function codeEvery(column: string, unit: TrendStep, last: number | undefined) {
  return { column, unit, ...(last ? { last } : { since: windowStart(MOST_DAYS - 1) }) };
}

// The trend's two chart queries: what is not fixed, split one way, and each
// period's moves.
export function codeQueries(
  narrowing: CodeNarrowing,
  unit: TrendStep,
  last: number | undefined,
  by: TrendSplit,
): { findings: ChartQuery; moves: ChartQuery } {
  const where = whereOf(narrowing);
  return {
    findings: {
      from: "code_findings",
      measures: ["code_findings"],
      by: [by],
      where,
      every: codeEvery("as_of", unit, last),
    },
    moves: {
      from: "code_moves",
      measures: ["code_moves"],
      by: ["move"],
      where,
      every: codeEvery("moved_at", unit, last),
    },
  };
}

// One period of a trend of code findings: what was not fixed at its end,
// split, and what opened and was fixed in it.
export type CodePoint = {
  at: string;
  not_fixed: number;
  opened: number;
  fixed: number;
  split: Record<string, number>;
};

// A trend of code findings as the charts draw it.
export type CodeTrend = {
  points: CodePoint[];
  changes: AnalyzerChange[];
  no_longer_detected: number;
  queries: { findings: ChartQuery; moves: ChartQuery };
};

// The two answers as the periods a chart draws.
export function codeStepsOf(findings: Answer, moves: Answer): CodePoint[] {
  const steps = new Map<string, CodePoint>();
  const step = (at: unknown): CodePoint => {
    const key = String(at ?? "");
    const held = steps.get(key);
    if (held) return held;
    const made: CodePoint = { at: key, not_fixed: 0, opened: 0, fixed: 0, split: {} };
    steps.set(key, made);
    return made;
  };
  const count = (cell: unknown) => (typeof cell === "number" ? cell : 0);
  const columns = (answer: Answer) => (answer.columns ?? []).map((c) => c.name);

  const read = columns(findings);
  const n = read.indexOf("code_findings");
  for (const row of findings.rows ?? []) {
    const p = step(row?.[0]);
    const part = String(row?.[1] ?? "");
    p.not_fixed += count(row?.[n]);
    if (read.length > 2) p.split[part] = (p.split[part] ?? 0) + count(row?.[n]);
  }
  const moved = columns(moves);
  for (const row of moves.rows ?? []) {
    const p = step(row?.[0]);
    const move = String(row?.[moved.indexOf("move")] ?? "");
    const k = count(row?.[moved.indexOf("code_moves")]);
    if (move === "opened") p.opened += k;
    if (move === "fixed") p.fixed += k;
  }
  return [...steps.values()].sort((a, b) => a.at.localeCompare(b.at));
}

// A trend of code findings over the last periods of a unit, split one way.
// Asked only where enabled, because a count not drawn is not asked for.
export function useCodeTrend(
  narrowing: CodeNarrowing,
  unit: TrendStep,
  last: number | undefined,
  by: TrendSplit,
  enabled: boolean,
): UseQueryResult<CodeTrend> {
  const queries = codeQueries(narrowing, unit, last, by);
  return useQuery({
    queryKey: ["query", "code-trend", queries],
    queryFn: async (): Promise<CodeTrend> => {
      const [findings, moves] = await Promise.all([
        runQuery(queries.findings),
        runQuery(queries.moves),
      ]);
      return {
        points: codeStepsOf(findings, moves),
        changes: findings.notes.analyzer_changes ?? [],
        no_longer_detected: findings.notes.no_longer_detected ?? 0,
        queries,
      };
    },
    enabled,
    retry: false,
  });
}

// The period a change falls in: the first whose last day is its day or
// after. A change is dated by day, and so is a period's end.
function stepOf(points: CodePoint[], at: string): number {
  return points.findIndex((p) => p.at >= at);
}

// The marks a pace chart draws: one per period with any change, saying each,
// naming its product where named is set.
export function marksOf(trend: CodeTrend | undefined, named = false): PaceMark[] {
  const points = trend?.points ?? [];
  const said = new Map<number, string[]>();
  for (const m of trend?.changes ?? []) {
    const step = stepOf(points, m.at);
    if (step < 0) continue;
    const line = markerSaid(named ? { ...m, series: `${m.product} ${m.series}` } : m);
    said.set(step, [...(said.get(step) ?? []), line]);
  }
  return [...said.entries()].map(([step, lines]) => ({ step, said: lines.join("\n") }));
}

// The changes of one period, for the table beneath a chart.
export function markersIn(trend: CodeTrend, step: number): AnalyzerChange[] {
  return trend.changes.filter((m) => stepOf(trend.points, m.at) === step);
}

// The tiers counts are split by, highest first, then any tier they count that
// has no name here, under its own word, so a tier the server adds is drawn.
export function tiersIn(counts: (Record<string, number> | null | undefined)[]): string[] {
  const unnamed = new Set<string>();
  for (const each of counts) {
    for (const tier of Object.keys(each ?? {})) {
      if (!Object.hasOwn(TIERS, tier)) unnamed.add(tier);
    }
  }
  return [...Object.keys(TIERS), ...[...unnamed].sort()];
}

// The parts a split is drawn with, in order: every tier, highest first, then
// any tier the trend counts that has no name here, under its own word; every
// method; and each series the trend names, by name.
export function partsOf(points: CodePoint[], by: TrendSplit): string[] {
  const first = points[0];
  if (!first) return [];
  if (by === "tier") return tiersIn(points.map((point) => point.split));
  return Object.keys(first.split).sort();
}
