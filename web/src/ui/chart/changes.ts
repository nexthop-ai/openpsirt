// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Answer } from "../../api/chartQuery";

// The analyzer changes a code finding table's answer notes, as a chart marks
// them and its table writes them.

// One analyzer change an answer notes.
type AnalyzerChange = NonNullable<Answer["notes"]["analyzer_changes"]>[number];

// The legend entry analyzer changes are marked under, and what it means.
export const CHANGED = "Analyzer changed";
export const CHANGED_SAID = "A tool, version or rule-set change, or a run that can't be compared";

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

// The changes the answers note, each as its line, by the period it falls in:
// the first whose last day is its day or after. A change is dated by day,
// and so is a period's end. Where an answer's query names no one product,
// each of its lines names its product.
export function changesAt(answers: Answer[], periods: string[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const answer of answers) {
    const named = !answer.query?.where?.some(
      (condition) => condition.field === "product" && condition.values?.length === 1,
    );
    for (const m of answer.notes?.analyzer_changes ?? []) {
      const period = periods.find((each) => each >= m.at);
      if (period === undefined) continue;
      const line = markerSaid(named ? { ...m, series: `${m.product} ${m.series}` } : m);
      // Two answers of one table note the same change once.
      const held = out.get(period) ?? [];
      if (!held.includes(line)) out.set(period, [...held, line]);
    }
  }
  return out;
}
