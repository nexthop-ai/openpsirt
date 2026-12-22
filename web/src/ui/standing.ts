// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Body } from "../api/client";

// What a standing correction covers, which the server names on its decision.
type Covered = Body<"SourceRuleBody">;

export type StandingRule = Covered & { by: "source" | "name" };

// The rule a decision is, or null where it is no standing correction.
//
// Such a decision is stored against one of the issues it answers, so a screen
// asks this first and names the rule, never that issue.
export function standingRule(
  kind: string | undefined,
  covered: Covered | null | undefined,
): StandingRule | null {
  if (!covered || (kind !== "source" && kind !== "name")) return null;
  return { ...covered, by: kind };
}

// What the rule is about: "linux-perf through linux", "curl as haxx:libcurl".
export function ruleTitle(rule: StandingRule): string {
  return `${rule.package} ${rule.by === "name" ? "as" : "through"} ${rule.source}`;
}

// The mark a decision over many issues carries, by what it answers by.
export function ruleMark(rule: StandingRule): string {
  return rule.by === "name" ? "By name" : "By source paths";
}
