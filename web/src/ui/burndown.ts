// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Answer } from "../api/chartQuery";

// What the burndown says in words of its projection: where the pace takes
// what is open, read from the answer the backlog query gives.

// Where the recent pace takes what is left: toward the no-fix floor, or toward
// zero with the floor off.
export type Projection = {
  to_floor: boolean;
  target: number;
  days: number;
  from: number;
  to: number;
  marks: number;
  per_day: number;
  converging: boolean;
  reached_on?: string;
};

// Where an answer's projection says its pace takes it: toward its first
// target, the no-fix count or zero.
export function projectionOf(answer: Answer): Projection {
  const projected = answer.projection;
  const first = projected?.targets?.[0];
  const pace = projected?.pace;
  return {
    to_floor: !!first?.measure,
    target: first?.count ?? 0,
    days: pace?.days ?? 0,
    from: pace?.from ?? 0,
    to: pace?.to ?? 0,
    marks: pace?.marks ?? 0,
    per_day: pace?.per_day ?? 0,
    converging: pace?.converging ?? false,
    ...(first?.reached_on ? { reached_on: first.reached_on } : {}),
  };
}

// The projection in words: the day it reaches its target, or that it does
// not. A target above zero is the no-fix floor.
export function paceWords(ahead: Projection, left = 1): string {
  if (left === 0) return "nothing is left";
  if (left <= ahead.target) return "nothing with a fix is left";
  const target =
    ahead.target > 0 ? `only the ${ahead.target.toLocaleString()} with no fix left` : "zero";
  if (ahead.converging) {
    return ahead.reached_on
      ? `${target} by ${ahead.reached_on} at this pace`
      : `more than ten years to ${ahead.target > 0 ? "the no-fix floor" : "zero"} at this pace`;
  }
  const growing = -ahead.per_day;
  if (growing <= 0) return "not converging: the backlog isn't falling";
  const about = growing >= 10 ? Math.round(growing) : Math.round(growing * 10) / 10;
  return `not converging: backlog growing about ${about.toLocaleString()} a day`;
}
