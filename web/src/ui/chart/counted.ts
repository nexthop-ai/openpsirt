// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Answer, CountedAsked } from "../../api/chartQuery";
import { MOST_PANELS } from "../builder";
import { type Definition, styleOf } from "./definition";
import { type Drawn, barsLaid, kindOf, overTime, ringOf, seriesIdOf, timeSeries } from "./draw";
import { panelsOf } from "./multiples";

// The count a mark on a chart draws, as the link to what it counted: the
// layer's query, the count, the period and the breakdown values of the mark.

// What a pointer or a key landed on: a series by its place among the drawn
// ones and its id where it has one, and a point within it.
export type Hit = { seriesIndex: number; seriesId?: string; dataIndex: number };

// The tables a count opens a list of.
const LISTED = new Set([
  "moves",
  "backlog",
  "open_findings",
  "code_findings",
  "code_moves",
  "code_releases",
]);

// Whether a count of an answer opens as a list: one of the tables listed.
function listable(answer: Answer | undefined): boolean {
  const query = answer?.query;
  return !!query && LISTED.has(query.from ?? "open_findings");
}

// Whether a chart over its answers opens its counts as lists.
export function chartListable(definition: Definition, answers: Answer[]): boolean {
  const first = answers[0];
  if (!first || !listable(first)) return false;
  return kindOf(definition.layers[0]?.show ?? "", first) !== "table";
}

// The names of an answer's breakdowns, in order; a period is none.
function breakdowns(answer: Answer): string[] {
  const timed = !!answer.query?.every;
  return (answer.columns ?? []).flatMap((column, i) =>
    column.kind !== "count" && !(timed && i === 0) ? [column.name] : [],
  );
}

// The first count's column of an answer.
function firstCount(answer: Answer): string {
  return (answer.columns ?? []).find((column) => column.kind === "count")?.name ?? "";
}

// A link's values from a breakdown's name and value each.
function valued(values: Record<string, string | null | undefined>): string[] {
  return Object.entries(values).flatMap(([field, value]) =>
    field && value !== null && value !== undefined ? [`${field}:${value}`] : [],
  );
}

// The period of an answer read as one snapshot: its only one, where it is
// timed at all.
function onlyPeriod(answer: Answer): string | undefined {
  if (!answer.query?.every) return undefined;
  const first = answer.rows?.[0]?.[0];
  return typeof first === "string" ? first : undefined;
}

// The count a hit on a chart drawn from a definition's answers names, or
// nothing where the mark draws no count of its own: a projection, a mark rule
// or a running total.
export function countedOfHit(
  definition: Definition,
  answers: Answer[],
  hit: Hit,
): CountedAsked | undefined {
  const first = answers[0];
  if (!first || !chartListable(definition, answers)) return undefined;
  const show = definition.layers[0]?.show ?? "";
  switch (kindOf(show, first)) {
    case "time": {
      const drawn = timeSeries(definition, answers).find(
        (each) => seriesIdOf(each) === hit.seriesId,
      );
      const period = drawn?.periods[hit.dataIndex];
      return drawn && period !== undefined
        ? countedOfDrawn(definition, answers, drawn, period)
        : undefined;
    }
    case "multiples": {
      const plot = panelsOf(first);
      const lines = plot.panels
        .slice(0, MOST_PANELS)
        .flatMap((panel) => panel.lines.map((line) => ({ panel, line })));
      const at = lines[hit.seriesIndex];
      const period = plot.periods[hit.dataIndex];
      if (!at || period === undefined) return undefined;
      const [by, then] = breakdowns(first);
      return {
        text: definition.layers[0]?.q ?? "",
        count: firstCount(first),
        from: period,
        value: valued({ [by ?? ""]: at.line.key, [then ?? ""]: at.panel.value }),
      };
    }
    case "bars": {
      const laid = barsLaid(first, definition.display);
      const step = laid.steps[hit.dataIndex];
      const part = laid.parts[hit.seriesIndex];
      if (!step || !part) return undefined;
      return {
        text: definition.layers[0]?.q ?? "",
        count: part.column,
        from: onlyPeriod(first),
        value: valued({ ...step, ...(part.field ? { [part.field]: part.value } : {}) }),
      };
    }
    case "ring": {
      const part = ringOf(first, definition.display).parts[hit.dataIndex];
      if (!part) return undefined;
      return {
        text: definition.layers[0]?.q ?? "",
        count: firstCount(first),
        from: onlyPeriod(first),
        value: valued({ [breakdowns(first)[0] ?? ""]: part.key }),
      };
    }
    case "heatmap": {
      // A cell a row of the answer, in its order.
      const row = first.rows?.[hit.dataIndex];
      const columns = first.columns ?? [];
      if (!row) return undefined;
      const [across, down] = breakdowns(first);
      const cell = (name: string | undefined) => {
        const at = columns.findIndex((column) => column.name === name);
        const value = row[at];
        return at < 0 || value === null || value === undefined ? null : String(value);
      };
      return {
        text: definition.layers[0]?.q ?? "",
        count: firstCount(first),
        from: onlyPeriod(first),
        value: valued({ [across ?? ""]: cell(across), [down ?? ""]: cell(down) }),
      };
    }
    default:
      return undefined;
  }
}

// The count a series over time draws at one period, or nothing where it is a
// running total, which is no count of the period's own.
export function countedOfDrawn(
  definition: Definition,
  answers: Answer[],
  drawn: Drawn,
  period: string,
): CountedAsked | undefined {
  const answer = answers[drawn.layer];
  if (!answer || !listable(answer)) return undefined;
  if (styleOf(definition.display, drawn.key).running) return undefined;
  return {
    text: definition.layers[drawn.layer]?.q ?? "",
    count: drawn.column,
    from: period,
    value: valued({ [breakdowns(answer)[0] ?? ""]: drawn.value }),
  };
}

// The layer a range dragged across a chart lists the moves of: the first
// counting moves, or code finding moves, over time.
function movesLayer(definition: Definition, answers: Answer[]): number {
  return answers.findIndex(
    (answer, i) =>
      (answer.query?.from === "moves" || answer.query?.from === "code_moves") &&
      overTime(answer) &&
      !!definition.layers[i],
  );
}

// The layer drawing a backlog line over time, which a range dragged across a
// chart with no moves compares two snapshots of.
function backlogLayer(definition: Definition, answers: Answer[]): number {
  return answers.findIndex(
    (answer, i) => answer.query?.from === "backlog" && overTime(answer) && !!definition.layers[i],
  );
}

// Whether a chart explains a range dragged across it: by its moves, or by
// the two snapshots of its backlog line.
export function rangeListable(definition: Definition, answers: Answer[]): boolean {
  const first = answers[0];
  return (
    !!first &&
    kindOf(definition.layers[0]?.show ?? "", first) === "time" &&
    (movesLayer(definition, answers) >= 0 || backlogLayer(definition, answers) >= 0)
  );
}

// The periods of an answer over time, in order.
function periodsOf(answer: Answer): string[] {
  return [...new Set((answer.rows ?? []).map((row) => String(row?.[0] ?? "")))].sort();
}

// What changed over every period from one day through another, both
// included, as the chart dates them: every move of those periods, or where
// the chart draws no moves, the difference between the backlog's snapshots
// at the first and the last. One snapshot alone is its count. Nothing where
// no period falls inside.
export function countedOfRange(
  definition: Definition,
  answers: Answer[],
  from: string,
  through: string,
): CountedAsked | undefined {
  if (!rangeListable(definition, answers)) return undefined;
  const moves = movesLayer(definition, answers);
  const layer = moves >= 0 ? moves : backlogLayer(definition, answers);
  const answer = answers[layer];
  if (!answer) return undefined;
  const periods = periodsOf(answer).filter((period) => period >= from && period <= through);
  const start = periods[0];
  const end = periods.at(-1);
  if (start === undefined || end === undefined) return undefined;
  const text = definition.layers[layer]?.q ?? "";
  if (moves >= 0) return { text, from: start, through: end, change: true };
  const count = firstCount(answer);
  return start === end
    ? { text, count, from: start }
    : { text, count, from: start, through: end, change: true };
}

// The backlog line a range explains, at both ends: where the chart draws its
// moves, the period before the range and its last, since the moves of a
// period move the line from the one before; otherwise the two snapshots
// compared. Nothing where the line is broken down, or an end draws nothing.
type LineMoved = { label: string; was: number; is: number; since: string; to: string };

export function lineAcross(
  definition: Definition,
  answers: Answer[],
  asked: CountedAsked,
): LineMoved | undefined {
  if (!asked.change || !asked.from || !asked.through) return undefined;
  const layer = backlogLayer(definition, answers);
  const answer = answers[layer];
  if (!answer || breakdowns(answer).length > 0) return undefined;
  const column = asked.count || firstCount(answer);
  const line = timeSeries(definition, answers).find(
    (drawn) => drawn.layer === layer && drawn.column === column,
  );
  if (!line) return undefined;
  const ofMoves = movesLayer(definition, answers) >= 0;
  const first = line.periods.indexOf(asked.from) - (ofMoves ? 1 : 0);
  const last = line.periods.indexOf(asked.through);
  const was = line.values[first];
  const is = line.values[last];
  const since = line.periods[first];
  if (first < 0 || last < 0 || typeof was !== "number" || typeof is !== "number" || !since) {
    return undefined;
  }
  return { label: line.label, was, is, since, to: asked.through };
}

// The count a hit on a series over time draws, and the series' name, for a
// list to state before its rows arrive.
export function drawnAt(
  definition: Definition,
  answers: Answer[],
  hit: Hit,
): { label: string; count: number } | undefined {
  const first = answers[0];
  if (!first || kindOf(definition.layers[0]?.show ?? "", first) !== "time") return undefined;
  const drawn = timeSeries(definition, answers).find((each) => seriesIdOf(each) === hit.seriesId);
  const count = drawn?.values[hit.dataIndex];
  return drawn && typeof count === "number" ? { label: drawn.label, count } : undefined;
}

// The count a number of an answer without breakdowns names, by its column.
export function countedOfNumber(
  definition: Definition,
  answer: Answer | undefined,
  column: string,
): CountedAsked | undefined {
  if (!answer || !listable(answer)) return undefined;
  return { text: definition.layers[0]?.q ?? "", count: column, from: onlyPeriod(answer) };
}

// The count a table's cell names: a period's row of a series, or an answer's
// own row of a count.
export function countedOfRow(
  text: string,
  answer: Answer,
  row: unknown[],
  column: string,
): CountedAsked | undefined {
  if (!listable(answer)) return undefined;
  const columns = answer.columns ?? [];
  const values = Object.fromEntries(
    breakdowns(answer).map((name) => {
      const value = row[columns.findIndex((each) => each.name === name)];
      return [name, value === null || value === undefined ? null : String(value)];
    }),
  );
  const period = answer.query?.every ? row[0] : undefined;
  return {
    text,
    count: column,
    from: typeof period === "string" ? period : undefined,
    value: valued(values),
  };
}

// What a chart hands the list it opens, so the list states its subject at
// once, before its rows are read: the series' name and the count it drew,
// the line a range moved, and the query as members, whose filters it shows.
export type Opened = {
  label?: string;
  count?: number;
  line?: LineMoved;
  query?: Answer["query"];
};

// What a chart hands the list a count or a range opens.
export function openedOf(
  definition: Definition,
  answers: Answer[],
  asked: CountedAsked,
  drawn?: { label: string; count: number },
): Opened {
  const layer = definition.layers.findIndex((each) => each.q === asked.text);
  const line = lineAcross(definition, answers, asked);
  return {
    ...(drawn ?? {}),
    ...(line ? { line } : {}),
    query: answers[layer]?.query,
  };
}
