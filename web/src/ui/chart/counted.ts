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
const LISTED = new Set(["moves", "backlog", "open_findings"]);

// Whether a count of an answer opens as a list: one of the tables listed, and
// over time by a column a list is read by.
function listable(answer: Answer | undefined): boolean {
  const query = answer?.query;
  return !!query && LISTED.has(query.from ?? "") && query.every?.column !== "built_at";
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
// counting moves over time by the day they moved.
function movesLayer(definition: Definition, answers: Answer[]): number {
  return answers.findIndex(
    (answer, i) =>
      answer.query?.from === "moves" &&
      answer.query.every?.column === "moved_at" &&
      overTime(answer) &&
      !!definition.layers[i],
  );
}

// Whether a chart lists the moves of a range dragged across it.
export function rangeListable(definition: Definition, answers: Answer[]): boolean {
  const first = answers[0];
  return (
    !!first &&
    kindOf(definition.layers[0]?.show ?? "", first) === "time" &&
    movesLayer(definition, answers) >= 0
  );
}

// The moves of every period from one day through another, both included, as
// the chart dates them; nothing where no period of the moves falls inside.
export function countedOfRange(
  definition: Definition,
  answers: Answer[],
  from: string,
  through: string,
): CountedAsked | undefined {
  const layer = movesLayer(definition, answers);
  const answer = answers[layer];
  if (!answer || !rangeListable(definition, answers)) return undefined;
  const periods = [...new Set((answer.rows ?? []).map((row) => String(row?.[0] ?? "")))]
    .filter((period) => period >= from && period <= through)
    .sort();
  const start = periods[0];
  const end = periods.at(-1);
  if (start === undefined || end === undefined) return undefined;
  return {
    text: definition.layers[layer]?.q ?? "",
    from: start,
    ...(end !== start ? { through: end } : {}),
  };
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
