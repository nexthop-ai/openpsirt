// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Answer } from "../../api/chartQuery";
import type { CodeFindingsAsked } from "../../api/codeFindings";
import { codeFindingsAt } from "../../app/routes";
import type { Definition } from "./definition";
import { type Drawn, overTime, seriesOf } from "./draw";

// A chart's answers as one table: over time, a row a period with every
// layer's series joined on it, the marks' words beside them where the display
// asks; otherwise the first answer's own rows. Every heading comes from the
// queries: a count's name made readable, a breakdown's value by its label.

type Cell = { said: string; count?: boolean; to?: string };
type Table = { headings: { said: string; count: boolean }[]; rows: Cell[][] };

// A count as a table shows it: with its separators, and a dash where the
// answer could not say.
export function countWords(value: number | null | undefined): string {
  return value === null || value === undefined ? "—" : value.toLocaleString();
}

// What a period's marks say: each marked series counting anything there.
function markedWords(marked: Drawn[], period: string): string {
  return marked
    .flatMap((each) => {
      const n = each.values[each.periods.indexOf(period)];
      return typeof n === "number" && n > 0 ? [`${each.label}: ${n.toLocaleString()}`] : [];
    })
    .join("; ");
}

// The running total of a series, null drawn as a dash and adding nothing.
function running(values: (number | null)[]): (number | null)[] {
  let sum = 0;
  return values.map((value) => (value === null ? null : (sum += value)));
}

// The words of the analyzer changes an answer notes on a day.
export type ChangeWords = (answer: Answer, period: string) => string[];

// The table a definition's answers make.
export function tableOf(
  definition: Definition,
  answers: Answer[],
  changes: ChangeWords = () => [],
): Table {
  const first = answers[0];
  if (!first) return { headings: [], rows: [] };
  const { display } = definition;
  if (!overTime(first)) return rowsOf(first, !!display.links);
  const all = answers.flatMap((answer, i) => seriesOf(answer, i));
  const marks = new Set(display.marks ?? []);
  const marked = all.filter((each) => marks.has(each.key));
  const periods = [...new Set(all.flatMap((each) => each.periods))].sort();
  const valuesOf = (each: Drawn) =>
    display.series?.[each.key]?.running ? running(each.values) : each.values;
  const headings = [
    { said: first.columns?.[0]?.label || first.columns?.[0]?.name || "", count: false },
    ...all.map((each) => ({
      said: display.series?.[each.key]?.running ? `${each.label}, running total` : each.label,
      count: true,
    })),
    ...(display.marksColumn
      ? [{ said: marked.length > 0 ? "Marks" : "Analyzer changes", count: false }]
      : []),
  ];
  const rows = periods.map((period) => [
    { said: period },
    ...all.map((each) => {
      const at = each.periods.indexOf(period);
      return { said: at < 0 ? "" : countWords(valuesOf(each)[at]), count: true };
    }),
    ...(display.marksColumn
      ? [
          {
            said: [
              markedWords(marked, period),
              ...answers.flatMap((answer) => changes(answer, period)),
            ]
              .filter(Boolean)
              .join("; "),
          },
        ]
      : []),
  ]);
  return { headings, rows };
}

// The list a count of a row counts, where the answer's table has one: a
// release's code findings in the state its count names.
function listOf(answer: Answer, row: unknown[], column: number): string | undefined {
  const query = answer.query;
  if (query?.from !== "code_releases") return undefined;
  const columns = answer.columns ?? [];
  const product = query.where?.find((condition) => condition.field === "product")?.values?.[0];
  const release = row[columns.findIndex((each) => each.name === "release")];
  const measure =
    query.measures?.[columns.slice(0, column).filter((each) => each.kind === "count").length];
  const state =
    typeof measure === "object"
      ? measure.where?.find((condition) => condition.field === "state")?.values?.[0]
      : undefined;
  if (typeof product !== "string" || typeof release !== "string" || typeof state !== "string") {
    return undefined;
  }
  const narrowed = Object.fromEntries(
    (query.where ?? [])
      .filter((condition) => condition.field !== "product")
      .map((condition) => [condition.field, String(condition.values?.[0] ?? "")]),
  );
  return codeFindingsAt(product, {
    ...(narrowed as Omit<CodeFindingsAsked, "method">),
    branch_or_tag: release,
    state: state.replaceAll("_", "-") as CodeFindingsAsked["state"],
  });
}

// An answer without periods as its own rows, each value by its label.
function rowsOf(answer: Answer, links: boolean): Table {
  const columns = answer.columns ?? [];
  return {
    headings: columns.map((column) => ({
      said: column.label || column.name,
      count: column.kind === "count",
    })),
    rows: (answer.rows ?? []).map((row) =>
      columns.map((column, i) => {
        const cell = row?.[i];
        if (column.kind === "count") {
          const to = links ? listOf(answer, row ?? [], i) : undefined;
          return {
            said: countWords(typeof cell === "number" ? cell : null),
            count: true,
            ...(to ? { to } : {}),
          };
        }
        const value = cell === null || cell === undefined ? "" : String(cell);
        return { said: column.labels?.[value] ?? value };
      }),
    ),
  };
}
