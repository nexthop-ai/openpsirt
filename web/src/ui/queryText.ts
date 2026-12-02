// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { ChartQuery } from "../api/chartQuery";

// A query tree written as the text the server reads, in the order the grammar
// takes its clauses. The server parses it back to the same tree; the pairs in
// queryTexts.json are held to that on both sides.

// The longest text the server reads, anywhere it is sent.
export const TEXT_LIMIT = 4096;

// The table a tree reads, open findings where it names none.
export const OPEN_FINDINGS = "open_findings";

// The aggregate a measure of open findings is written as. A table over time
// has one measure, its rows, written COUNT(*).
// eslint-disable-next-line no-restricted-syntax -- keyed on the query catalog's measure names, which have no generated union
const AGGREGATES: Record<string, string> = {
  findings: "COUNT(*)",
  issues: "COUNT(DISTINCT issue)",
  components: "COUNT(DISTINCT component)",
  issues_at_components: "COUNT(DISTINCT product, issue, component)",
};

// The aggregate a measure is written as on the table read.
function aggregate(measure: string, table: string): string {
  if (table !== OPEN_FINDINGS) return "COUNT(*)";
  return AGGREGATES[measure] ?? measure;
}

// A value as a literal: a boolean as TRUE or FALSE, anything else as a string,
// a quote inside it doubled.
function literal(value: unknown): string {
  if (value === true) return "TRUE";
  if (value === false) return "FALSE";
  return `'${String(value).replaceAll("'", "''")}'`;
}

// The EVERY clause: the column and unit, then where the periods start.
function every(asked: NonNullable<ChartQuery["every"]>): string {
  const unit = asked.unit.toUpperCase();
  const words = [`EVERY ${asked.column} ${unit}`];
  if (asked.since) words.push(`SINCE DATE ${literal(asked.since)}`);
  else if (asked.last) words.push(`LAST ${asked.last} ${unit}${asked.last === 1 ? "" : "S"}`);
  return words.join(" ");
}

// The text a tree is written as.
export function queryText(tree: ChartQuery): string {
  const table = tree.from || OPEN_FINDINGS;
  const by = tree.by ?? [];
  const measures = tree.measures ?? [];
  const selected = [
    ...(tree.every ? [tree.every.column] : []),
    ...by,
    ...measures.map((measure) => aggregate(measure, table)),
  ];
  const clauses = [`SELECT ${selected.join(", ")}`, `FROM ${table}`];
  const where = (tree.where ?? []).map((condition) => {
    const values = condition.values ?? [];
    return values.length === 1
      ? `${condition.field} = ${literal(values[0])}`
      : `${condition.field} IN (${values.map(literal).join(", ")})`;
  });
  if (where.length > 0) clauses.push(`WHERE ${where.join(" AND ")}`);
  if (tree.every) clauses.push(every(tree.every));
  if (by.length > 0) clauses.push(`GROUP BY ${by.join(", ")}`);
  if (tree.sort) {
    const key = measures.includes(tree.sort.by) ? aggregate(tree.sort.by, table) : tree.sort.by;
    clauses.push(`ORDER BY ${key}${tree.sort.descending ? " DESC" : ""}`);
  }
  if (tree.limit) clauses.push(`LIMIT ${tree.limit}`);
  return clauses.join(" ");
}
