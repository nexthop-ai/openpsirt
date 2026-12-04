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

// One count a query asks for, as the tree holds it: a measure's name, or a
// measure with conditions and a name of its own.
type Measure = NonNullable<ChartQuery["measures"]>[number];

// A count's parts, whichever form it is held in.
export function measureOf(measure: Measure): {
  measure: string;
  where: NonNullable<ChartQuery["where"]>;
  as: string;
} {
  if (typeof measure === "string") return { measure, where: [], as: "" };
  return { measure: measure.measure, where: measure.where ?? [], as: measure.as ?? "" };
}

// The name of a count's column: its own name, or its measure's.
export function columnOf(measure: Measure): string {
  const { measure: name, as } = measureOf(measure);
  return as || name;
}

// Conditions joined by AND, each as = for one value and IN for several, or
// NOT IN for the values left out, however many.
function conditions(where: NonNullable<ChartQuery["where"]>): string {
  return where
    .map((condition) => {
      const values = condition.values ?? [];
      if (condition.exclude) return `${condition.field} NOT IN (${values.map(literal).join(", ")})`;
      return values.length === 1
        ? `${condition.field} = ${literal(values[0])}`
        : `${condition.field} IN (${values.map(literal).join(", ")})`;
    })
    .join(" AND ");
}

// A count as SELECT writes it: its aggregate, its own conditions in
// FILTER (WHERE …) and its name.
function counted(measure: Measure, table: string): string {
  const { measure: name, where, as } = measureOf(measure);
  const words = [aggregate(name, table)];
  if (where.length > 0) words.push(`FILTER (WHERE ${conditions(where)})`);
  if (as) words.push(`AS ${as}`);
  return words.join(" ");
}

// The PROJECT clause: the count, its targets, the pace's window and the
// line's name.
function project(asked: NonNullable<ChartQuery["project"]>): string {
  const toward = (asked.toward ?? []).map((target) =>
    target.count !== undefined && target.count !== null
      ? String(target.count)
      : (target.measure ?? ""),
  );
  const words = [`PROJECT ${asked.measure} TOWARD ${toward.join(", ")}`];
  if (asked.pace) {
    const unit = asked.pace.unit.toUpperCase();
    words.push(`PACE LAST ${asked.pace.last} ${unit}${asked.pace.last === 1 ? "" : "S"}`);
  }
  if (asked.as) words.push(`AS ${asked.as}`);
  return words.join(" ");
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
    ...measures.map((measure) => counted(measure, table)),
  ];
  const clauses = [`SELECT ${selected.join(", ")}`, `FROM ${table}`];
  if ((tree.where ?? []).length > 0) clauses.push(`WHERE ${conditions(tree.where ?? [])}`);
  if (tree.every) clauses.push(every(tree.every));
  if (tree.project) clauses.push(project(tree.project));
  if (by.length > 0) clauses.push(`GROUP BY ${by.join(", ")}`);
  if (tree.sort) {
    // A count with a name of its own is ordered by the name; one without, by
    // its aggregate.
    const sorted = measures.find((measure) => columnOf(measure) === tree.sort?.by);
    const key =
      sorted !== undefined && !measureOf(sorted).as ? aggregate(tree.sort.by, table) : tree.sort.by;
    clauses.push(`ORDER BY ${key}${tree.sort.descending ? " DESC" : ""}`);
  }
  if (tree.limit) clauses.push(`LIMIT ${tree.limit}`);
  return clauses.join(" ");
}
