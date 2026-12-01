// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// The one shape a chart draws from: a table whose breakdown columns come
// before its measure columns, a row per combination of breakdown values, and
// notes for what belongs to the answer as a whole rather than to a row, such
// as the day a projection reaches its target or the packages a filter matched.
//
// Written as the answer an API would return, so a screen drawing it does not
// care whether a query or an adapter over another endpoint produced it.

// What a column holds: a day as YYYY-MM-DD, a word, or a count.
type ColumnType = "date" | "text" | "count";

// A breakdown says which row a value belongs to; a measure is the value.
type Column = { name: string; role: "breakdown" | "measure"; type: ColumnType };

type Value = string | number | null;

export type Result<Notes extends object = Record<string, unknown>> = {
  columns: Column[];
  rows: Value[][];
  notes: Notes;
};

// The values of one column, top to bottom, or nothing where the result has no
// column of that name.
export function values(result: Result<object>, name: string): Value[] {
  const at = result.columns.findIndex((column) => column.name === name);
  return at < 0 ? [] : result.rows.map((row) => row[at] ?? null);
}

// One column's values as counts, a missing value read as zero.
export function counts(result: Result<object>, name: string): number[] {
  return values(result, name).map((value) => (typeof value === "number" ? value : 0));
}

// A result from its breakdown columns, its measure columns, its rows and its
// notes. The columns are laid out breakdowns first, so no result is built in
// another order.
export function result<Notes extends object>(
  breakdowns: Omit<Column, "role">[],
  measures: Omit<Column, "role">[],
  rows: Value[][],
  notes: Notes,
): Result<Notes> {
  return {
    columns: [
      ...breakdowns.map((column) => ({ ...column, role: "breakdown" as const })),
      ...measures.map((column) => ({ ...column, role: "measure" as const })),
    ],
    rows,
    notes,
  };
}
