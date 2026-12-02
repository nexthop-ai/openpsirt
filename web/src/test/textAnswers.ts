// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Answer } from "../api/chartQuery";

// A server's answer to a chart query sent as text, for a screen's tests: the
// columns its SELECT names, and rows a test gives by column name.

type Column = NonNullable<Answer["columns"]>[number];

// The items of a SELECT list, split at its top-level commas.
function items(list: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let quoted = false;
  let at = 0;
  for (let i = 0; i < list.length; i++) {
    const c = list[i];
    if (c === "'") quoted = !quoted;
    if (quoted) continue;
    if (c === "(") depth++;
    if (c === ")") depth--;
    if (c === "," && depth === 0) {
      out.push(list.slice(at, i).trim());
      at = i + 1;
    }
  }
  out.push(list.slice(at).trim());
  return out;
}

const readable = (name: string) => name.replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase());

// The table a text reads.
export function tableOf(text: string): string {
  return / FROM (\w+)/.exec(text)?.[1] ?? "open_findings";
}

// The columns a text's answer holds, in its SELECT's order.
export function columnsOf(text: string): Column[] {
  const list = text.slice("SELECT ".length, text.indexOf(" FROM "));
  const every = / EVERY (\w+)/.exec(text)?.[1];
  return items(list).map((item) => {
    const as = / AS (\w+)$/.exec(item)?.[1];
    if (item.startsWith("COUNT(")) {
      const name = as ?? "count";
      return { name, kind: "count", label: readable(name) };
    }
    return { name: item, kind: item === every ? "date" : "text", label: readable(item) };
  });
}

// The answer to a text: its columns, a row each of those given, read by
// column name, and the query it states.
export function answerTo(
  text: string,
  rows: Record<string, unknown>[],
  notes: Answer["notes"] = {},
  labels: Record<string, Record<string, string>> = {},
): Answer {
  const columns = columnsOf(text).map((column) =>
    labels[column.name] ? { ...column, labels: labels[column.name] } : column,
  );
  const every = / EVERY (\w+) (DAY|WEEK|MONTH)/.exec(text);
  return {
    columns,
    rows: rows.map((row) =>
      columns.map((column) => row[column.name] ?? (column.kind === "count" ? 0 : "")),
    ),
    truncated: false,
    query: {
      from: tableOf(text),
      measures: measuresOf(text),
      where: [...text.slice(text.indexOf(" FROM ")).matchAll(/(\w+) = '([^']*)'/g)].map(
        ([, field, value]) => ({ field: field ?? "", values: [value ?? ""] }),
      ),
      ...(every ? { every: { column: every[1] ?? "", unit: (every[2] ?? "").toLowerCase() } } : {}),
    },
    notes,
  };
}

// Each count a query's text selects, a filtered count with its condition.
function measuresOf(text: string): NonNullable<Answer["query"]>["measures"] {
  const selected = text.slice(0, text.indexOf(" FROM "));
  return [
    ...selected.matchAll(
      /COUNT\([^)]*\)(?: FILTER \(WHERE (\w+) = '([^']*)'[^)]*\))?(?: AS (\w+))?/g,
    ),
  ].map(([, field, value, as]) => ({
    measure: "count",
    ...(field ? { where: [{ field, values: [value ?? ""] }] } : {}),
    ...(as ? { as } : {}),
  }));
}

// The text a request sent.
export function sentText(init: unknown): string {
  return (init as { body?: { text?: string } }).body?.text ?? "";
}
