// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { matchPath } from "react-router-dom";
import type { Counted, CountedAsked } from "../../api/chartQuery";
import { ROUTES } from "../../app/routes";
import type { Opened } from "../../ui/chart/counted";
import { GROUPS } from "./catalog";

// The words the list behind a count states its subject in: a sentence for a
// heading, the filters it was counted under, and the screen it came from.

// A value as the screen says it: an underscore a space.
export function said(value: string | undefined): string {
  return (value ?? "").replaceAll("_", " ");
}

// The moves taking an issue at a component off a count.
export const OUT = new Set(["fixed", "dismissed", "left_not_done", "left"]);

// A count's name in a sentence: a series' label lowered where only its first
// letter is a capital, so "New" reads "new" and "CVSS" stays.
function lowered(label: string): string {
  return /^[A-Z][^A-Z]*$/.test(label) ? label.toLowerCase() : label;
}

// A signed number, a minus sign for a fall.
function signed(n: number): string {
  return n > 0 ? `+${n.toLocaleString()}` : n < 0 ? `−${(-n).toLocaleString()}` : "0";
}

// What a change moved its line by: its moves in less its moves out.
function netOf(counted: Counted | undefined): number | undefined {
  if (!counted?.moved) return undefined;
  return counted.moved.reduce((sum, m) => sum + (m.out ? -m.count : m.count), 0);
}

// The sentence a list is headed by, from what the chart handed it and, once
// read, the list itself. A line's move is claimed only while the list's own
// moves agree with it.
export function headingOf(
  asked: CountedAsked,
  opened: Opened | undefined,
  counted: Counted | undefined,
): string {
  const values = (asked.value ?? []).map((each) => {
    const [field = "", ...rest] = each.split(":");
    return `${said(field)}: ${rest.join(":")}`;
  });
  const at = (sentence: string) => [sentence, ...values].join(" · ");
  if (asked.change) {
    const net = netOf(counted);
    const line = opened?.line;
    if (line && (net === undefined || net === line.is - line.was)) {
      const moved = line.is < line.was ? "fell" : line.is > line.was ? "rose" : "held";
      return at(
        `${line.label} ${moved} from ${line.was.toLocaleString()} on ${line.since} to ` +
          `${line.is.toLocaleString()} on ${line.to} (${signed(line.is - line.was)})`,
      );
    }
    const between = counted?.between ?? [asked.from, asked.through];
    if (counted?.table === "backlog") {
      const joined = counted.moved?.find((m) => !m.out)?.count ?? 0;
      const left = counted.moved?.find((m) => m.out)?.count ?? 0;
      return at(
        `${joined.toLocaleString()} joined, ${left.toLocaleString()} left between ${between[0]} and ${between[1]}`,
      );
    }
    if (counted && net !== undefined) {
      const moves = counted.count === 1 ? "move" : "moves";
      return at(
        `${counted.count.toLocaleString()} ${moves} from ${asked.from} through ${asked.through}, ${signed(net)} net`,
      );
    }
    return at(`Changes from ${asked.from} through ${asked.through}`);
  }
  const count = opened?.count ?? counted?.count;
  const label = lowered(opened?.label ?? said(asked.count || "counted"));
  const when = asked.through
    ? ` from ${asked.from} through ${asked.through}`
    : asked.from
      ? ` on ${asked.from}`
      : "";
  return at(count === undefined ? `${label}${when}` : `${count.toLocaleString()} ${label}${when}`);
}

type Condition = NonNullable<NonNullable<Opened["query"]>["where"]>[number];

// The conditions of a query's count of its own, as COUNT(*) FILTER (WHERE …)
// writes them: the count named, or the first.
function countConditions(query: Opened["query"], count: string | undefined): Condition[] {
  const named = ((query?.measures ?? []) as unknown[]).map((each) => {
    if (typeof each === "string") return { name: each, where: [] as Condition[] };
    const counted = (each ?? {}) as { measure?: string; as?: string; where?: Condition[] };
    return { name: counted.as || counted.measure || "", where: counted.where ?? [] };
  });
  return ((count ? named.find((each) => each.name === count) : named[0])?.where ?? []).slice();
}

// The filters a count was read under, each in a few words: the query's, then
// the count's own, with what a query filtering nothing reads, every product
// and every severity. A change of moves lists every move, whatever its count
// keeps, so it says the query's alone.
export function filtersOf(
  query: Opened["query"],
  table: string | undefined,
  asked: Pick<CountedAsked, "count" | "change">,
): string[] {
  const read = table ?? query?.from ?? "";
  const own = asked.change && read !== "backlog" ? [] : countConditions(query, asked.count);
  const where = [...(query?.where ?? []), ...own];
  const out: string[] = [];
  if (!where.some((each) => each.field === "product")) out.push("Every product");
  const code = read.startsWith("code_");
  if (!code && !where.some((each) => each.field === "severity")) out.push("all severities");
  for (const each of where) {
    const values = (each.values ?? []).map((value) => said(String(value)));
    if (each.field === "dismissed" || each.field === "fix_released") {
      const yes = values[0] === "true";
      const word = each.field === "dismissed" ? "dismissed" : "fix released";
      out.push(yes !== !!each.exclude ? word : `not ${word}`);
      continue;
    }
    const field =
      each.field === "product" || each.field === "severity" ? "" : `${said(each.field)} `;
    out.push(each.exclude ? `excluding ${values.join(", ")}` : `${field}${values.join(", ")}`);
  }
  return [...new Set(out)];
}

// The screen a list links back to, by its name, and nothing for an address
// outside this application.
export function backTo(path: string | null): { to: string; name: string } | undefined {
  // The address parser drops a control character and reads a backslash as a
  // slash, so "/\t/x" and "/\\x" are another host; the origin is compared
  // as well, so a form not listed here is refused too.
  // eslint-disable-next-line no-control-regex -- control characters are what this refuses
  if (!path || !path.startsWith("/") || /[\u0000-\u001f\u007f\\]/.test(path)) return undefined;
  if (new URL(path, window.location.origin).origin !== window.location.origin) return undefined;
  const pathname = path.split("?")[0] ?? "";
  if (matchPath(ROUTES.chartBuilder, pathname)) return { to: path, name: "Chart builder" };
  if (matchPath(ROUTES.home, pathname)) return { to: path, name: "Home" };
  const report = matchPath(ROUTES.analyticsReport, pathname)?.params.report;
  // A report the catalog owns is named by its slug; an entry with none is
  // another screen, never this one.
  const named =
    report === undefined
      ? undefined
      : GROUPS.flatMap((group) => group.reports).find((each) => each.slug === report);
  return { to: path, name: named?.name ?? "Back" };
}
