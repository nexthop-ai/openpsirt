// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { beforeEach, describe, expect, it } from "vitest";
import { CodeFindingTrend } from "./CodeFindingTrend";
import { charts, marksSaid } from "../../test/charts";
import { answer, mounted, screen, serve, settle } from "../../test/mount";
import { codeReader } from "../../test/reach";
import { monthWindow } from "../../test/queryCatalog";
import { answerTo, sentText } from "../../test/textAnswers";
import type { Answer } from "../../api/chartQuery";

const mount = mounted();

beforeEach(() => window.sessionStorage.clear());

const POINT = (at: string, notFixed: number, opened: number, fixed: number) => ({
  at,
  not_fixed: notFixed,
  opened,
  fixed,
  by_tier: { "memory-safety": opened, input: 0, resource: 0, other: notFixed - opened },
  by_series: { "clang-tidy/default": notFixed - opened, "codeql/default": opened },
  by_method: { sast: notFixed },
});

const ANSWER = {
  points: [POINT("2026-10-23", 3, 0, 0), POINT("2026-10-30", 3, 1, 1)],
  markers: [
    {
      at: "2026-10-29",
      product: "sonic",
      series: "cppcheck/default",
      change: "rules",
      from: "2",
      to: "3",
      builds: 1,
    },
    {
      at: "2026-10-30",
      product: "sonic",
      series: "semgrep/default",
      change: "not-comparable",
      reason: "units-short",
      builds: 2,
    },
  ],
  no_longer_detected: 1,
};

const PICKED = { product: "sonic", branch_or_tag: "master", variant: "broadcom" };

type Trend = {
  points: (typeof ANSWER)["points"];
  markers: object[];
  no_longer_detected: number;
};
// A trend as the server answers the chart query sent of it: not fixed, in
// all or by the split asked, or each period's moves, with the trend's notes.
function answered(asked: string, trend: Trend) {
  const notes = {
    analyzer_changes: trend.markers as NonNullable<Answer["notes"]["analyzer_changes"]>,
    no_longer_detected: trend.no_longer_detected,
  };
  if (asked.includes("FROM code_moves")) {
    return answerTo(
      asked,
      trend.points.map((p) => ({ moved_at: p.at, new_code_findings: p.opened, fixed: p.fixed })),
    );
  }
  const by = / GROUP BY (\w+)/.exec(asked)?.[1];
  const split = (p: Trend["points"][number]) =>
    by === "series" ? p.by_series : by === "method" ? p.by_method : p.by_tier;
  return answerTo(
    asked,
    by
      ? trend.points.flatMap((p) =>
          Object.entries(split(p)).map(([part, n]) => ({ as_of: p.at, [by]: part, count: n })),
        )
      : trend.points.map((p) => ({ as_of: p.at, not_fixed: p.not_fixed })),
    notes,
    {
      tier: {
        "memory-safety": "Memory safety",
        input: "Input",
        resource: "Resource",
        other: "Other",
      },
    },
  );
}

async function drawn(
  readsSecurityTesting: boolean,
  at = "/analytics/code-findings-over-time",
  trend: Trend = ANSWER,
  picked: Record<string, string> = { product: "sonic" },
) {
  const { session, queries } = codeReader(readsSecurityTesting, picked);
  serve((path) =>
    path === "/v1/session/me"
      ? { data: session }
      : path === "/v1/query/catalog"
        ? { data: monthWindow(9) }
        : undefined,
  );
  const sent = answer("POST", (path, init) =>
    path === "/v1/query" ? { data: answered(sentText(init), trend) } : undefined,
  );
  mount.render(screen(<CodeFindingTrend />, at, "*", queries));
  await settle();
  return sent;
}

const text = () => mount.host().textContent ?? "";
// The chart queries sent.
const paths = (sent: Awaited<ReturnType<typeof drawn>>) => sent().map(([, init]) => sentText(init));
// The value a query's condition on a field keeps, or undefined.
const kept = (query: string | undefined, field: string) =>
  new RegExp(`\\b${field} = '([^']*)'`).exec(query ?? "")?.[1];
// The rows of the period by period table.
const periodRows = () =>
  [...mount.host().querySelectorAll('table[aria-label="Period by period"] tbody tr')].map(
    (each) => each.textContent,
  );

describe("code findings over time", () => {
  it("asks for no trend where the reader does not read security testing material in the product", async () => {
    const spy = await drawn(false);
    expect(paths(spy)).toEqual([]);
    expect(text()).toContain("Nothing to list.");
    expect(text()).toContain("You don't read code findings in any product.");
  });

  it("says each analyzer change in the week it fell in", async () => {
    await drawn(true);
    const rows = periodRows();
    expect(rows[1]).toContain("cppcheck/default: rule set changed from 2 rules to 3 rules");
    expect(rows[1]).toContain(
      "semgrep/default: not comparable, analyzed fewer units than expected (2 builds)",
    );
    expect(rows[0]).not.toContain("cppcheck");
    const pace = charts(mount.host()).find((each) => each.label.startsWith("Code findings not"));
    expect(marksSaid(pace)).toEqual([
      "cppcheck/default: rule set changed from 2 rules to 3 rules",
      "semgrep/default: not comparable, analyzed fewer units than expected (2 builds)",
    ]);
  });

  it("heads its table's periods with the label the answer gives them", async () => {
    await drawn(true, "/analytics/code-findings-over-time?step=week");
    const headings = [
      ...mount.host().querySelectorAll('table[aria-label="Period by period"] thead th'),
    ].map((each) => each.textContent);
    expect(headings.slice(0, 4)).toEqual(["As of", "Not fixed", "New code findings", "Fixed"]);
    expect(headings.at(-1)).toBe("Analyzer changes");
  });

  it("asks for months on the catalog's window once monthly is picked, and opens the builder on them", async () => {
    const sent = await drawn(true, "/analytics/code-findings-over-time?step=month");
    const asked = paths(sent);
    expect(asked.slice(0, 2).map((query) => / EVERY .*$/.exec(query)?.[0])).toEqual([
      " EVERY as_of MONTH LAST 9 MONTHS",
      " EVERY moved_at MONTH LAST 9 MONTHS",
    ]);
    const opened = [...mount.host().querySelectorAll<HTMLAnchorElement>("a")]
      .filter((link) => link.textContent === "Open in builder")
      .flatMap((link) => new URL(link.href, "http://here").searchParams.getAll("q"));
    expect(opened.length).toBeGreaterThan(0);
    for (const query of opened) expect(query).toContain("MONTH LAST 9 MONTHS");
  });

  it("names a version a run did not state", async () => {
    await drawn(true, undefined, {
      ...ANSWER,
      markers: [
        {
          at: "2026-10-29",
          product: "sonic",
          series: "clang-tidy/default",
          change: "tool-version",
          to: "19.1",
          builds: 1,
        },
      ],
    });
    expect(periodRows()[1]).toContain("clang-tidy/default: new version from not stated to 19.1");
  });

  it("reads the picker's branch and variant where the address names none", async () => {
    const spy = await drawn(true, undefined, ANSWER, PICKED);
    const query = paths(spy).at(-1);
    expect(kept(query, "branch_or_tag")).toBe("master");
    expect(kept(query, "variant")).toBe("broadcom");
  });

  it("reads an empty branch and variant in the address as every build", async () => {
    const spy = await drawn(
      true,
      "/analytics/code-findings-over-time?branch_or_tag=&variant=",
      ANSWER,
      PICKED,
    );
    const query = paths(spy).at(-1);
    expect(kept(query, "branch_or_tag")).toBeUndefined();
    expect(kept(query, "variant")).toBeUndefined();
    expect(mount.host().textContent).toContain("every branch · every variant");
  });

  it("splits by tier until another split is picked, and the file asks what the screen asked", async () => {
    await drawn(true, "/analytics/code-findings-over-time?series=clang-tidy/default");
    expect(text()).toContain("Memory safety");
    const series = [...mount.host().querySelectorAll("button")].find(
      (each) => each.textContent === "Series",
    );
    act(() => series?.click());
    await settle();
    expect(text()).toContain("codeql/default");
    const csv = [...mount.host().querySelectorAll("a")].find((each) => each.textContent === "CSV");
    const asked = new URL(csv?.getAttribute("href") ?? "", "http://x");
    expect(asked.pathname).toBe("/v1/query.csv");
    const query = asked.searchParams.get("text") ?? "";
    expect(query).toContain("FROM code_findings");
    expect(query).toContain("GROUP BY series");
    expect(kept(query, "series")).toBe("clang-tidy/default");
    expect(kept(query, "product")).toBe("sonic");
    const split = [...mount.host().querySelectorAll<HTMLAnchorElement>("a")]
      .filter((link) => link.textContent === "Open in builder")
      .flatMap((link) => new URL(link.href, "http://here").searchParams.getAll("q"));
    expect(split.some((each) => each.includes("GROUP BY series"))).toBe(true);
  });

  it("opens today's no-longer-detected count on the queue in that state, narrowed alike", async () => {
    await drawn(true, "/analytics/code-findings-over-time?method=sast");
    const link = [...mount.host().querySelectorAll("a")].find(
      (each) => each.textContent === "1 no longer detected",
    );
    const asked = new URL(link?.getAttribute("href") ?? "", "http://x");
    expect(asked.pathname).toBe("/products/sonic/code-findings");
    expect(asked.searchParams.get("state")).toBe("no-longer-detected");
    expect(asked.searchParams.get("method")).toBe("sast");
  });

  it("asks for a build before reading at or under a component", async () => {
    const spy = await drawn(true, "/analytics/code-findings-over-time?beneath=libnl");
    expect(paths(spy)).toEqual([]);
    expect(text()).toContain("This needs one build.");
  });

  it("says nothing of reviewing code by any other means", async () => {
    await drawn(true);
    expect(text()).not.toMatch(/\bAI\b|model|LLM/);
  });
});
