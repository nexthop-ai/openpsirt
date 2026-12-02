// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Home, figuresShown } from "./Home";
import type { Who } from "../app/session";
import { charts, marksSaid } from "../test/charts";
import { answer, location, mounted, screen, serve, settle } from "../test/mount";
import { on } from "../ui/when";
import { BAND_WORDS, BANDS } from "../ui/severities";
import { reaching, readingDependencies } from "../test/reach";
import { CATALOG, monthWindow } from "../test/queryCatalog";
import { answerTo, filledAnswer, sentText, tableOf } from "../test/textAnswers";
import { linkedDefinition } from "../ui/chart/definition";
import { optionOf } from "../ui/chart/draw";
import { api } from "../api/client";

const mount = mounted();

// Every read answered as an empty list, and the query catalog as itself.
const serveEmpty = () =>
  serve((path) =>
    path === "/v1/query/catalog" ? { data: CATALOG } : { data: { items: [], total: 0 } },
  );

// A product picked in one test is the tab's remembered scope in the next.
beforeEach(() => window.sessionStorage.clear());

const person = (reach: Who["reach"]) =>
  ({
    identity: "ana",
    name: "Ana",
    admin: false,
    kind: "person",
    reach,
    outcomes: [],
  }) as unknown as Who;

const both = (product: string) =>
  reaching(product, {
    may_see: true,
    reads_public: true,
    reads_private: true,
    reads_security_testing: true,
  });
const codeOnly = (product: string) =>
  reaching(product, { may_see: true, reads_security_testing: true });

// A twelve-week trend's answer to a code finding chart query, its last week
// opening and fixing the counts given, with a marker on a product's series
// where one is named.
function codeAnswered(
  asked: string,
  notFixed: number,
  marker?: { product: string; series: string },
  opened = 3,
  fixed = 1,
) {
  const weeks = Array.from({ length: 12 }, (_, i) => `2026-08-${String(i + 10).padStart(2, "0")}`);
  const notes = {
    analyzer_changes: marker
      ? [{ at: "2026-08-20", ...marker, change: "tool-version" as const, builds: 1 }]
      : [],
    no_longer_detected: 0,
  };
  return answerTo(
    asked,
    weeks.flatMap((at, i) => [
      {
        as_of: at,
        moved_at: at,
        built_at: at,
        tier: "memory-safety",
        count: notFixed,
        not_fixed: notFixed,
        new_code_findings: i === 11 ? opened : 0,
        fixed: i === 11 ? fixed : 0,
      },
    ]),
    asked.includes("FROM code_moves") ? {} : notes,
  );
}

// The product a code finding chart query names, or none across products.
const productOf = (asked: string) =>
  / WHERE .*?product = '([^']*)'/.exec(asked.slice(asked.indexOf(" FROM ")))?.[1];

// The home page drawn for a reader at an address, the server answering the
// security testing reads with figures and everything else with nothing. A
// product's read answers one product's figures; a read across products
// answers two products' together, each marker and series naming its product.
// A chart query is recorded as its table and its product, or "across".
async function home(
  who: Who,
  at = "/",
  quiet = true,
  aside?: (path: string, product: string) => { status?: number; data?: unknown } | undefined,
) {
  const asked: string[] = [];
  serve((path, init) => {
    asked.push(path);
    const product = (init as { params?: { path?: { product?: string } } } | undefined)?.params?.path
      ?.product;
    const said = aside?.(path, product ?? "");
    if (said) return said;
    const coverage = (named: string) => ({
      data: {
        quiet: quiet ? 1 : 0,
        items: [
          {
            product: named,
            series: "clang-tidy",
            branch_or_tag: "main",
            variant: "arm",
            quiet,
            last_arrived: "2026-10-20T00:00:00Z",
          },
        ],
      },
    });
    switch (path) {
      case "/v1/products/{product}/code-findings":
        return {
          data: { items: [], total: 4, states: { open: 6, "no-longer-detected": 2 }, waiting: 2 },
        };
      case "/v1/code-finding-counts":
        return { data: { total: 8, states: { open: 12, "no-longer-detected": 4 }, waiting: 4 } };
      case "/v1/products/{product}/code-finding-time-to-judge":
      case "/v1/code-finding-time-to-judge":
        return { data: { waiting: [], no_longer_detected: 2, oldest: "2026-10-01" } };
      case "/v1/products/{product}/analysis-coverage":
        return coverage(product ?? "");
      case "/v1/analysis-coverage":
        return coverage("sonic");
      case "/v1/query/catalog":
        return { data: CATALOG };
    }
    return { data: { items: [], total: 0 } };
  });
  answer("POST", (path, init) => {
    if (path !== "/v1/query") return undefined;
    const query = sentText(init);
    const product = productOf(query);
    asked.push(`${tableOf(query)} ${product ?? "across"}`);
    const said = aside?.(path, product ?? "");
    if (said) return said;
    return {
      data: product
        ? codeAnswered(
            query,
            5,
            product === "sonic" ? { product: "sonic", series: "clang" } : undefined,
          )
        : codeAnswered(query, 10, { product: "sonic", series: "clang" }, 6, 2),
    };
  });
  mount.render(screen(<Home who={who} />, at));
  await settle();
  return asked;
}

const tabs = () =>
  [...mount.host().querySelectorAll('[role="tab"]')].map((each) => [
    each.textContent,
    each.getAttribute("aria-selected"),
    each.getAttribute("href"),
  ]);
const tile = (label: string) =>
  [...mount.host().querySelectorAll("button.kpi")].find((each) =>
    each.querySelector(".l")?.textContent?.trim().startsWith(label),
  );

describe("which figures home draws", () => {
  it("offers both families as tabs to a reader of both, Dependencies first", () => {
    expect(figuresShown(person([both("sonic")]), null)).toEqual({
      figures: "dependencies",
      strip: true,
    });
  });

  it("opens the tab the address names", () => {
    expect(figuresShown(person([both("sonic")]), "security-testing")).toEqual({
      figures: "security-testing",
      strip: true,
    });
  });

  it("offers the tabs to a reader of each family in a different product", () => {
    expect(figuresShown(person([readingDependencies("edge"), codeOnly("sonic")]), null)).toEqual({
      figures: "dependencies",
      strip: true,
    });
  });

  it("draws a reader of dependency findings alone their figures with no strip, whatever the address", () => {
    expect(figuresShown(person([readingDependencies("sonic")]), "security-testing")).toEqual({
      figures: "dependencies",
      strip: false,
    });
  });

  it("draws a reader of code findings alone theirs with no strip", () => {
    expect(figuresShown(person([codeOnly("sonic")]), null)).toEqual({
      figures: "security-testing",
      strip: false,
    });
  });

  it("draws no figures for a reader of neither", () => {
    expect(figuresShown(person([reaching("sonic")]), null)).toEqual({
      figures: undefined,
      strip: false,
    });
  });
});

describe("the home tab strip", () => {
  it("is drawn for a reader of both, with the tab in the address", async () => {
    await home(person([both("sonic")]));
    expect(tabs()).toEqual([
      ["Dependencies", "true", "/"],
      ["Security testing", "false", "/?figures=security-testing"],
    ]);
    expect(tile("Open issues")).toBeDefined();
    expect(tile("Waiting for a judgment")).toBeUndefined();
  });

  it("opens Security testing where the address names it", async () => {
    await home(person([both("sonic")]), "/?figures=security-testing");
    expect(tabs().map(([label, selected]) => [label, selected])).toEqual([
      ["Dependencies", "false"],
      ["Security testing", "true"],
    ]);
    expect(tile("Waiting for a judgment")).toBeDefined();
    expect(tile("Open issues")).toBeUndefined();
  });

  it("is not drawn for a reader of code findings alone, who sees their figures", async () => {
    await home(person([codeOnly("sonic")]));
    expect(tabs()).toEqual([]);
    expect(tile("Waiting for a judgment")).toBeDefined();
  });

  it("is not drawn for a reader of dependency findings alone, who sees theirs", async () => {
    const asked = await home(person([readingDependencies("sonic")]), "/?figures=security-testing");
    expect(tabs()).toEqual([]);
    expect(tile("Open issues")).toBeDefined();
    expect(asked).not.toContain("code_findings sonic");
  });

  it("keeps the work above the strip for every reader", async () => {
    await home(person([both("sonic")]));
    const host = mount.host();
    const strip = host.querySelector('[role="tablist"]');
    const pending = [...host.querySelectorAll("button.kpi")].find((each) =>
      each.textContent?.includes("Pending your approval"),
    );
    expect(strip && pending).toBeTruthy();
    expect(
      pending && strip && pending.compareDocumentPosition(strip) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });
});

const shown = (label: string) => tile(label)?.querySelector(".n")?.textContent;

async function press(label: string) {
  await act(async () => (tile(label) as HTMLButtonElement | undefined)?.click());
}

describe("the Security testing figures", () => {
  it("count every figure from one read across the products the head names", async () => {
    const asked = await home(person([codeOnly("sonic"), codeOnly("edge")]));
    expect(mount.host().textContent).toContain("Open · 2 products");
    expect(shown("Open")).toBe("12");
    expect(shown("Waiting for a judgment")).toBe("8");
    expect(tile("Waiting for a judgment")?.textContent).toContain("oldest");
    expect(shown("Today")).toBe("+6 −2");
    expect(shown("No longer detected")).toBe("4");
    expect(tile("Analyzers gone quiet")?.textContent).toContain("sonic clang-tidy on main · arm");
    // The trend and its split by tier are a query each.
    expect(asked.filter((path) => path === "code_findings across")).toHaveLength(2);
    for (const across of [
      "/v1/code-finding-counts",
      "code_moves across",
      "/v1/code-finding-time-to-judge",
      "/v1/analysis-coverage",
    ]) {
      expect(asked.filter((path) => path === across)).toHaveLength(1);
    }
    expect(asked.filter((path) => path.startsWith("/v1/products/{product}/"))).toEqual([]);
    expect(asked).not.toContain("/v1/code-findings");
  });

  it("ask months on the catalog's window once monthly is picked, naming this month", async () => {
    const asked: string[] = [];
    await home(person([codeOnly("sonic"), codeOnly("edge")]), "/", true, (path) =>
      path === "/v1/query/catalog" ? { data: monthWindow(9) } : undefined,
    );
    const monthly = [...mount.host().querySelectorAll("button")].find(
      (each) => each.textContent === "Monthly",
    );
    await act(async () => monthly?.click());
    await settle();
    for (const [path, init] of vi.mocked(api.POST).mock.calls as unknown as [string, unknown][])
      if (path === "/v1/query") asked.push(sentText(init));
    expect(asked.filter((each) => each.includes("FROM code_moves")).at(-1)).toContain(
      "EVERY moved_at MONTH LAST 9 MONTHS",
    );
    expect(shown("This month")).toBe("+6 −2");
    const opened = [...mount.host().querySelectorAll<HTMLAnchorElement>("a")]
      .filter((link) => link.textContent === "Open in builder")
      .flatMap((link) => new URL(link.href, "http://here").searchParams.getAll("q"));
    expect(opened.length).toBeGreaterThan(0);
    for (const text of opened) expect(text).toContain("MONTH LAST 9 MONTHS");
  });

  it("name each analyzer change's product on the line over several products", async () => {
    await home(person([codeOnly("sonic"), codeOnly("edge")]), "/?figures=security-testing");
    const said = charts(mount.host()).flatMap(marksSaid);
    expect(said.some((each) => each.startsWith("sonic clang: new version"))).toBe(true);
  });

  it("name no product on an analyzer change where one is picked", async () => {
    await home(person([codeOnly("sonic")]), "/products/sonic");
    const said = charts(mount.host()).flatMap(marksSaid);
    expect(said.some((each) => each.startsWith("clang: new version"))).toBe(true);
  });

  it("open the queue each counts, narrowed to the product picked", async () => {
    for (const [label, wanted] of [
      ["Open", "/products/sonic/code-findings?state=open"],
      ["Waiting for a judgment", "/products/sonic/code-findings"],
      ["No longer detected", "/products/sonic/code-findings?state=no-longer-detected"],
    ] as const) {
      await home(person([codeOnly("sonic")]), "/products/sonic");
      expect(tile("Open")?.textContent).toContain("Open · sonic");
      await press(label);
      expect(location()).toBe(wanted);
    }
  });

  it("name no product on a quiet series where one is picked", async () => {
    await home(person([codeOnly("sonic")]), "/products/sonic");
    expect(tile("Analyzers gone quiet")?.textContent).toContain("clang-tidy on main · arm");
    expect(tile("Analyzers gone quiet")?.textContent).not.toContain("sonic clang-tidy");
  });

  it("say so in one line where the reader reads code findings in another product", async () => {
    const asked = await home(
      person([both("edge"), readingDependencies("sonic")]),
      "/products/sonic?figures=security-testing",
    );
    expect(mount.host().textContent).toContain("You don't read code findings in sonic.");
    expect(tile("Waiting for a judgment")).toBeUndefined();
    expect(asked).not.toContain("code_findings sonic");
  });

  it("say so in one line where the server refuses a product the session does not list", async () => {
    await home(person([codeOnly("sonic")]), "/products/retired", true, (path) =>
      path.startsWith("/v1/products/{product}/") ? { status: 403 } : undefined,
    );
    const text = mount.host().textContent ?? "";
    expect(text).toContain("You don't read code findings in retired.");
    expect(tile("Waiting for a judgment")).toBeUndefined();
    expect(text).not.toContain("The analyzer runs could not be read.");
    expect(text).not.toContain("Last analyzer run received");
  });

  it("say no analyzer has run where no series has and nothing is queued, rather than drawing zeros", async () => {
    answer("POST", (_path, init) => ({
      data: codeAnswered(sentText(init), 0),
    }));
    serve((path) =>
      path === "/v1/analysis-coverage"
        ? { data: { quiet: 0, items: [] } }
        : { data: { items: [], total: 0, states: {}, points: [], markers: [] } },
    );
    mount.render(screen(<Home who={person([codeOnly("sonic")])} />, "/"));
    await settle();
    expect(mount.host().textContent).toContain("No analyzer has run here.");
    expect(tile("Open")).toBeUndefined();
  });

  it("count the queue where no series is listed and code findings are still open", async () => {
    await home(person([codeOnly("sonic")]), "/", true, (path) =>
      path === "/v1/analysis-coverage" ? { data: { quiet: 0, items: [] } } : undefined,
    );
    expect(mount.host().textContent).not.toContain("No analyzer has run here.");
    expect(shown("Open")).toBe("12");
  });

  it("draw no oldest wait where the time to judge across products fails", async () => {
    await home(person([codeOnly("sonic"), codeOnly("edge")]), "/", true, (path) =>
      path === "/v1/code-finding-time-to-judge" ? { status: 500 } : undefined,
    );
    const said = tile("Waiting for a judgment")?.querySelector(".d");
    expect(said?.textContent).not.toContain("oldest");
    expect(said?.querySelector(".count-failed")).not.toBeNull();
  });

  it("name the last analyzer run in the status panel", async () => {
    await home(person([codeOnly("sonic")]), "/", false);
    const line = [...mount.host().querySelectorAll("li")].find((each) =>
      each.textContent?.includes("Last analyzer run received"),
    );
    expect(line?.querySelector(".when")?.textContent).toBe(on("2026-10-20T00:00:00Z"));
    expect(shown("Analyzers gone quiet")).toBe("0");
  });
});

describe("the Dependencies trend", () => {
  // The name each move's count is given in the trend's moves query.
  const MOVE_NAMES: Record<string, string> = {
    new: "new",
    returned: "returned",
    fixed: "corrected",
    baseline: "first_scan",
    returned_after_gap: "returned_after_a_gap",
  };
  // The chart queries the screen sent, each answered from rows by what it
  // reads: the backlog by period and band, the moves by period and move, open
  // findings by release and band, the most recent release first. The lookup
  // of which releases to draw is a query tree; every chart's query is text.
  const queried = (
    rows: { backlog?: unknown[][]; moves?: unknown[][]; releases?: unknown[][] },
    labels: Record<string, string> = {},
  ) =>
    answer("POST", (path, init) => {
      if (path !== "/v1/query") return undefined;
      const text = sentText(init);
      if (!text) {
        const columns = ["release", "severity", "issues_at_components"].map((name) => ({
          name,
          kind: "count",
        }));
        return { data: { columns, rows: rows.releases ?? [], truncated: false, notes: {} } };
      }
      const from = tableOf(text);
      const grouped = (held: unknown[][], key: (row: unknown[]) => string) => {
        const out = new Map<string, Record<string, unknown>>();
        for (const row of held) {
          const at = key(row);
          out.set(at, { ...(out.get(at) ?? {}) });
        }
        return out;
      };
      if (from === "moves") {
        const out = grouped(rows.moves ?? [], (row) => String(row[0]));
        for (const [at, move, n] of rows.moves ?? []) {
          const day = out.get(String(at)) ?? {};
          const name = MOVE_NAMES[String(move)] ?? String(move);
          Object.assign(day, { moved_at: at, built_at: at, [name]: n });
        }
        return { data: answerTo(text, [...out.values()]) };
      }
      if (from === "backlog") {
        if (text.includes("LAST 1 DAY")) return { data: answerTo(text, []) };
        if (text.includes("GROUP BY severity")) {
          return {
            data: answerTo(
              text,
              (rows.backlog ?? []).map(([at, severity, n]) => ({
                as_of: at,
                built_at: at,
                severity,
                count: n,
              })),
            ),
          };
        }
        const out = grouped(rows.backlog ?? [], (row) => String(row[0]));
        for (const [at, severity, n] of rows.backlog ?? []) {
          const day = out.get(String(at)) ?? {};
          Object.assign(day, {
            as_of: at,
            built_at: at,
            open_issues: Number(day.open_issues ?? 0) + Number(n),
            [String(severity)]: Number(day[String(severity)] ?? 0) + Number(n),
          });
        }
        return { data: answerTo(text, [...out.values()]) };
      }
      const releases = [...(rows.releases ?? [])].reverse();
      // The chart's text counts each release whole and by band.
      const answered = [...grouped(releases, (row) => String(row[0])).keys()].map((release) => {
        const held = releases.filter((row) => row[0] === release);
        return {
          release,
          open_issues: held.reduce((sum, row) => sum + Number(row[2]), 0),
          ...Object.fromEntries(held.map(([, band, n]) => [String(band), Number(n)])),
        };
      });
      return { data: answerTo(text, answered, {}, { release: labels }) };
    });
  // The trends asked: each backlog query's period, the ring's day left out.
  const trendsAsked = (sent: () => [string, unknown][]) =>
    sent()
      .map(([, init]) => sentText(init))
      .filter((text) => text.includes("FROM backlog") && !text.includes("LAST 1 DAY"))
      .filter((text) => !text.includes("GROUP BY"))
      .map((text) => / EVERY (.*)$/.exec(text)?.[1]);

  it("asks twelve weeks by build date, thirty days by scan date and twelve weeks once switched", async () => {
    serveEmpty();
    const sent = queried({});
    mount.render(screen(<Home who={person([readingDependencies("sonic")])} />, "/"));
    await settle();
    expect(trendsAsked(sent)[0]).toBe("built_at WEEK LAST 12 WEEKS");
    const scanned = [...mount.host().querySelectorAll("button")].find(
      (each) => each.textContent === "Scan date",
    );
    await act(async () => scanned?.click());
    await settle();
    expect(trendsAsked(sent).at(-1)).toBe("as_of DAY LAST 30 DAYS");
    const weekly = [...mount.host().querySelectorAll("button")].find(
      (each) => each.textContent === "Weekly",
    );
    await act(async () => weekly?.click());
    await settle();
    expect(trendsAsked(sent).at(-1)).toBe("as_of WEEK LAST 12 WEEKS");
  });

  it("asks months on the catalog's window by scan date once monthly is picked, and opens the builder on them", async () => {
    serve((path) =>
      path === "/v1/query/catalog" ? { data: monthWindow(9) } : { data: { items: [], total: 0 } },
    );
    const sent = queried({ backlog: [["2026-01-31", "critical", 3]] });
    mount.render(screen(<Home who={person([readingDependencies("sonic")])} />, "/"));
    await settle();
    for (const label of ["Scan date", "Monthly"]) {
      const button = [...mount.host().querySelectorAll("button")].find(
        (each) => each.textContent === label,
      );
      await act(async () => button?.click());
      await settle();
    }
    expect(trendsAsked(sent).at(-1)).toBe("as_of MONTH LAST 9 MONTHS");
    expect(mount.host().textContent).toContain("9 months");
    const opened = [...mount.host().querySelectorAll<HTMLAnchorElement>("a")]
      .filter((link) => link.textContent === "Open in builder")
      .map((link) => new URL(link.href, "http://here").searchParams.getAll("q"))
      .find((texts) => texts.some((text) => text.includes("FROM backlog")));
    expect(opened?.length).toBeGreaterThan(0);
    for (const text of opened ?? []) expect(text).toContain("MONTH LAST 9 MONTHS");
  });

  it("plots severity release over release at a product with releases, whatever the axis", async () => {
    serveEmpty();
    // The most recent release first, as the query sorts it.
    const sent = queried({
      releases: [
        ["v2", "critical", 2],
        ["v2", "low", 3],
        ["v1", "critical", 4],
        ["v1", "low", 5],
      ],
    });
    mount.render(screen(<Home who={person([readingDependencies("sonic")])} />, "/products/sonic"));
    await settle();
    const text = mount.host().textContent ?? "";
    expect(text).toContain("Open, by severity · release over release");
    expect(text).toContain("v1v2");
    expect(text).toContain("Critical 4 → 2");
    expect(text).not.toContain("The trend could not be read.");
    const releases = sent()
      .map(([, init]) => (init as { body: { by?: string[]; sort?: object } }).body)
      .find((query) => query.by?.includes("release"));
    expect(releases?.sort).toEqual({ by: "release", descending: true });
    // The builder opens on the releases the chart draws, by name, so a
    // product with many tags is not refused there and each release is whole.
    const opened = [...mount.host().querySelectorAll<HTMLAnchorElement>("a")]
      .filter((link) => link.textContent === "Open in builder")
      .map((link) => new URL(link.href, "http://here").searchParams.get("q") ?? "");
    const byRelease = opened.filter((text) => text.includes("GROUP BY release"));
    expect(byRelease.length).toBeGreaterThan(0);
    for (const text of byRelease) {
      expect(text).toContain("release IN ('v1', 'v2')");
      expect(text).toContain("ORDER BY release");
      expect(text).not.toContain("LIMIT");
    }
  });

  it("labels each release by the name its tag is shown as", async () => {
    serveEmpty();
    queried(
      {
        releases: [
          ["202411", "low", 3],
          ["202405", "low", 5],
        ],
      },
      { "202411": "November" },
    );
    mount.render(screen(<Home who={person([readingDependencies("sonic")])} />, "/products/sonic"));
    await settle();
    expect(mount.host().textContent ?? "").toContain("202405November");
  });

  it("asks release over release of the branch and variant picked", async () => {
    serveEmpty();
    const sent = queried({});
    mount.render(
      screen(
        <Home who={person([readingDependencies("sonic")])} />,
        "/products/sonic/branches-and-tags/main/variants/arm",
      ),
    );
    await settle();
    const releases = sent()
      .map(([, init]) => (init as { body: { by?: string[]; where?: { field: string }[] } }).body)
      .find((query) => query.by?.includes("release"));
    expect(releases?.where?.map((each) => each.field)).toEqual([
      "product",
      "branch_or_tag",
      "variant",
    ]);
  });

  it("says nothing is open or moving, with no legend, where every step is empty", async () => {
    serveEmpty();
    queried({ backlog: [["2026-01-04", "critical", 0]] });
    mount.render(screen(<Home who={person([readingDependencies("sonic")])} />, "/"));
    await settle();
    const scanned = [...mount.host().querySelectorAll("button")].find(
      (each) => each.textContent === "Scan date",
    );
    await act(async () => scanned?.click());
    await settle();
    const text = mount.host().textContent ?? "";
    expect(text).toContain("Nothing open or moving in 30 days.");
    expect(text).not.toContain("First scan or returned after a gap");
  });

  it("plots by build date by default, offering Daily and Weekly only by scan date", async () => {
    serveEmpty();
    const sent = queried({});
    mount.render(screen(<Home who={person([readingDependencies("sonic")])} />, "/"));
    await settle();
    expect(trendsAsked(sent)).toHaveLength(1);
    expect(mount.host().textContent).toContain("No scanned uploads to plot.");
    const buttons = () => [...mount.host().querySelectorAll("button")].map((b) => b.textContent);
    expect(buttons()).not.toContain("Weekly");
    const scanned = [...mount.host().querySelectorAll("button")].find(
      (each) => each.textContent === "Scan date",
    );
    await act(async () => scanned?.click());
    await settle();
    expect(buttons()).toContain("Weekly");
  });

  // What each panel reads and draws, by its heading: the table, the time
  // column and window or the breakdown, and each series drawn with its kind.
  // Read from the definition its Open in builder link carries, drawn over an
  // answer with every column filled.
  const panelsRead = () =>
    [...mount.host().querySelectorAll(".panel")].flatMap((panel) => {
      const heading = panel.querySelector("h3")?.textContent?.trim();
      const link = [...panel.querySelectorAll<HTMLAnchorElement>("a")].find(
        (each) => each.textContent === "Open in builder",
      );
      if (!heading || !link) return [];
      const definition = linkedDefinition(new URL(link.href, "http://here").searchParams);
      const option = optionOf(
        definition,
        definition.layers.map((layer) => filledAnswer(layer.q)),
        (token) => token,
      );
      const series = (option?.series ?? []) as {
        type?: string;
        name?: string;
        stack?: string;
        markLine?: unknown;
        data?: { name?: string }[];
      }[];
      const drawn = series
        .filter((each) => !each.markLine)
        .flatMap((each) =>
          each.type === "pie"
            ? (each.data ?? []).map((part) => `ring ${part.name}`)
            : [`${each.stack ? "stacked " : ""}${each.type} ${each.name}`],
        );
      const read = definition.layers.map((layer) =>
        [
          / FROM (\w+)/.exec(layer.q)?.[1] ?? "open_findings",
          / EVERY (.*?)(?: GROUP BY|$)/.exec(layer.q)?.[1],
          / GROUP BY (.*?)(?: ORDER BY|$)/.exec(layer.q)?.[1],
        ]
          .filter(Boolean)
          .join(" "),
      );
      return [{ heading, read, drawn }];
    });

  // Each panel as the screen drew it from its own components, read from
  // their code at the last commit before the charts were definitions: what
  // is open over the weeks by build date, with what moved it, then by
  // severity, then the ring of what is open now. A panel in another place,
  // or reading another table, time column or breakdown, fails here.
  const BAND_AREAS = BANDS.map((band) => `stacked line ${BAND_WORDS[band]}`);
  const RING = ["ring critical", "ring low"];
  const RING_PANEL = {
    heading: "Open issues by severity",
    read: ["backlog as_of DAY LAST 1 DAY severity"],
    drawn: RING,
  };

  it("draws each panel as it was drawn before its charts were definitions", async () => {
    serveEmpty();
    queried({});
    mount.render(screen(<Home who={person([readingDependencies("sonic")])} />, "/products/sonic"));
    await settle();
    expect(panelsRead()).toEqual([
      {
        heading: "Trend: open, new and corrected issues",
        read: ["backlog built_at WEEK LAST 12 WEEKS", "moves built_at WEEK LAST 12 WEEKS"],
        drawn: [
          "stacked line Open issues",
          "stacked bar New",
          "stacked bar Returned",
          "stacked bar Corrected",
        ],
      },
      {
        heading: "Severity over time",
        read: ["backlog built_at WEEK LAST 12 WEEKS"],
        drawn: BAND_AREAS,
      },
      RING_PANEL,
    ]);
  });

  it("draws each panel as it was drawn before, at a product with releases", async () => {
    serveEmpty();
    queried({
      releases: [
        ["v2", "critical", 2],
        ["v1", "low", 5],
      ],
    });
    mount.render(screen(<Home who={person([readingDependencies("sonic")])} />, "/products/sonic"));
    await settle();
    // Release over release in the trend's place, as the screen drew it where
    // a product has two releases: the open count of each, then its bands.
    expect(panelsRead()).toEqual([
      {
        heading: "Open issues in each release",
        read: ["open_findings release"],
        drawn: ["bar Open issues"],
      },
      { heading: "Severity over time", read: ["open_findings release"], drawn: BAND_AREAS },
      RING_PANEL,
    ]);
  });

  it("reads two weeks by build date as a direction", async () => {
    serveEmpty();
    queried({
      backlog: [
        ["2026-09-09", "critical", 740],
        ["2026-09-09", "low", 12297],
        ["2026-09-16", "critical", 420],
        ["2026-09-16", "low", 6081],
      ],
      moves: [
        ["2026-09-09", "baseline", 13037],
        ["2026-09-16", "fixed", 6536],
      ],
    });
    mount.render(screen(<Home who={person([readingDependencies("sonic")])} />, "/"));
    await settle();
    const text = mount.host().textContent ?? "";
    expect(text).toContain("Backlog shrinking · open down 6,536");
    expect(text).toContain("Critical 740 → 420");
    expect(text).not.toContain("Not enough history");
  });
});
