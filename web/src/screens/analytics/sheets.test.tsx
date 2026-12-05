// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { answerTo, sentText } from "../../test/textAnswers";
import { act } from "react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { Backlog } from "./Backlog";
import { Burndown } from "./Burndown";
import { Compliance } from "./Compliance";
import { Register } from "./Register";
import { Support } from "./Support";
import {
  answer as posts,
  location,
  mounted,
  screen,
  serve,
  settle,
  type Answer,
} from "../../test/mount";
import { BANDS } from "../../ui/severities";
import { change } from "../../test/controls";
import { getInstanceByDom } from "echarts/core";
import { monthWindow } from "../../test/queryCatalog";
import { charts } from "../../test/charts";

const mount = mounted();

beforeEach(() => window.sessionStorage.clear());
// The scope the tab remembers, which is what a report reads when its own
// address names none.
function scoped(at: Record<string, string>) {
  window.sessionStorage.setItem("openpsirt.scope", JSON.stringify(at));
}

type Asked = { params?: { query?: Record<string, unknown> } };

// What the screen asked of one route, in order.
function askedOf(spy: ReturnType<typeof serve>, route: string): Record<string, unknown>[] {
  return (spy.mock.calls as unknown as [string, Asked][])
    .filter(([path]) => path === route)
    .map(([, init]) => init.params?.query ?? {});
}

const text = () => mount.host().textContent ?? "";

function press(label: string) {
  const button = Array.from(mount.host().querySelectorAll("button")).find(
    (each) => each.textContent === label,
  );
  if (!button) throw new Error(`no button ${label}`);
  return act(async () => button.click());
}

function links(name: string): string[] {
  return Array.from(mount.host().querySelectorAll("a"))
    .filter((each) => each.textContent === name)
    .map((each) => each.getAttribute("href") ?? "");
}

const REGISTER =
  "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/register";

describe("the disposition register", () => {
  // Paging brings the register's panel into view, which jsdom does not draw.
  beforeEach(() => {
    HTMLElement.prototype.scrollIntoView = () => undefined;
  });
  afterEach(() => {
    delete (HTMLElement.prototype as Partial<HTMLElement>).scrollIntoView;
  });

  const row = {
    vulnerability: "CVE-2026-1",
    occurrence: "p1",
    severity: "high",
    component: "zlib",
    version: "1.2",
    state: "agreed",
    outcome: "not-applicable",
    proposed_by: "ana",
    proposed_at: "2026-01-01T00:00:00Z",
    approved_by: "bo",
    approved_at: "2026-01-02T00:00:00Z",
    agreement_carried: true,
    closed: "2026-01-03T00:00:00Z",
    closed_because: "disclaimed",
    stated: { publisher: "acme", product: "box", justification: "component_not_present" },
    met: true,
  };

  async function drawn(answer: (query: Record<string, unknown>) => Answer) {
    scoped({ product: "sonic", branch_or_tag: "master", variant: "arm" });
    const spy = serve((path, init) =>
      path === REGISTER ? answer((init as Asked).params?.query ?? {}) : undefined,
    );
    mount.render(screen(<Register />, "/analytics/register"));
    await settle();
    return spy;
  }

  it("asks for nothing until a whole build is picked", async () => {
    scoped({ product: "sonic" });
    const spy = serve(() => undefined);
    mount.render(screen(<Register />, "/analytics/register"));
    await settle();
    expect(askedOf(spy, REGISTER)).toHaveLength(0);
    expect(text()).toContain("Pick a product, a branch or tag, and a variant.");
  });

  it("goes back to the first page when the narrowing changes", async () => {
    const spy = await drawn(() => ({ data: { items: [row], total: 450 } }));
    await press("Next");
    await settle();
    expect(askedOf(spy, REGISTER).at(-1)?.offset).toBe(200);
    const open = Array.from(mount.host().querySelectorAll("label")).find((each) =>
      each.textContent?.includes("Still open"),
    );
    await act(async () => open?.querySelector("input")?.click());
    await settle();
    expect(askedOf(spy, REGISTER).at(-1)).toMatchObject({ offset: 0, standing: "open" });
    expect(location()).toContain("standing=open");
  });

  it("links a file narrowed the same way as the list on screen", async () => {
    await drawn(() => ({ data: { items: [row], total: 1 } }));
    await press("nobody has said");
    await settle();
    const [csv] = links("CSV");
    expect(csv).toContain("register.csv");
    expect(csv).toContain("state=undecided");
  });

  it("says who stated a closure and that an agreement was carried", async () => {
    await drawn(() => ({ data: { items: [row], total: 1 } }));
    expect(text()).toContain("acme says box is not affected (component not present)");
    expect(text()).toContain("carried");
    expect(text()).toContain("met");
  });

  it("states the closing statement's status notes as written", async () => {
    const notes = "Audited <b>2026-09</b>";
    await drawn(() => ({
      data: { items: [{ ...row, stated: { ...row.stated, notes } }], total: 1 },
    }));
    expect(text()).toContain(
      `acme says box is not affected (component not present). Notes: ${notes}`,
    );
  });

  it("says a page past the end holds nothing and keeps the way back", async () => {
    await drawn(() => ({ data: { items: [], total: 3 } }));
    expect(text()).toContain("Nothing on this page.");
    expect(text()).toContain("Previous");
  });
});

describe("the releases out of support", () => {
  it("asks for the warning window picked and links the file the same way", async () => {
    scoped({ product: "sonic" });
    const spy = serve((path) =>
      path === "/v1/releases/out-of-support"
        ? {
            data: {
              items: [
                {
                  product: "sonic",
                  branch_or_tag: "202305",
                  product_name: "SONiC",
                  branch_or_tag_name: "Release-202305",
                  kind: "branch",
                  ended_on: "2026-01-01",
                  ended_days: 1,
                  open: 4,
                  inherited: true,
                },
              ],
              ending: [
                {
                  product: "sonic",
                  branch_or_tag: "202411",
                  product_name: "SONiC",
                  branch_or_tag_name: "Release-202411",
                  kind: "tag",
                  ended_on: "2026-12-01",
                  ended_days: -30,
                  open: 2,
                },
              ],
              total: 1,
              open: 4,
              ending_open: 2,
            },
          }
        : undefined,
    );
    mount.render(screen(<Support />, "/analytics/releases-out-of-support"));
    await settle();
    expect(askedOf(spy, "/v1/releases/out-of-support")[0]).toEqual({ product: "sonic" });
    await press("and the next 30 days");
    await settle();
    expect(askedOf(spy, "/v1/releases/out-of-support").at(-1)).toEqual({
      product: "sonic",
      within: 30,
    });
    expect(links("CSV")[0]).toContain("within=30");
    // The count past end of life opens the list with the two filters that
    // keep it from defaulting to branches in support.
    const past = Array.from(mount.host().querySelectorAll("a")).find(
      (each) => each.textContent === "4",
    );
    expect(past?.getAttribute("href")).toContain("support=past-eol");
    const ending = Array.from(mount.host().querySelectorAll("a")).find(
      (each) => each.textContent === "2",
    );
    expect(ending?.getAttribute("href")).toContain("on=tag");
    expect(ending?.getAttribute("href")).not.toContain("support=");
    expect(text()).toContain("30 days");
    // Rows read as every screen names them; the addresses keep the names.
    expect(text()).toContain("Release-202305");
    expect(text()).toContain("Release-202411");
  });
});

describe("deadline compliance", () => {
  it("asks for nothing without a product", async () => {
    const spy = serve(() => undefined);
    mount.render(screen(<Compliance />, "/analytics/compliance"));
    await settle();
    expect(askedOf(spy, "/v1/compliance")).toHaveLength(0);
    expect(text()).toContain("Pick a product.");
  });

  it("adds the bands into one rate and prints a dash where nothing closed", async () => {
    scoped({ product: "sonic" });
    serve((path) =>
      path === "/v1/compliance"
        ? {
            data: {
              items: [
                { severity: BANDS[0], closed: 3, met: 2, late: 1, deferred: 1, overdue: 2 },
                { severity: BANDS[1], closed: 1, met: 1, late: 0, deferred: 0, overdue: 0 },
                { severity: BANDS[3], closed: 0, met: 0, late: 0, deferred: 0, overdue: 0 },
              ],
            },
          }
        : undefined,
    );
    mount.render(screen(<Compliance />, "/analytics/compliance"));
    await settle();
    expect(text()).toContain("75%");
    expect(text()).toContain("3 of 4 closed");
    expect(text()).toContain("—");
  });
});

describe("the backlog over time", () => {
  // Each period's backlog and moves, answered for whichever query asks: what
  // is open, by band where split, and what moved, by name.
  const answered =
    (days: { at: string; open: number; flowing: boolean }[]) => (path: string, init: unknown) => {
      if (path !== "/v1/query") return undefined;
      const asked = sentText(init);
      const rows = days.flatMap((day) => {
        const moved = day.flowing
          ? { new: 2, new_critical: 2, corrected: 1, corrected_low: 1 }
          : {};
        return [
          {
            as_of: day.at,
            moved_at: day.at,
            severity: "critical",
            open_issues: day.open,
            count: day.open,
            ...moved,
          },
        ];
      });
      return { data: answerTo(asked, rows) };
    };
  const queriesAsked = (sent: () => [string, unknown][], from: string) =>
    sent()
      .map(([, init]) => sentText(init))
      .filter((asked) => asked.includes(`FROM ${from} `));

  it("asks for days by default, weeks once picked, and lists the steps from the first scan", async () => {
    scoped({ product: "sonic" });
    const sent = posts(
      "POST",
      answered([
        { at: "2026-01-03", open: 0, flowing: false },
        { at: "2026-01-04", open: 5, flowing: true },
        { at: "2026-01-05", open: 6, flowing: true },
      ]),
    );
    mount.render(screen(<Backlog />, "/analytics/backlog"));
    await settle();
    // Dismissed issues are open, so the backlog drawn keeps them. The trend,
    // the bands and the arrivals are drawn from one backlog text and one
    // moves text, each the same text wherever it is drawn.
    expect([...new Set(queriesAsked(sent, "backlog"))]).toEqual([
      "SELECT as_of, COUNT(*) AS open_issues, COUNT(*) FILTER (WHERE severity = 'critical') AS critical, " +
        "COUNT(*) FILTER (WHERE severity = 'high') AS high, COUNT(*) FILTER (WHERE severity = 'medium') AS medium, " +
        "COUNT(*) FILTER (WHERE severity = 'low') AS low FROM backlog WHERE product = 'sonic' EVERY as_of DAY LAST 30 DAYS",
    ]);
    expect(new Set(queriesAsked(sent, "moves")).size).toBe(1);
    expect(queriesAsked(sent, "moves").some((asked) => asked.includes("AS new_critical"))).toBe(
      true,
    );
    const arrivals = mount.host().querySelector('table[aria-label="Arrivals and departures"]');
    expect(arrivals?.querySelectorAll("tbody tr")).toHaveLength(2);
    expect(arrivals?.textContent).not.toContain("2026-01-03");
    await press("Weekly");
    await settle();
    expect(queriesAsked(sent, "backlog").at(-1)).toContain("EVERY as_of WEEK LAST 13 WEEKS");
    await press("a year");
    await settle();
    expect(queriesAsked(sent, "moves").at(-1)).toContain("EVERY moved_at WEEK LAST 52 WEEKS");
    expect(decodeURIComponent(links("CSV")[0] ?? "").replace(/\+/g, " ")).toContain(
      "LAST 52 WEEKS",
    );
  });

  it("asks for months on the catalog's window once monthly is picked, and opens the builder on them", async () => {
    scoped({ product: "sonic" });
    serve((path) => (path === "/v1/query/catalog" ? { data: monthWindow(9) } : undefined));
    const sent = posts(
      "POST",
      answered([
        { at: "2026-01-31", open: 5, flowing: true },
        { at: "2026-02-14", open: 6, flowing: true },
      ]),
    );
    mount.render(screen(<Backlog />, "/analytics/backlog"));
    await settle();
    await press("Monthly");
    await settle();
    expect(queriesAsked(sent, "backlog").at(-1)).toContain("EVERY as_of MONTH LAST 9 MONTHS");
    // The month to date is drawn at its month's end, and hover names its day.
    const end = Date.UTC(2026, 1, 28);
    const said = charts(mount.host()).map((chart) =>
      chart.option.tooltip?.[0]?.formatter?.([{ axisValue: end }]),
    );
    expect(said).toContainEqual(expect.stringContaining("2026-02-14, to date"));
    const opened = links("Open in builder").flatMap((href) =>
      new URL(href, "http://here").searchParams.getAll("q"),
    );
    expect(opened.length).toBeGreaterThan(0);
    for (const query of opened) expect(query).toContain("MONTH LAST 9 MONTHS");
    await press("a year");
    await settle();
    expect(queriesAsked(sent, "moves").at(-1)).toContain("EVERY moved_at MONTH LAST 12 MONTHS");
    expect(mount.host().querySelector(".printhead p")?.textContent).toContain("a year");
  });

  it("prints the window by the name its control gives it", async () => {
    scoped({ product: "sonic" });
    posts("POST", answered([{ at: "2026-01-04", open: 5, flowing: true }]));
    mount.render(screen(<Backlog />, "/analytics/backlog?days=730"));
    await settle();
    expect(mount.host().querySelector(".printhead p")?.textContent).toContain("two years");
    expect(mount.host().querySelector(".printhead p")?.textContent).not.toContain("730 days");
  });

  it("says nothing is open or moving, with no panels, where every step is empty", async () => {
    posts("POST", answered([{ at: "2026-01-04", open: 0, flowing: false }]));
    mount.render(screen(<Backlog />, "/analytics/backlog"));
    await settle();
    expect(text()).toContain("Nothing open or moving.");
    expect(text()).not.toContain("Open, new, returned and corrected");
  });
});

describe("the findings burndown", () => {
  // The backlog a day, whole, with no fix and by band, and the moves a day.
  const backlogDay = (at: string, left: number) => [at, left, 3, 0, left - 3, 0, 3];
  const movesDay = (at: string) => [at, 1, 0, 2, 1, 0, 0, 1, 3];
  type Pace = {
    per_day?: number;
    converging?: boolean;
    floor?: number;
    floorOn?: string;
    zeroOn?: string;
  };
  const count = (name: string) => ({ name, kind: "count", label: name });
  // The targets as the text names them, in its order; the line reaches the
  // first alone.
  const backlog = (pace: Pace, chosen: object[], more: boolean, toward: string[]) => {
    const toFloor = toward[0] === "no_fix_yet";
    const floor = {
      measure: "no_fix_yet",
      start: 3,
      count: pace.floor ?? 3,
      ...(toFloor && pace.floorOn ? { reached_on: pace.floorOn } : {}),
    };
    const zero = { count: 0, ...(pace.zeroOn ? { reached_on: pace.zeroOn } : {}) };
    return {
      columns: [
        { name: "as_of", kind: "date", label: "Scan date" },
        ...["open", "no_fix_yet", ...BANDS].map(count),
      ],
      rows: [backlogDay("2026-10-01", 10), backlogDay("2026-10-02", 8)],
      truncated: false,
      query: { from: "backlog", every: { column: "as_of", unit: "day" } },
      notes: { day_0: "2026-10-01", chosen, more_chosen: more },
      projection: {
        measure: "open",
        name: "at_this_pace",
        label: "At this pace",
        start: 12,
        pace: {
          days: 2,
          done: 6,
          added: 2,
          per_day: pace.per_day ?? 2,
          converging: pace.converging ?? true,
        },
        targets: toward.map((each) => (each === "no_fix_yet" ? floor : zero)),
        points: [],
      },
    };
  };
  const moves = {
    columns: [
      { name: "moved_at", kind: "date", label: "Date moved" },
      ...[
        "new",
        "returned",
        "fixed",
        "dismissed",
        "first_scan",
        "returned_after_a_gap",
        "added",
        "done",
      ].map(count),
    ],
    rows: [movesDay("2026-10-01"), movesDay("2026-10-02")],
    truncated: false,
    query: { from: "moves", every: { column: "moved_at", unit: "day" } },
    notes: {},
  };
  const textOf = (init: unknown) => (init as { body: { text?: string } }).body.text ?? "";
  const answered =
    (pace: Pace, chosen: object[] = [], more = false) =>
    (path: string, init: unknown) => {
      if (path !== "/v1/query") return undefined;
      const text = textOf(init);
      const toward = (/TOWARD (.*?) PACE/.exec(text)?.[1] ?? "").split(", ");
      return { data: text.includes("FROM moves") ? moves : backlog(pace, chosen, more, toward) };
    };
  // The backlog queries the screen asked for, in order: each one's conditions
  // and period, beside the dismissed issues every one leaves out.
  const burnsAsked = (sent: () => [string, unknown][]) =>
    sent()
      .map(([, init]) => textOf(init))
      .filter((text) => text.includes("FROM backlog"))
      .map((text) => {
        expect(text).toContain("dismissed = FALSE");
        return {
          where: /FROM backlog WHERE (.*?) AND dismissed = FALSE/.exec(text)?.[1] ?? "",
          every: / (EVERY as_of DAY.*?) PROJECT/.exec(text)?.[1] ?? "",
        };
      });

  it("names the day it reaches the floor, and asks with the day 0 and band the address names", async () => {
    scoped({ product: "sonic" });
    const sent = posts("POST", answered({ floorOn: "2026-11-10" }));
    mount.render(
      screen(<Burndown />, "/analytics/findings-burndown?since=2026-10-01&severity=high"),
    );
    await settle();
    expect(burnsAsked(sent)[0]).toEqual({
      where: `product = 'sonic' AND severity IN (${BANDS.slice(0, 2)
        .map((band) => `'${band}'`)
        .join(", ")})`,
      every: "EVERY as_of DAY SINCE DATE '2026-10-01'",
    });
    expect(sent().map(([path]) => path)).toEqual(["/v1/query", "/v1/query"]);
    expect(text()).toContain("Only the 3 with no fix left by 2026-11-10 at this pace.");
    expect(text()).toContain("Added and done since day 0");
    const file = decodeURIComponent(links("CSV")[0] ?? "");
    expect(file).toContain("/v1/query.csv?text=");
    expect(file.replace(/\+/g, " ")).toContain("severity IN ('critical', 'high')");
  });

  it("opens in the builder with the queries it draws, written out whole", async () => {
    scoped({ product: "sonic" });
    posts("POST", answered({ floorOn: "2026-11-10" }));
    mount.render(screen(<Burndown />, "/analytics/findings-burndown"));
    await settle();
    const opened = [...mount.host().querySelectorAll<HTMLAnchorElement>("a")]
      .filter((link) => link.textContent === "Open in builder")
      .flatMap((link) => new URL(link.href, "http://here").searchParams.getAll("q"));
    const backlog = opened.find((text) => text.includes("FROM backlog")) ?? "";
    expect(backlog).toContain(
      "PROJECT open TOWARD no_fix_yet, 0 PACE LAST 14 DAYS AS at_this_pace",
    );
    const moves = opened.find((text) => text.includes("FROM moves")) ?? "";
    expect(moves).toContain("COUNT(*) FILTER (WHERE move = 'dismissed') AS dismissed");
  });

  it("prints its chart with no controls", async () => {
    posts("POST", answered({ floorOn: "2026-11-10" }));
    mount.render(screen(<Burndown />, "/analytics/findings-burndown"));
    await settle();
    const host = mount.host().querySelector<HTMLElement>(".echart");
    const chart = host && getInstanceByDom(host);
    if (!chart) throw new Error("no chart was drawn");
    const controls = () => (chart.getOption() as { toolbox: { show: boolean }[] }).toolbox[0]?.show;
    expect(controls()).toBe(true);
    act(() => void window.dispatchEvent(new Event("beforeprint")));
    expect(controls()).toBe(false);
    act(() => void window.dispatchEvent(new Event("afterprint")));
  });

  it("aims at the no-fix floor unless the address turns it off, and keeps the choice", async () => {
    scoped({ product: "sonic" });
    const sent = posts("POST", answered({ floorOn: "2026-10-05", zeroOn: "2026-10-09" }));
    mount.render(screen(<Burndown />, "/analytics/findings-burndown"));
    await settle();
    expect(burnsAsked(sent)[0]).toEqual({
      where: "product = 'sonic'",
      every: "EVERY as_of DAY",
    });
    expect(text()).toContain("Only the 3 with no fix left by 2026-10-05 at this pace.");
    const box = mount.host().querySelector<HTMLInputElement>('input[type="checkbox"]');
    expect(box?.checked).toBe(true);
    await act(async () => box?.click());
    await settle();
    // Off, the backlog is projected toward zero first, so it is asked again,
    // and what had no fix at day 0 is still said.
    expect(burnsAsked(sent)).toHaveLength(2);
    expect(text()).toContain("Zero by 2026-10-09 at this pace.");
    expect(text()).toContain("12 at the start of day 0, 3 with no fix.");
    expect(location()).toContain("no_fix_floor=false");
    expect(text()).toContain("to zero");
    await act(async () => box?.click());
    await settle();
    expect(location()).not.toContain("no_fix_floor");
    expect(text()).not.toContain("to zero");
  });

  it("says it is not converging, and by about how much a day", async () => {
    posts("POST", answered({ per_day: -3, converging: false }));
    mount.render(screen(<Burndown />, "/analytics/findings-burndown"));
    await settle();
    expect(text()).toContain("Not converging: backlog growing about 3 a day.");
  });

  // The burndown's one field, read afresh: the box is redrawn when the
  // address's choice moves.
  const chooser = () =>
    mount.host().querySelector<HTMLInputElement>('input[aria-label="Component or purl"]');
  const typed = async (value: string) => {
    change(chooser(), value);
    await act(async () => chooser()?.form?.requestSubmit());
    await settle();
  };

  it("chooses by purl where the typed text is one, and by name otherwise", async () => {
    const sent = posts("POST", answered({}));
    mount.render(screen(<Burndown />, "/analytics/findings-burndown"));
    await settle();
    await typed("pkg:github/sonic-net/");
    expect(burnsAsked(sent).at(-1)?.where).toEqual("purl = 'pkg:github/sonic-net/'");
    await typed("swss");
    expect(burnsAsked(sent).at(-1)?.where).toEqual("component = 'swss'");
  });

  it("empties the box when Everything clears the choice", async () => {
    posts("POST", answered({}));
    mount.render(screen(<Burndown />, "/analytics/findings-burndown"));
    await settle();
    await typed("openssl");
    expect(chooser()?.value).toBe("openssl");
    await press("Everything");
    await settle();
    expect(chooser()?.value).toBe("");
  });

  it("shows the component an address names beside an empty purl", async () => {
    const sent = posts("POST", answered({}));
    mount.render(screen(<Burndown />, "/analytics/findings-burndown?purl=&component=libnl"));
    await settle();
    expect(burnsAsked(sent)[0]?.where).toEqual("component = 'libnl'");
    expect(chooser()?.value).toBe("libnl");
  });

  it("names the ecosystem of a chosen package only where two share a name", async () => {
    posts(
      "POST",
      answered({}, [
        { package: "pkg:deb/debian/swss", name: "swss", ecosystem: "deb" },
        { package: "pkg:github/sonic-net/sonic-swss", name: "swss", ecosystem: "github" },
        { package: "pkg:cargo/addr2line", name: "addr2line", ecosystem: "cargo" },
      ]),
    );
    mount.render(screen(<Burndown />, "/analytics/findings-burndown?component=swss"));
    await settle();
    expect(text()).toContain("pkg:deb/debian/swss (Debian)");
    expect(text()).toContain("pkg:github/sonic-net/sonic-swss (github)");
    expect(text()).not.toContain("(Rust)");
  });

  it.each([false, true])("says there are more only where the answer says so: %s", async (more) => {
    const twenty = Array.from({ length: 20 }, (_, i) => ({
      package: `pkg:deb/debian/p${i}`,
      name: `p${i}`,
      ecosystem: "deb",
    }));
    posts("POST", answered({}, twenty, more));
    mount.render(screen(<Burndown />, "/analytics/findings-burndown?purl=pkg:deb/"));
    await settle();
    expect(text()).toContain("pkg:deb/debian/p19");
    expect(text().includes(" and more")).toBe(more);
  });

  it("says a choice matching nothing is open since day 0", async () => {
    posts("POST", answered({}));
    mount.render(screen(<Burndown />, "/analytics/findings-burndown?component=nothing"));
    await settle();
    expect(text()).toContain("Nothing it matches is open since day 0.");
  });

  it("asks nothing at or under a component until one build is picked", async () => {
    scoped({ product: "sonic" });
    const sent = posts("POST", () => undefined);
    mount.render(screen(<Burndown />, "/analytics/findings-burndown?beneath=swss"));
    await settle();
    expect(sent()).toHaveLength(0);
    expect(text()).toContain("This needs one build.");
  });
});
