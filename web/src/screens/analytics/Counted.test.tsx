// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import type { Answer, CountedRow } from "../../api/chartQuery";
import { countedAt } from "../../app/routes";
import { location, mounted, screen, serve, settle } from "../../test/mount";
import { DefinedChart } from "../../ui/chart/Chart";
import { BANDS } from "../../ui/severities";
import { Counted } from "./Counted";

// Bands named once, from the ladder.
const [critical, high] = BANDS;

const mount = mounted();

// A page moved brings the list's head into view, which the test DOM cannot do.
let kept: PropertyDescriptor | undefined;
beforeEach(() => {
  kept = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "scrollIntoView");
  HTMLElement.prototype.scrollIntoView = () => undefined;
});
afterEach(() => {
  if (kept) Object.defineProperty(HTMLElement.prototype, "scrollIntoView", kept);
  else delete (HTMLElement.prototype as { scrollIntoView?: unknown }).scrollIntoView;
});

const fixed: CountedRow = {
  day: "2026-03-02",
  move: "fixed",
  severity: "high",
  issue: "CVE-2026-1",
  component: "libyang",
  version: "2.1",
  product: "sonic",
  branch_or_tag: "master",
  variant: "broadcom",
  finding: 4,
  opened_run: 2,
  closed_run: 3,
  closed_because: "upgraded",
};

const dismissed: CountedRow = {
  ...fixed,
  move: "dismissed",
  issue: "CVE-2026-9",
  closed_run: undefined,
  closed_because: undefined,
  decision: { id: 11, outcome: "not-applicable" },
};

const asked = {
  text: "SELECT moved_at, move, COUNT(*) FROM moves EVERY moved_at DAY LAST 7 DAYS GROUP BY move",
  from: "2026-03-01",
  through: "2026-03-07",
};

function served(rows: CountedRow[], total: number, table = "moves", read = {}) {
  return serve((path, init) => {
    if (path !== "/v1/query/counted") return undefined;
    const query = (init as { params: { query: { offset: number; limit: number } } }).params.query;
    return {
      data: {
        query: read,
        table,
        count: total,
        total,
        limit: query.limit,
        offset: query.offset,
        rows,
      },
    };
  });
}

describe("what a count counted", () => {
  it("lists each move with its finding, run and why it left", async () => {
    const spy = served([fixed, dismissed], 2);
    mount.render(screen(<Counted />, countedAt(asked)));
    await settle();
    const sent = spy.mock.calls[0]?.[1] as unknown as {
      params: { query: Record<string, unknown> };
    };
    expect(sent.params.query).toMatchObject({ ...asked, offset: 0 });
    const rows = [...mount.host().querySelectorAll("tbody tr")];
    expect(rows.map((row) => row.textContent)).toEqual([
      "2026-03-02fixedCVE-2026-1libyang 2.1Highsonic · master · broadcomRun 3upgraded",
      "2026-03-02dismissedCVE-2026-9libyang 2.1Highsonic · master · broadcom—not-applicable",
    ]);
    const links = [...(rows[1]?.querySelectorAll("a") ?? [])].map((a) => a.getAttribute("href"));
    expect(links).toEqual([
      "/products/sonic/branches-and-tags/master/variants/broadcom/findings/CVE-2026-9/components/libyang?version=2.1",
      "/decisions/11",
    ]);
    const files = [...mount.host().querySelectorAll(".screen-head a")].map((a) =>
      a.getAttribute("href"),
    );
    expect(files[0]).toContain("/v1/query/counted.csv?");
    expect(files[0]).toContain("through=2026-03-07");
  });

  it("names the upload each run read, a rescan, or the run alone", async () => {
    // A move in by the run opening it, a move out by the run closing it.
    const joined: CountedRow = {
      ...fixed,
      move: "new",
      closed_run: undefined,
      closed_because: undefined,
      opened_upload: 7,
    };
    const rescanned: CountedRow = { ...fixed, closed_rescan: true };
    served([joined, rescanned, fixed], 3);
    mount.render(screen(<Counted />, countedAt(asked)));
    await settle();
    const rows = [...mount.host().querySelectorAll("tbody tr")];
    expect(rows.map((row) => row.textContent)).toEqual([
      "2026-03-02newCVE-2026-1libyang 2.1Highsonic · master · broadcomRun 2 · Upload 7",
      "2026-03-02fixedCVE-2026-1libyang 2.1Highsonic · master · broadcomRun 3 · Rescanupgraded",
      "2026-03-02fixedCVE-2026-1libyang 2.1Highsonic · master · broadcomRun 3upgraded",
    ]);
    const upload = [...(rows[0]?.querySelectorAll("a") ?? [])].find((a) =>
      a.textContent?.startsWith("Upload"),
    );
    expect(upload?.getAttribute("href")).toBe(
      "/products/sonic/branches-and-tags/master/variants/broadcom/uploads/7/changes",
    );
    const older = [...(rows[2]?.querySelectorAll("a") ?? [])].find(
      (a) => a.textContent === "Run 3",
    );
    expect(older?.getAttribute("title")).toBe(
      "Ran before runs recorded their upload, or its upload failed",
    );
  });

  it("says each value it covers as stored, its field as words", async () => {
    served([], 0);
    mount.render(
      screen(<Counted />, countedAt({ ...asked, value: ["branch_or_tag:release_2025_11"] })),
    );
    await settle();
    expect(mount.host().textContent).toContain("branch or tag: release_2025_11");
  });

  it("lists each code finding of a code finding table with its rule, place and evidence", async () => {
    const opened: CountedRow = {
      day: "2026-03-02",
      move: "opened",
      issue: "codeql/overflow",
      component: "libmine",
      product: "sonic",
      branch_or_tag: "master",
      variant: "broadcom",
      finding: 8,
      occurrence: "abc123",
      path: "src/x.c",
      line: 5,
      tier: "memory-safety",
      series: "codeql/default",
    };
    served([opened], 1, "code_moves");
    mount.render(screen(<Counted />, countedAt(asked)));
    await settle();
    const rows = [...mount.host().querySelectorAll("tbody tr")];
    expect(rows.map((row) => row.textContent)).toEqual([
      "2026-03-02openedcodeql/overflowsrc/x.c:5libmineMemory safetycodeql/defaultsonic · master · broadcom",
    ]);
    expect(rows[0]?.querySelector("a")?.getAttribute("href")).toBe(
      "/products/sonic/branches-and-tags/master/variants/broadcom/code-findings/abc123",
    );
  });

  it("pages through the rest in the address", async () => {
    const spy = served([fixed], 120);
    mount.render(screen(<Counted />, countedAt(asked)));
    await settle();
    const next = [...mount.host().querySelectorAll("button")].find(
      (button) => button.textContent === "Next",
    );
    await act(async () => next?.click());
    await settle();
    expect(location()).toContain("offset=50");
    const last = spy.mock.calls.at(-1)?.[1] as unknown as { params: { query: { offset: number } } };
    expect(last.params.query.offset).toBe(50);
  });

  it("says what failed when the count cannot be opened", async () => {
    serve(() => ({ status: 422 }));
    mount.render(screen(<Counted />, countedAt(asked)));
    await settle();
    expect(mount.host().textContent).toContain("The count could not be opened.");
  });
});

describe("what a dragged range changed", () => {
  const range = {
    text: "SELECT moved_at, COUNT(*) FROM moves EVERY moved_at DAY LAST 7 DAYS",
    from: "2026-03-01",
    through: "2026-03-02",
    change: true,
  };
  const line = { label: "Open", was: 10, is: 6, since: "2026-02-28", to: "2026-03-02" };
  const joined: CountedRow = {
    ...fixed,
    move: "new",
    closed_run: undefined,
    closed_because: undefined,
  };

  // A change answered with its moves by kind, and whatever else is given.
  function changed(moved: { move: string; out: boolean; count: number }[], more = {}) {
    return serve((path, init) => {
      if (path !== "/v1/query/counted") return undefined;
      const query = (init as { params: { query: { offset: number; limit: number } } }).params.query;
      const count = moved.reduce((sum, m) => sum + m.count, 0);
      return {
        data: {
          query: {
            from: "moves",
            where: [{ field: "component", values: ["linux*"], exclude: true }],
          },
          table: "moves",
          count,
          total: count,
          limit: query.limit,
          offset: query.offset,
          rows: [fixed, joined],
          moved: moved.map((m) => ({ ...m, mark: false })),
          ...more,
        },
      };
    });
  }

  it("states the line's move before its rows are read", async () => {
    vi.spyOn(api, "GET").mockImplementation(() => new Promise(() => undefined));
    mount.render(
      screen(<Counted />, {
        pathname: "/analytics/counted",
        search: countedAt(range, "/analytics/findings-burndown").split("?")[1],
        state: { line, query: { where: [{ field: "severity", values: [critical, high] }] } },
      }),
    );
    await settle();
    expect(mount.host().querySelector("h2")?.textContent).toBe(
      "Open fell from 10 on 2026-02-28 to 6 on 2026-03-02 (\u22124)",
    );
    expect(
      [...mount.host().querySelectorAll(".counted-filters li")].map((li) => li.textContent),
    ).toEqual(["Every product", `${critical}, ${high}`]);
    const back = mount.host().querySelector(".screen-head .back");
    expect(back?.textContent).toBe("← Findings burndown");
    expect(back?.getAttribute("href")).toBe("/analytics/findings-burndown");
  });

  it("lists what left and what joined, each narrowing the rows to it", async () => {
    const spy = changed([
      { move: "fixed", out: true, count: 5 },
      { move: "new", out: false, count: 1 },
    ]);
    mount.render(
      screen(<Counted />, {
        pathname: "/analytics/counted",
        search: countedAt(range).split("?")[1],
        state: { line },
      }),
    );
    await settle();
    expect(mount.host().querySelector("h2")?.textContent).toContain("Open fell from 10");
    const sides = [...mount.host().querySelectorAll(".summary")].map((side) => side.textContent);
    expect(sides).toEqual(["Left 5fixed5", "Joined 1new1"]);
    expect(
      [...mount.host().querySelectorAll(".counted-filters li")].map((li) => li.textContent),
    ).toEqual(["Every product", "all severities", "excluding linux*"]);
    const fixedOnly = [...mount.host().querySelectorAll(".summary button")].find((b) =>
      b.textContent?.startsWith("fixed"),
    );
    await act(async () => (fixedOnly as HTMLElement | undefined)?.click());
    await settle();
    expect(location()).toContain("narrow=move%3Afixed");
    const last = spy.mock.calls.at(-1)?.[1] as unknown as {
      params: { query: Record<string, unknown> };
    };
    expect(last.params.query).toMatchObject({
      change: true,
      narrow: ["move:fixed"],
      grouped: true,
    });
  });

  it("claims no line its moves disagree with", async () => {
    changed([
      { move: "fixed", out: true, count: 3 },
      { move: "new", out: false, count: 1 },
    ]);
    mount.render(
      screen(<Counted />, {
        pathname: "/analytics/counted",
        search: countedAt(range).split("?")[1],
        state: { line },
      }),
    );
    await settle();
    expect(mount.host().querySelector("h2")?.textContent).toBe(
      "4 moves from 2026-03-01 through 2026-03-02, \u22122 net",
    );
  });

  it("says once a value every row shares, in place of its column", async () => {
    changed([{ move: "fixed", out: true, count: 2 }], {
      summaries: [
        { field: "severity", values: 1, entries: [{ key: "high", label: "high", rows: 2 }] },
        {
          field: "build",
          values: 1,
          entries: [{ key: "1", label: "sonic · master · broadcom", rows: 2 }],
        },
      ],
    });
    mount.render(screen(<Counted />, countedAt(range)));
    await settle();
    const heads = [...mount.host().querySelectorAll("thead th")].map((th) => th.textContent);
    expect(heads).toEqual(["Day", "Move", "Issue", "Component", "Upload", "Why"]);
    const chips = [...mount.host().querySelectorAll(".counted-filters li")].map(
      (li) => li.textContent,
    );
    expect(chips).toEqual([
      "Every product",
      "all severities",
      "excluding linux*",
      "high",
      "sonic · master · broadcom",
    ]);
  });

  it("groups its rows by component, the rest of one a narrowing away", async () => {
    const spy = changed([{ move: "fixed", out: true, count: 7 }], {
      summaries: [
        {
          field: "component",
          values: 2,
          entries: [
            { key: "libyang", label: "libyang", rows: 6 },
            { key: "teamd", label: "teamd", rows: 1 },
          ],
        },
      ],
      groups: [
        { key: "libyang", label: "libyang", rows: 6, first: [fixed] },
        { key: "teamd", label: "teamd", rows: 1, first: [fixed] },
      ],
    });
    mount.render(screen(<Counted />, countedAt(range)));
    await settle();
    expect(
      [...mount.host().querySelectorAll(".counted-group > summary")].map((s) => s.textContent),
    ).toEqual(["libyang6", "teamd1"]);
    const rest = [...mount.host().querySelectorAll(".counted-group button")].find(
      (b) => b.textContent === "All 6 in libyang",
    );
    await act(async () => (rest as HTMLElement | undefined)?.click());
    await settle();
    expect(location()).toContain("narrow=component%3Alibyang");
    const last = spy.mock.calls.at(-1)?.[1] as unknown as {
      params: { query: Record<string, unknown> };
    };
    expect(last.params.query.grouped).toBe(undefined);
  });
  it("shows a backlog row that left by the run closing it, as an upload narrows it", async () => {
    // The server narrows by the run a row shows; a row that left shows the
    // run that closed it, so a narrowing to one upload names it on every row.
    const left: CountedRow = { ...fixed, move: "left", opened_upload: 5, closed_upload: 7 };
    changed([{ move: "left", out: true, count: 1 }], {
      table: "backlog",
      between: ["2026-03-01", "2026-03-02"],
      rows: [left],
    });
    mount.render(
      screen(<Counted />, {
        pathname: "/analytics/counted",
        search: `${countedAt(range).split("?")[1]}&narrow=run%3A3`,
      }),
    );
    await settle();
    const uploads = [...mount.host().querySelectorAll("tbody tr")].map((row) =>
      [...row.querySelectorAll("a")].map((a) => a.textContent).join(" "),
    );
    expect(uploads).toEqual([expect.stringContaining("Run 3 Upload 7")]);
  });

  it("says one move, one smaller value and one smaller component in the singular", async () => {
    changed([{ move: "fixed", out: true, count: 1 }], {
      summaries: [
        {
          field: "component",
          values: 2,
          entries: [{ key: "libyang", label: "libyang", rows: 1 }],
        },
        {
          field: "day",
          values: 8,
          entries: ["1", "2", "3", "4", "5", "6", "7"].map((n) => ({
            key: `2026-03-0${n}`,
            label: `2026-03-0${n}`,
            rows: 1,
          })),
        },
      ],
      groups: [{ key: "libyang", label: "libyang", rows: 1, first: [fixed] }],
    });
    mount.render(
      screen(<Counted />, {
        pathname: "/analytics/counted",
        search: countedAt(range).split("?")[1],
        state: { line },
      }),
    );
    await settle();
    const more = [...mount.host().querySelectorAll(".summary button")].find(
      (button) => button.textContent === "1 more",
    );
    await act(async () => (more as HTMLElement | undefined)?.click());
    const text = mount.host().textContent ?? "";
    expect(mount.host().querySelector("h2")?.textContent).toBe(
      "1 move from 2026-03-01 through 2026-03-02, \u22121 net",
    );
    expect(text).toContain("1 smaller one not listed.");
    expect(text).toContain("1 smaller component is in the flat list.");
  });

  it("names a row in a component's group by its version alone", async () => {
    changed([{ move: "fixed", out: true, count: 2 }], {
      summaries: [
        {
          field: "component",
          values: 2,
          entries: [
            { key: "libyang", label: "libyang", rows: 2 },
            { key: "teamd", label: "teamd", rows: 1 },
          ],
        },
      ],
      groups: [
        { key: "libyang", label: "libyang", rows: 2, first: [fixed, { ...fixed, version: "2.2" }] },
        { key: "teamd", label: "teamd", rows: 1, first: [fixed] },
      ],
    });
    mount.render(screen(<Counted />, countedAt(range)));
    await settle();
    const group = mount.host().querySelector(".counted-group");
    expect([...(group?.querySelectorAll("thead th") ?? [])].map((th) => th.textContent)).toContain(
      "Version",
    );
    const rows = [...(group?.querySelectorAll("tbody tr") ?? [])].map((row) => row.textContent);
    expect(rows).toEqual([expect.stringContaining("2.1"), expect.stringContaining("2.2")]);
    expect(rows.join()).not.toContain("libyang");
  });
});

describe("the screen a list links back to", () => {
  it("is named Back where the screen is no report", async () => {
    served([], 0);
    mount.render(screen(<Counted />, countedAt(asked, "/components/libyang?product=sonic")));
    await settle();
    const back = mount.host().querySelector(".screen-head .back");
    expect(back?.textContent).toBe("← Back");
    expect(back?.getAttribute("href")).toBe("/components/libyang?product=sonic");
  });

  it("is left out where a control character would make it another host", async () => {
    served([], 0);
    mount.render(screen(<Counted />, `${countedAt(asked)}&back=%2F%09%2Fx`));
    await settle();
    expect(mount.host().querySelector(".screen-head .back")).toBeNull();
    expect(mount.host().querySelector("h2")).not.toBeNull();
  });
});

describe("the filters a count was read under", () => {
  it("states the count's own filter beside the query's", async () => {
    served([], 0, "moves", {
      from: "moves",
      measures: [
        "count",
        { measure: "count", as: "high_ones", where: [{ field: "severity", values: [high] }] },
      ],
      where: [{ field: "product", values: ["sonic"] }],
    });
    mount.render(screen(<Counted />, countedAt({ ...asked, count: "high_ones" })));
    await settle();
    expect(
      [...mount.host().querySelectorAll(".counted-filters li")].map((li) => li.textContent),
    ).toEqual(["sonic", high]);
  });
});

describe("a chart whose counts open", () => {
  const moves: Answer = {
    columns: [
      { name: "moved_at", kind: "date", label: "Day" },
      { name: "move", kind: "text", label: "Move" },
      { name: "moves", kind: "count", label: "Moves" },
    ],
    rows: [
      ["2026-03-01", "fixed", 2],
      ["2026-03-02", "fixed", 4],
    ],
    truncated: false,
    notes: {},
    query: {
      from: "moves",
      every: { column: "moved_at", unit: "day", last: 2 },
      by: ["move"],
      measures: ["moves"],
    },
  };
  const definition = { layers: [{ q: "q0", show: "bars" as const }], display: {} };

  it("is reached by key, and Enter opens the point the keys moved to", async () => {
    mount.render(screen(<DefinedChart definition={definition} answers={[moves]} />, "/"));
    await settle();
    const chart = mount.host().querySelector<HTMLElement>(".echart");
    expect(chart?.tabIndex).toBe(0);
    const key = (name: string) =>
      act(() => {
        chart?.dispatchEvent(new KeyboardEvent("keydown", { key: name, bubbles: true }));
      });
    await key("ArrowLeft");
    await key("ArrowLeft");
    await key("Enter");
    expect(location()).toBe(
      countedAt({ text: "q0", count: "moves", from: "2026-03-01", value: ["move:fixed"] }, "/"),
    );
  });

  it("is no control where its counts open nothing", async () => {
    // A table no list is read from.
    const unread = { ...moves, query: { ...moves.query, from: "unlisted" } };
    mount.render(screen(<DefinedChart definition={definition} answers={[unread]} />, "/"));
    await settle();
    expect(mount.host().querySelector<HTMLElement>(".echart")?.hasAttribute("tabindex")).toBe(
      false,
    );
  });
});
