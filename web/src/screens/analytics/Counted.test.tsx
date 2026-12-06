// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { Answer, CountedRow } from "../../api/chartQuery";
import { countedAt } from "../../app/routes";
import { location, mounted, screen, serve, settle } from "../../test/mount";
import { DefinedChart } from "../../ui/chart/Chart";
import { Counted } from "./Counted";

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

function served(rows: CountedRow[], total: number, table = "moves") {
  return serve((path, init) => {
    if (path !== "/v1/query/counted") return undefined;
    const query = (init as { params: { query: { offset: number; limit: number } } }).params.query;
    return {
      data: {
        query: {},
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
      "2026-03-02fixedCVE-2026-1libyang 2.1Highsonic · master · broadcomRun 2Run 3upgraded",
      "2026-03-02dismissedCVE-2026-9libyang 2.1Highsonic · master · broadcomRun 2—not-applicable",
    ]);
    const links = [...(rows[1]?.querySelectorAll("a") ?? [])].map((a) => a.getAttribute("href"));
    expect(links).toEqual([
      "/products/sonic/branches-and-tags/master/variants/broadcom/findings/CVE-2026-9/components/libyang?version=2.1",
      "/products/sonic/branches-and-tags/master/variants/broadcom/runs/2",
      "/decisions/11",
    ]);
    const files = [...mount.host().querySelectorAll(".screen-head a")].map((a) =>
      a.getAttribute("href"),
    );
    expect(files[0]).toContain("/v1/query/counted.csv?");
    expect(files[0]).toContain("through=2026-03-07");
  });

  it("names the upload each run read, a rescan, or the run alone", async () => {
    const read: CountedRow = { ...fixed, opened_upload: 7, closed_rescan: true };
    served([read, fixed], 2);
    mount.render(screen(<Counted />, countedAt(asked)));
    await settle();
    const rows = [...mount.host().querySelectorAll("tbody tr")];
    expect(rows.map((row) => row.textContent)).toEqual([
      "2026-03-02fixedCVE-2026-1libyang 2.1Highsonic · master · broadcomRun 2 · Upload 7Run 3 · Rescanupgraded",
      "2026-03-02fixedCVE-2026-1libyang 2.1Highsonic · master · broadcomRun 2Run 3upgraded",
    ]);
    const upload = [...(rows[0]?.querySelectorAll("a") ?? [])].find((a) =>
      a.textContent?.startsWith("Upload"),
    );
    expect(upload?.getAttribute("href")).toBe(
      "/products/sonic/branches-and-tags/master/variants/broadcom/uploads/7/changes",
    );
    const older = [...(rows[1]?.querySelectorAll("a") ?? [])].find(
      (a) => a.textContent === "Run 2",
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
      countedAt({ text: "q0", count: "moves", from: "2026-03-01", value: ["move:fixed"] }),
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
