// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { Compare } from "./Compare";
import { press, tick } from "../test/controls";
import { answer, mounted, screen, serve, settle } from "../test/mount";
import { answerTo, sentText } from "../test/textAnswers";
import { readerOf } from "../test/reach";

const mount = mounted();

const PATTERN = "/products/:product/compare";
const PAIR = "from=202411&from_variant=broadcom&to=master&to_variant=broadcom";

const comparison = {
  fixed: [{ vulnerability: "CVE-2026-1", component: "libnl", because: "upgraded" }],
  closed_not_fixed: [
    { vulnerability: "CVE-2026-2", component: "zlib", because: "unexplained", closed_by_run: 7 },
  ],
  newly_present: [],
  still_present: [
    { vulnerability: "CVE-2026-3", component: "curl", state: "agreed", outcome: "not-affected" },
    { vulnerability: "CVE-2026-4", component: "curl", state: "open" },
  ],
};

const READER = readerOf("sonic");

// The reads the screen makes, answered, and every one it asked for.
function serving(builds: { branch_or_tag: string; kind: string; variant: string }[] = []) {
  return serve((path) => {
    if (path === "/v1/session/me") return { data: READER };
    if (path === "/v1/products/{product}/comparison") return { data: comparison };
    if (path === "/v1/products/{product}/comparison/notes") return { data: "## Fixed\n" };
    if (path === "/v1/products/{product}/releases") return { data: { items: builds } };
    return { data: { items: [], total: 0 } };
  });
}

type Asked = [string, { params: { query?: Record<string, unknown> } }];

function queriesOf(spy: ReturnType<typeof serving>, path: string) {
  return (spy.mock.calls as unknown as Asked[])
    .filter(([each]) => each === path)
    .map(([, init]) => init.params.query);
}

describe("comparing two builds", () => {
  it("asks for the pair picked, public findings only, and draws each column", async () => {
    const spy = serving();
    mount.render(screen(<Compare />, `/products/sonic/compare?${PAIR}`, PATTERN));
    await settle();
    expect(queriesOf(spy, "/v1/products/{product}/comparison").at(-1)).toEqual({
      from: "202411",
      from_variant: "broadcom",
      to: "master",
      to_variant: "broadcom",
    });
    const counts = Array.from(mount.host().querySelectorAll(".col header .n")).map(
      (each) => each.textContent,
    );
    expect(counts).toEqual(["1", "1", "0", "2"]);
    expect(mount.host().textContent).toContain("the known vulnerability scan that stopped");
  });

  it("includes undisclosed findings only once asked to", async () => {
    const spy = serving();
    mount.render(screen(<Compare />, `/products/sonic/compare?${PAIR}`, PATTERN));
    await settle();
    await press(mount.host(), "Include undisclosed");
    await settle();
    expect(queriesOf(spy, "/v1/products/{product}/comparison").at(-1)).toMatchObject({
      include_undisclosed: true,
    });
  });

  it("writes release notes for the same question, and only when asked", async () => {
    const spy = serving();
    mount.render(screen(<Compare />, `/products/sonic/compare?${PAIR}`, PATTERN));
    await settle();
    expect(queriesOf(spy, "/v1/products/{product}/comparison/notes")).toEqual([]);
    await press(mount.host(), "Write release notes");
    await settle();
    expect(queriesOf(spy, "/v1/products/{product}/comparison/notes")).toEqual(
      queriesOf(spy, "/v1/products/{product}/comparison").slice(-1),
    );
    expect(mount.host().querySelector("pre.notes")?.textContent).toBe("## Fixed\n");
  });

  it("narrows what is unchanged to what nobody has agreed to", async () => {
    serving();
    mount.render(screen(<Compare />, `/products/sonic/compare?${PAIR}`, PATTERN));
    await settle();
    tick(mount.host(), "Only what nobody has agreed to");
    const still = mount.host().querySelector(".col.still");
    expect(still?.querySelector(".n")?.textContent).toBe("1");
    expect(still?.textContent).toContain("CVE-2026-4");
    expect(still?.textContent).not.toContain("CVE-2026-3");
  });

  it("asks nothing until two builds are picked", async () => {
    const spy = serving();
    mount.render(screen(<Compare />, "/products/sonic/compare", PATTERN));
    await settle();
    expect(mount.host().textContent).toContain("Pick two builds.");
    expect(queriesOf(spy, "/v1/products/{product}/comparison")).toEqual([]);
  });
});

describe("open findings by release", () => {
  const BUILDS = [
    { branch_or_tag: "master", kind: "branch", variant: "broadcom" },
    { branch_or_tag: "202411", kind: "tag", variant: "broadcom" },
  ];

  it("draws each release's builds in release order from one query, opening in the builder", async () => {
    serving(BUILDS);
    const sent = answer("POST", (path, init) =>
      path === "/v1/query"
        ? {
            data: answerTo(sentText(init), [
              { release: "202411", variant: "broadcom", severity: "high", open_issues: 4 },
            ]),
          }
        : undefined,
    );
    mount.render(screen(<Compare />, `/products/sonic/compare?${PAIR}`, PATTERN));
    await settle();
    expect(sent().map(([, init]) => sentText(init))).toEqual([
      "SELECT release, variant, severity, COUNT(DISTINCT product, issue, component) AS open_issues " +
        "FROM open_findings WHERE product = 'sonic' GROUP BY release, variant, severity ORDER BY release",
    ]);
    expect(mount.host().textContent).toContain("Open findings by release");
    const opened = [...mount.host().querySelectorAll<HTMLAnchorElement>("a")].find(
      (link) => link.textContent === "Open in builder",
    );
    expect(new URL(opened?.href ?? "", "http://here").searchParams.get("q")).toContain(
      "ORDER BY release",
    );
  });

  it("is not drawn for a product with no tag, which has no release", async () => {
    serving([
      { branch_or_tag: "master", kind: "branch", variant: "broadcom" },
      { branch_or_tag: "master", kind: "branch", variant: "mellanox" },
    ]);
    mount.render(screen(<Compare />, `/products/sonic/compare?${PAIR}`, PATTERN));
    await settle();
    expect(mount.host().textContent).not.toContain("Open findings by release");
  });
});
