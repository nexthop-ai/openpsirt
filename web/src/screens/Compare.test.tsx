// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { Compare } from "./Compare";
import { press, tick } from "../test/controls";
import { answer, mounted, screen, serve, settle } from "../test/mount";
import { answerTo, sentText } from "../test/textAnswers";
import { readerOf } from "../test/reach";
import { queryText } from "../ui/queryText";
import { CATALOG } from "../test/queryCatalog";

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
function serving(
  builds: { branch_or_tag: string; kind: string; variant: string }[] = [],
  catalog = CATALOG,
) {
  return serve((path) => {
    if (path === "/v1/session/me") return { data: READER };
    if (path === "/v1/query/catalog") return { data: catalog };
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

  // A query as sent, text or tree, written as text.
  const asked = (init: unknown) =>
    sentText(init) || queryText((init as { body: Parameters<typeof queryText>[0] }).body);

  // The latest releases with something open, newest first, then the chart's
  // own query for those releases by name.
  const releasesAnswered = (tags: string[]) =>
    answer("POST", (path, init) => {
      if (path !== "/v1/query") return undefined;
      const text = asked(init);
      return {
        data: text.includes("variant")
          ? answerTo(text, [
              { release: "202411", variant: "broadcom", severity: "high", open_issues: 4 },
            ])
          : answerTo(
              text,
              tags.map((tag) => ({ release: tag, severity: "high", issues_at_components: 1 })),
            ),
      };
    });

  it("names no more releases than one filter of a query may", async () => {
    serving(BUILDS, { ...CATALOG, limits: { ...CATALOG.limits, filter_values: 1 } });
    const sent = releasesAnswered(["202411", "202405"]);
    mount.render(screen(<Compare />, `/products/sonic/compare?${PAIR}`, PATTERN));
    await settle();
    expect(sent().map(([, init]) => asked(init))[1]).toContain("AND release = '202411' GROUP BY");
    expect(mount.host().textContent).not.toContain("could not be read");
  });

  it("draws the latest releases with something open, by name, in release order, opening in the builder", async () => {
    serving(BUILDS);
    const sent = releasesAnswered(["202411", "202405"]);
    mount.render(screen(<Compare />, `/products/sonic/compare?${PAIR}`, PATTERN));
    await settle();
    expect(sent().map(([, init]) => asked(init))).toEqual([
      "SELECT release, severity, COUNT(DISTINCT product, issue, component) FROM open_findings " +
        "WHERE product = 'sonic' GROUP BY release, severity ORDER BY release DESC",
      "SELECT release, variant, severity, COUNT(DISTINCT product, issue, component) AS open_issues " +
        "FROM open_findings WHERE product = 'sonic' AND release IN ('202405', '202411') " +
        "GROUP BY release, variant, severity ORDER BY release",
    ]);
    expect(mount.host().textContent).toContain("Open findings by release");
    const opened = [...mount.host().querySelectorAll<HTMLAnchorElement>("a")].find(
      (link) => link.textContent === "Open in builder",
    );
    expect(new URL(opened?.href ?? "", "http://here").searchParams.get("q")).toContain(
      "ORDER BY release",
    );
  });

  it("is not drawn for a product with no release holding anything open", async () => {
    serving(BUILDS);
    releasesAnswered([]);
    mount.render(screen(<Compare />, `/products/sonic/compare?${PAIR}`, PATTERN));
    await settle();
    expect(mount.host().textContent).not.toContain("Open findings by release");
  });
});
