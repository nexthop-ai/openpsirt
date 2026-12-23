// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { beforeEach, describe, expect, it } from "vitest";
import { belongTo } from "../app/drafts";
import { Component } from "./Component";
import { button, change, press } from "../test/controls";
import {
  accept,
  client,
  location,
  mounted,
  screen,
  serve,
  settle,
  watchInvalidations,
  type Sent,
} from "../test/mount";

const mount = mounted();

beforeEach(() => {
  window.localStorage.clear();
  belongTo("oidc:ana");
});

const PATTERN = "/products/:product/components/:component";

// One build shipping libnl at a version, with what is open there and the
// versions a scanner named as fixing it.
function build(branchOrTag: string, variant: string, version: string, upgrades: string[]) {
  return {
    branch_or_tag: branchOrTag,
    variant,
    version,
    source: "libnl",
    ecosystem: "deb",
    issues: 4,
    fixable: 3,
    packages: [{ name: "libnl", version, issues: 4 }],
    upgrades: upgrades.map((to) => ({ to, ordered: true, reached: 3 })),
  };
}

function serving(items: unknown[]) {
  serve((path) =>
    path === "/v1/products/{product}/components/{component}"
      ? { data: { items } }
      : { data: { items: [], total: 0 } },
  );
}

function chip(branchOrTag: string, variant: string): HTMLButtonElement {
  const found = Array.from(mount.host().querySelectorAll<HTMLButtonElement>("button.vchip")).find(
    (each) => each.textContent?.includes(branchOrTag) && each.textContent.includes(variant),
  );
  if (!found) throw new Error(`no release ${branchOrTag} ${variant}`);
  return found;
}

describe("the license of a component", () => {
  const drawn = async (license: object) => {
    const held = build("master", "broadcom", "3.7", []);
    serving([{ ...held, packages: [{ ...held.packages[0], ...license }] }]);
    mount.render(
      screen(
        <Component />,
        "/products/sonic/components/libnl?branch_or_tag=master&variant=broadcom&version=3.7",
        PATTERN,
      ),
    );
    await settle();
    const terms = Array.from(mount.host().querySelectorAll("dt"));
    const said = (term: string) =>
      terms.find((each) => each.textContent === term)?.nextElementSibling?.textContent;
    return { said };
  };

  it("stands in the SBOM's words with its SPDX name beside it", async () => {
    const { said } = await drawn({
      license: "Expat AND GPL",
      spdx_license: "MIT AND GPL",
      unlisted_licenses: ["GPL"],
    });
    expect(said("License")).toBe("Expat AND GPL");
    expect(said("SPDX license")).toBe("MIT AND GPL partly SPDX");
  });

  it("says when it has no SPDX name", async () => {
    const named = await drawn({ license: "GPL", spdx_license_absent: "no-spdx-name" });
    expect(named.said("SPDX license")).toBe("no SPDX name");
  });

  it("says nothing of an SPDX name where the SBOM states no license", async () => {
    const silent = await drawn({
      license_absent: "not-stated",
      spdx_license_absent: "not-stated",
    });
    expect(silent.said("License")).toBe("not stated");
    expect(silent.said("SPDX license")).toBeUndefined();
  });
});

describe("scheduling an upgrade of a component", () => {
  it("promises the version picked, for the releases left ticked, at the version on screen", async () => {
    serving([
      build("master", "broadcom", "3.7", ["3.9", "3.8"]),
      build("master", "mellanox", "3.7", ["3.9", "3.8"]),
      build("202411", "broadcom", "3.5", ["3.9"]),
    ]);
    const sent = accept(() => ({
      data: { decision_id: 9, occurrences: 2, issues: 2, waiting: false, held: false },
    }));
    const queries = client();
    const invalidated = watchInvalidations(queries);
    mount.render(
      screen(
        <Component />,
        "/products/sonic/components/libnl?branch_or_tag=master&variant=broadcom&version=3.7",
        PATTERN,
        queries,
      ),
    );
    await settle();
    expect(button(mount.host(), "Schedule for 2").disabled).toBe(true);
    act(() => chip("master", "mellanox").click());
    const offered = Array.from(mount.host().querySelectorAll<HTMLButtonElement>(".tomove button"));
    act(() => offered.find((each) => each.querySelector(".id")?.textContent === "3.8")?.click());
    change(mount.host().querySelector<HTMLInputElement>('input[type="date"]'), "2026-12-01");
    change(mount.host().querySelector("textarea"), "The packaged fix.");
    await press(mount.host(), "Schedule for 1");
    await settle();
    // The history's chart queries are posts too.
    const [path, init] = sent().filter(([each]) => each !== "/v1/query")[0] as Sent;
    expect(path).toBe("/v1/products/{product}/components/{component}/upgrade");
    expect(init).toEqual({
      params: { path: { product: "sonic", component: "libnl" } },
      body: {
        to: "3.8",
        version: "3.7",
        by: "2026-12-01",
        reasoning: "The packaged fix.",
        builds: [{ branch_or_tag: "master", variant: "broadcom" }],
      },
    });
    expect(mount.host().textContent).toContain("Recorded against 2 occurrences across 2 issues.");
    // A decision, so the queue and the proposer's own list move with it.
    expect(invalidated()).toEqual(
      expect.arrayContaining([
        "queue",
        "my-decisions",
        "holdings",
        "findings-by-component",
        "planned-upgrades",
        "build-planned-upgrades",
      ]),
    );
  });

  it("opens on the other version's own build when that version is picked", async () => {
    serving([
      build("master", "broadcom", "3.7", ["3.9"]),
      build("202411", "broadcom", "3.5", ["3.9"]),
    ]);
    mount.render(screen(<Component />, "/products/sonic/components/libnl", PATTERN));
    await settle();
    expect(mount.host().textContent).toContain("Shipped at 2 versions");
    const other = Array.from(mount.host().querySelectorAll("button")).find((each) =>
      each.textContent?.startsWith("3.5"),
    );
    act(() => other?.click());
    await settle();
    expect(location()).toContain("version=3.5");
    expect(location()).toContain("branch_or_tag=202411");
  });

  it("offers a decision rather than an empty form when nothing fixes it", async () => {
    serving([build("master", "broadcom", "3.7", [])]);
    mount.render(screen(<Component />, "/products/sonic/components/libnl", PATTERN));
    await settle();
    expect(mount.host().textContent).toContain("There is nothing to upgrade to");
    expect(() => button(mount.host(), "Schedule for 1")).toThrow();
  });

  it("says no build ships a name nothing carries", async () => {
    serving([]);
    mount.render(screen(<Component />, "/products/sonic/components/libnl", PATTERN));
    await settle();
    expect(mount.host().textContent).toContain("No build of this product ships it.");
  });
});

describe("what a component is", () => {
  function described(pkg: Record<string, string>) {
    const one = build("master", "broadcom", "1.5.89", []);
    serving([{ ...one, packages: [{ ...one.packages[0], ...pkg }] }]);
    mount.render(screen(<Component />, "/products/sonic/components/libnl", PATTERN));
  }

  function lines(): Element[] {
    const card = Array.from(mount.host().querySelectorAll(".card")).find((each) =>
      each.querySelector("h3")?.textContent?.startsWith("The package"),
    );
    return Array.from(card?.querySelectorAll(":scope > p.reading") ?? []);
  }

  it("shows the inventory's description where no index gave a summary", async () => {
    described({ description: "Intel Boot Agent <b>v1.5.89</b>" });
    await settle();
    const [line] = lines();
    // Somebody else's words, drawn as text.
    expect(line?.textContent).toBe("Intel Boot Agent <b>v1.5.89</b>");
    expect(line?.querySelector("b")).toBeNull();
    expect(line?.getAttribute("title")).toBe("As the inventory describes it");
  });

  it("shows the index's summary over the inventory's description", async () => {
    described({ summary: "Netlink library", description: "From the inventory" });
    await settle();
    expect(lines().map((each) => each.textContent)).toEqual(["Netlink library"]);
  });
});

describe("the component heading", () => {
  it("names the package type in plain words, with the type on hover", async () => {
    serving([build("master", "broadcom", "1.5.89", [])]);
    mount.render(screen(<Component />, "/products/sonic/components/libnl", PATTERN));
    await settle();
    const said = mount.host().querySelector(".screen-head .vchip[title='deb']");
    expect(said?.textContent).toBe("Debian");
  });
});
