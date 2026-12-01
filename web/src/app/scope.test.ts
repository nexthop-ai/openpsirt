// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { beforeEach, describe, expect, it } from "vitest";
import { ROUTES } from "./routes";
import {
  findingsPath,
  needsBuild,
  onFindings,
  remember,
  rescoped,
  scopeAt,
  scopeQuery,
} from "./scope";

const BUILD = "/products/sonic/branches-and-tags/master/variants/broadcom";

describe("which screens need a whole build", () => {
  it("keeps the screens that are about a way down", () => {
    // Each of these exists for one build and no other, because there is no
    // dependency graph across branches.
    expect(needsBuild(`${BUILD}/dependencies`)).toBe(true);
    expect(needsBuild(`${BUILD}/dependencies/libnl-3-200/decide`)).toBe(true);
    expect(needsBuild(`${BUILD}/uploads`)).toBe(true);
    // What one upload changed is that upload's, and an upload is one build's.
    expect(needsBuild(`${BUILD}/uploads/4/changes`)).toBe(true);
    expect(needsBuild(`${BUILD}/findings/CVE-2026-1/components/libnl-3-200`)).toBe(true);
  });

  it("lets the findings list take whatever is selected", () => {
    // A build's list when given a build, and every build's under the product
    // when not, so it has an answer for a partial scope.
    expect(needsBuild(`${BUILD}/findings`)).toBe(false);
    expect(needsBuild("/products/sonic/findings")).toBe(false);
    expect(onFindings(`${BUILD}/findings`)).toBe(true);
    expect(onFindings("/products/sonic/findings")).toBe(true);
    expect(onFindings(`${BUILD}/dependencies`)).toBe(false);
  });
});

describe("where a selection's findings live", () => {
  it("keeps a whole build on the address its other screens share", () => {
    expect(findingsPath({ product: "sonic", branch_or_tag: "master", variant: "broadcom" })).toBe(
      `${BUILD}/findings`,
    );
  });

  it("carries the levels that are set, and only those", () => {
    expect(findingsPath({ product: "sonic" })).toBe("/products/sonic/findings");
    expect(findingsPath({ product: "sonic", branch_or_tag: "master" })).toBe(
      "/products/sonic/findings?branch_or_tag=master",
    );
    // The levels are independent: a variant across every branch is a real
    // question rather than a mistake.
    expect(findingsPath({ product: "sonic", variant: "broadcom" })).toBe(
      "/products/sonic/findings?variant=broadcom",
    );
  });

  it("escapes what somebody named", () => {
    expect(findingsPath({ product: "a/b", branch_or_tag: "release 1.0" })).toBe(
      "/products/a%2Fb/findings?branch_or_tag=release+1.0",
    );
  });

  it("spans every product when none is picked", () => {
    expect(findingsPath({})).toBe("/findings");
  });

  it("keeps a filter apart from the levels the address already carries", () => {
    const overdue = { running: "overdue" };
    expect(findingsPath({ product: "sonic", branch_or_tag: "master" }, false, overdue)).toBe(
      "/products/sonic/findings?branch_or_tag=master&running=overdue",
    );
    expect(findingsPath({ product: "sonic" }, false, overdue)).toBe(
      "/products/sonic/findings?running=overdue",
    );
    expect(
      findingsPath(
        { product: "sonic", branch_or_tag: "master", variant: "broadcom" },
        false,
        overdue,
      ),
    ).toBe(`${BUILD}/findings?running=overdue`);
    expect(findingsPath({}, false, overdue)).toBe("/findings?running=overdue");
  });

  it("reads a filter back as its own parameter on a partial scope", () => {
    const path = findingsPath({ product: "sonic", variant: "broadcom" }, true, { open_for: "7" });
    const asked = new URLSearchParams(path.slice(path.indexOf("?")));
    expect(asked.get("variant")).toBe("broadcom");
    expect(asked.get("open_for")).toBe("7");
    expect(asked.get("planned")).toBe("either");
  });
});

// Every address the router answers under one product, with that product in it.
// A pattern ending in a wildcard forwards whatever it matches, so it names no
// one address.
const UNDER = Object.values(ROUTES)
  .filter((pattern) => pattern.startsWith("/products/:product") && !pattern.endsWith("*"))
  .map((pattern) =>
    pattern.replace(/:([a-z]+)/g, (_, name) => (name === "product" ? "sonic" : name)),
  );

describe("an address that names a product", () => {
  it("is the authority for the product in the scope bar", () => {
    expect(UNDER.length, "no address under a product was found").toBeGreaterThan(0);
    for (const path of UNDER) {
      expect(scopeAt(path, "")?.product, path).toBe("sonic");
    }
  });

  it("keeps the branch and variant remembered for the same product where it names none", () => {
    const kept = { product: "sonic", branch_or_tag: "master", variant: "broadcom" };
    expect(scopeAt("/products/sonic/components/openssl", "", kept)).toEqual(kept);
    expect(scopeAt("/products/sonic/vulnerability-reports", "", kept)).toEqual(kept);
    // Another product's branch is not this one's.
    expect(scopeAt("/products/gnmi/components/openssl", "", kept)).toEqual({ product: "gnmi" });
  });

  it("keeps each level the address does not name, and takes each one it does", () => {
    const kept = { product: "sonic", branch_or_tag: "master", variant: "broadcom" };
    expect(scopeAt("/products/sonic", "", kept)).toEqual(kept);
    expect(scopeAt("/products/sonic/branches-and-tags", "", kept)).toEqual(kept);
    expect(scopeAt("/products/sonic/branches-and-tags/master", "", kept)).toEqual(kept);
    // A variant belongs to the branch it was built on.
    expect(scopeAt("/products/sonic/branches-and-tags/release", "", kept)).toEqual({
      product: "sonic",
      branch_or_tag: "release",
    });
    expect(
      scopeAt("/products/sonic/branches-and-tags/release/variants/x86/uploads", "", kept),
    ).toEqual({ product: "sonic", branch_or_tag: "release", variant: "x86" });
    // Another product's branch and variant are not this one's.
    expect(scopeAt("/products/gnmi/branches-and-tags/release", "", kept)).toEqual({
      product: "gnmi",
      branch_or_tag: "release",
    });
  });

  it("moves to the product picked in its place", () => {
    for (const path of UNDER) {
      const to = { product: "gnmi", branch_or_tag: "master", variant: "broadcom" };
      const next = rescoped(path, to);
      expect(next, path).not.toBeNull();
      expect(next?.startsWith("/products/gnmi"), `${path} went to ${next}`).toBe(true);
    }
  });
});

describe("changing scope stays on the screen", () => {
  it("swaps the build under a build-scoped screen", () => {
    expect(
      rescoped(`${BUILD}/dependencies`, {
        product: "sonic",
        branch_or_tag: "202411",
        variant: "mellanox",
      }),
    ).toBe("/products/sonic/branches-and-tags/202411/variants/mellanox/dependencies");
  });

  it("lands a run or an inventory's changes on the new build's uploads", () => {
    const to = { product: "sonic", branch_or_tag: "master", variant: "mellanox" };
    const there = "/products/sonic/branches-and-tags/master/variants/mellanox/uploads";
    expect(rescoped(`${BUILD}/runs/7`, to)).toBe(there);
    expect(rescoped(`${BUILD}/uploads/9/changes`, to)).toBe(there);
  });

  it("keeps a segment that carries an escaped slash as one segment", () => {
    const tail = "/findings/CVE-1/components/github.com%2Fsirupsen%2Flogrus";
    expect(
      rescoped(`/products/sonic/branches-and-tags/master/variants/broadcom${tail}`, {
        product: "sonic",
        branch_or_tag: "202411",
        variant: "mellanox",
      }),
    ).toBe(`/products/sonic/branches-and-tags/202411/variants/mellanox${tail}`);
  });

  it("narrows the wider list onto the build it was given", () => {
    expect(
      rescoped("/products/sonic/findings", {
        product: "sonic",
        branch_or_tag: "master",
        variant: "broadcom",
      }),
    ).toBe(`${BUILD}/findings`);
  });

  it("moves between the security testing queue across products and one product's", () => {
    expect(rescoped("/code-findings", { product: "sonic" })).toBe("/products/sonic/code-findings");
    expect(
      rescoped("/code-findings", { product: "sonic", branch_or_tag: "master", variant: "x86" }),
    ).toBe("/products/sonic/code-findings?branch_or_tag=master&variant=x86");
    expect(rescoped("/code-findings", {})).toBe(null);
    expect(rescoped("/products/sonic/code-findings", {})).toBe("/code-findings");
  });

  it("leaves anything else where it is", () => {
    expect(
      rescoped("/review-queue", { product: "sonic", branch_or_tag: "master", variant: "broadcom" }),
    ).toBe(null);
  });

  it("rewrites the address on the screens whose path names the product", () => {
    // Staying put on these is not staying put: the path re-supplies the old
    // product, which overwrites the choice that was just made.
    expect(rescoped("/products/sonic", { product: "gnmi" })).toBe("/products/gnmi");
    expect(rescoped("/products/sonic/branches-and-tags", { product: "gnmi" })).toBe(
      "/products/gnmi/branches-and-tags",
    );
    expect(rescoped("/products/sonic/variants", { product: "gnmi" })).toBe(
      "/products/gnmi/variants",
    );
    expect(rescoped("/products/sonic/comparison", { product: "gnmi" })).toBe(
      "/products/gnmi/comparison",
    );
  });

  it("drops what belonged to the product that was there", () => {
    // A branch is one product's, so it cannot carry across to another; the
    // address falls back to the new product's branch list.
    expect(rescoped("/products/sonic/branches-and-tags/master", { product: "gnmi" })).toBe(
      "/products/gnmi/branches-and-tags",
    );
    // A component is the same: it exists in one product's builds.
    expect(rescoped("/products/sonic/components/libnl-3-200", { product: "gnmi" })).toBe(
      "/products/gnmi",
    );
    // A branch that is part of the new selection is kept.
    expect(
      rescoped("/products/sonic/branches-and-tags/master", {
        product: "gnmi",
        branch_or_tag: "202411",
      }),
    ).toBe("/products/gnmi/branches-and-tags/202411");
  });

  it("sends every product to the catalog", () => {
    expect(rescoped("/products/sonic", {})).toBe("/products");
    expect(rescoped("/products/sonic/branches-and-tags/master", {})).toBe("/products");
  });

  it("stays put where the address already names what was chosen", () => {
    expect(rescoped("/products/sonic", { product: "sonic" })).toBe(null);
    expect(
      rescoped("/products/sonic/branches-and-tags/master", {
        product: "sonic",
        branch_or_tag: "master",
      }),
    ).toBe(null);
  });

  it("escapes a product somebody named with a slash in it", () => {
    expect(rescoped("/products/sonic", { product: "a/b" })).toBe("/products/a%2Fb");
  });

  it("refuses a partial selection on a screen that exists for one build", () => {
    // A screen about a way down has no answer for "every branch", so there is
    // nowhere to land.
    expect(rescoped(`${BUILD}/dependencies`, { product: "sonic" })).toBe(null);
  });
});

// The parameters every narrowed screen sends, straight into a request. A level
// that cannot stand alone leaking into the query is a refusal from the server
// for a selection nobody can make in the interface.
describe("the selection as a request", () => {
  it("sends nothing at all where nothing is selected", () => {
    expect(scopeQuery({})).toEqual({});
  });

  it("drops a level that cannot stand without the one above it", () => {
    // A branch or a variant without a product is refused by the server rather
    // than guessed at, so sending one turns a selection nobody can make into
    // an error somebody has to read.
    expect(scopeQuery({ branch_or_tag: "master" })).toEqual({});
    expect(scopeQuery({ variant: "broadcom" })).toEqual({});
    expect(scopeQuery({ branch_or_tag: "master", variant: "broadcom" })).toEqual({});
  });

  it("sends each level that is selected, and no level that is not", () => {
    expect(scopeQuery({ product: "sonic" })).toEqual({ product: "sonic" });
    // A variant without a branch is a real selection: the same hardware
    // across every release.
    expect(scopeQuery({ product: "sonic", variant: "broadcom" })).toEqual({
      product: "sonic",
      variant: "broadcom",
    });
    expect(scopeQuery({ product: "sonic", branch_or_tag: "master", variant: "broadcom" })).toEqual({
      product: "sonic",
      branch_or_tag: "master",
      variant: "broadcom",
    });
  });
});

describe("what is remembered about where somebody is working", () => {
  beforeEach(() => {
    window.sessionStorage.clear();
  });

  it("keeps the selection for the tab rather than for the browser", () => {
    // The session store, not the local one: it is where somebody is working
    // right now rather than a preference, and a second tab looking at another
    // product must not drag the first one with it.
    remember({ product: "sonic", branch_or_tag: "master" });
    expect(window.localStorage.getItem("openpsirt.scope")).toBeNull();
    expect(JSON.parse(window.sessionStorage.getItem("openpsirt.scope") ?? "null")).toEqual({
      product: "sonic",
      branch_or_tag: "master",
    });
  });

  it("survives a browser that refuses storage", () => {
    // A browser that will not keep it still works; it just forgets. Throwing
    // here would take a screen down over a preference.
    const kept = window.sessionStorage.setItem;
    window.sessionStorage.setItem = () => {
      throw new Error("storage is off");
    };
    expect(() => remember({ product: "sonic" })).not.toThrow();
    window.sessionStorage.setItem = kept;
  });
});
