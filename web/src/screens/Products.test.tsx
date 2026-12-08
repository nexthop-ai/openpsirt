// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { describe, expect, it } from "vitest";
import { Products } from "./Products";
import { answer, mounted, screen, serve, settle } from "../test/mount";
import { change, labeled, only, press } from "../test/controls";

const mount = mounted();

const person = (admin: boolean) => ({
  identity: "ana",
  name: "Ana",
  admin,
  kind: "person" as const,
  reach: [],
  outcomes: [],
});

const SONIC = {
  name: "sonic",
  display_name: "SONiC",
  branches: 2,
  tags: 1,
  variants: 3,
  open: 12,
  minimum_severity: "",
  pair_share: 0,
  pair_approvers: 0,
};

async function drawn(admin = true) {
  serve((path) => {
    if (path === "/v1/products") return { data: { items: [SONIC] } };
    if (path === "/v1/last-uploads") return { data: { items: [], quiet_after_days: 7 } };
    return undefined;
  });
  const writes = {
    post: answer("POST", () => ({ data: {} })),
    patch: answer("PATCH", () => ({ data: {} })),
    put: answer("PUT", () => ({ data: {} })),
    del: answer("DELETE", () => ({ data: {} })),
  };
  mount.render(screen(<Products who={person(admin)} />, "/products"));
  await settle();
  return writes;
}

const host = () => mount.host();

describe("the products an administrator manages", () => {
  it("sends a display name alone when the name was left as it was", async () => {
    const writes = await drawn();
    await press(host(), "Edit");
    change(labeled(host(), "Shown as"), "SONiC 2");
    await press(host(), "Save");
    await settle();
    const [path, init] = only(writes.patch);
    expect(path).toBe("/v1/products/{product}");
    expect(init.params?.path).toEqual({ product: "sonic" });
    expect(init.body).toEqual({ display_name: "SONiC 2" });
  });

  it("sends the new name when it changed", async () => {
    const writes = await drawn();
    await press(host(), "Edit");
    change(labeled(host(), "Name"), "sonic-os");
    await press(host(), "Save");
    await settle();
    expect(only(writes.patch)[1].body).toEqual({ name: "sonic-os", display_name: "SONiC" });
  });

  it("declares a product with no display name where none was typed", async () => {
    const writes = await drawn();
    await press(host(), "Add product");
    const drawer = host();
    change(labeled(drawer, "Name"), " edgeos ");
    const add = Array.from(drawer.querySelectorAll("button")).filter(
      (each) => each.textContent?.trim() === "Add product",
    );
    await act(async () => add.at(-1)?.click());
    await settle();
    expect(only(writes.post)[1].body).toEqual({ name: "edgeos", display_name: undefined });
  });

  it("sets the minimum severity picked", async () => {
    const writes = await drawn();
    change(
      host().querySelector<HTMLSelectElement>(
        'select[aria-label="What sonic considers worth triaging"]',
      ),
      "high",
    );
    await settle();
    const [path, init] = only(writes.put);
    expect(path).toBe("/v1/products/{product}/minimum-severity");
    expect(init.body).toEqual({ minimum_severity: "high" });
  });

  it("sends pair thresholds as numbers, and a blank one as the deployment's", async () => {
    const writes = await drawn();
    await press(host(), "deployment’s");
    change(
      host().querySelector<HTMLInputElement>(
        'input[aria-label="Share of sonic\'s agreements one pair may give, as a percentage"]',
      ),
      "40",
    );
    await press(host(), "Save");
    await settle();
    const [path, init] = only(writes.put);
    expect(path).toBe("/v1/products/{product}/pair-thresholds");
    expect(init.body).toEqual({ share: 40, approvers: 0 });
  });

  it("sends own packages one to a line, leaving blank lines out", async () => {
    const writes = await drawn();
    await press(host(), "none");
    change(
      host().querySelector<HTMLTextAreaElement>(
        'textarea[aria-label="Package identifier prefixes of sonic\'s own packages, one to a line"]',
      ),
      " pkg:deb/sonic/ \n\npkg:deb/debian/sonic-*",
    );
    await press(host(), "Save");
    await settle();
    const [path, init] = only(writes.put);
    expect(path).toBe("/v1/products/{product}/own-packages");
    expect(init.body).toEqual({ prefixes: ["pkg:deb/sonic/", "pkg:deb/debian/sonic-*"] });
  });

  it("opens the product's repository settings from its row", async () => {
    await drawn();
    const links = Array.from(host().querySelectorAll("a")).filter(
      (each) => each.textContent === "Repositories",
    );
    expect(links.map((each) => each.getAttribute("href"))).toEqual([
      "/products/sonic/repositories",
    ]);
  });

  it("retires the product the row names", async () => {
    const writes = await drawn();
    await press(host(), "Retire");
    await settle();
    expect(only(writes.del)[1].params?.path).toEqual({ product: "sonic" });
  });
});

describe("the products somebody else reads", () => {
  it("offers no control that changes a product", async () => {
    await drawn(false);
    expect(host().querySelector("select")).toBeNull();
    const words = Array.from(host().querySelectorAll("button")).map((each) => each.textContent);
    expect(words).not.toContain("Edit");
    expect(words).not.toContain("Retire");
    const links = Array.from(host().querySelectorAll("a")).map((each) => each.textContent);
    expect(links).not.toContain("Repositories");
    expect(host().textContent).toContain("deployment’s");
  });
});

describe("the products somebody holding a role on every product reads", () => {
  it("says no product is open, never that a role is missing", async () => {
    serve((path) => {
      if (path === "/v1/products") return { data: { items: [] } };
      if (path === "/v1/last-uploads") return { data: { items: [], quiet_after_days: 7 } };
      return undefined;
    });
    mount.render(screen(<Products who={{ ...person(false), everywhere: true }} />, "/products"));
    await settle();
    expect(host().textContent).toContain("No product is open.");
    expect(host().textContent).toContain("Your role reaches each product while it's open.");
    expect(host().textContent).not.toContain("An administrator grants a role");
  });

  it("tells somebody holding nothing that a role is granted", async () => {
    serve((path) => {
      if (path === "/v1/products") return { data: { items: [] } };
      if (path === "/v1/last-uploads") return { data: { items: [], quiet_after_days: 7 } };
      return undefined;
    });
    mount.render(screen(<Products who={person(false)} />, "/products"));
    await settle();
    expect(host().textContent).toContain(
      "An administrator grants a role before anything appears here.",
    );
  });
});
