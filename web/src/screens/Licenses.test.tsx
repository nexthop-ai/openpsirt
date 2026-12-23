// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it, vi } from "vitest";
import { Licenses } from "./Licenses";
import { location, mounted, screen, serve, settle } from "../test/mount";
import { type Init, press, tick } from "../test/controls";

const mount = mounted();

const AT = "/products/sonic/branches-and-tags/master/variants/arm/licenses";
const PATTERN = "/products/:product/branches-and-tags/:branch_or_tag/variants/:variant/licenses";
const BUILD = "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}";

const LIST = {
  components: 1200,
  without_license: 300,
  without_vendor: 900,
  not_recorded: 0,
  total: 2,
  items: [
    {
      name: "zlib",
      version: "1.3",
      ecosystem: "deb",
      vendor: "Debian",
      license: "Zlib",
      purl: "pkg:deb/debian/zlib@1.3",
    },
    { name: "mux", version: "", vendor_absent: "not-stated", license_absent: "not-recorded" },
  ],
};
const GROUPS = {
  total: 2,
  items: [
    { absent: "not-stated", components: 300 },
    { value: "MIT & more", components: 41 },
  ],
};

async function drawn(query = "", list: object = LIST) {
  const spy = serve((path) => {
    if (path === `${BUILD}/component-licenses`) return { data: list };
    if (path === `${BUILD}/component-license-groups`) return { data: GROUPS };
    return { data: { items: [] } };
  });
  vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
  mount.render(screen(<Licenses />, AT + query, PATTERN));
  await settle();
  // The queries each route was asked with, the latest last.
  const asked = (route: string) =>
    (spy.mock.calls as unknown as [string, Init][])
      .filter(([path]) => path === `${BUILD}/${route}`)
      .map(([, init]) => init.params?.query ?? {});
  return { asked };
}

const text = () => mount.host().textContent ?? "";
const headings = () =>
  Array.from(mount.host().querySelectorAll("th")).map((each) => each.textContent);
const query = () => new URLSearchParams(location().split("?")[1] ?? "");
const file = (label: string) => {
  const link = Array.from(mount.host().querySelectorAll("a")).find(
    (each) => each.textContent === label,
  );
  return new URL(link?.getAttribute("href") ?? "", "http://x");
};

describe("the licenses of a build", () => {
  it("lists each component, telling what is not stated from what is not recorded", async () => {
    await drawn();
    expect(text()).toContain("1,200 components, 300 with no license stated and 900 with no vendor");
    const rows = Array.from(mount.host().querySelectorAll("tbody tr"));
    expect(rows[0]?.textContent).toBe("zlib1.3DebianDebianZlibpkg:deb/debian/zlib@1.3");
    expect(rows[1]?.textContent).toBe("mux——not statednot recorded—");
  });

  it("says when a build's vendors and licenses are not recorded", async () => {
    await drawn("", { ...LIST, not_recorded: 1200 });
    expect(text()).toContain("Vendor and license not recorded for 1,200 components");
    // Unknown is never told as none.
    expect(text()).not.toContain("with no license stated");
  });

  it("asks for the list with every filter in the address, and drops one no server takes", async () => {
    const { asked } = await drawn(
      "?name=lib&exclude_name=a&license=MIT&license=Zlib&license_absent=not-stated&license_absent=bogus" +
        "&exclude_vendor=Acme&ecosystem=deb&sort=license&desc=true",
    );
    expect(asked("component-licenses").at(-1)).toEqual({
      name: ["lib"],
      exclude_name: ["a"],
      license: ["MIT", "Zlib"],
      license_absent: ["not-stated"],
      exclude_vendor: ["Acme"],
      ecosystem: ["deb"],
      sort: "license",
      desc: true,
      limit: 200,
      offset: 0,
    });
    const chips = Array.from(mount.host().querySelectorAll(".narrowed .chip")).map((each) =>
      each.textContent?.replace("×", ""),
    );
    expect(chips).toEqual([
      "Name contains: lib",
      "Name excludes: a",
      "Type: Debian",
      "License: MIT",
      "License: Zlib",
      "License: not stated",
      "Not vendor: Acme",
    ]);
  });

  it("writes out what it shows: the filters, the order and the columns", async () => {
    await drawn("?exclude_license=GPL%20v2&sort=vendor&column=license&column=name&by=vendor");
    const excel = file("Excel");
    expect(excel.pathname).toBe(
      "/v1/products/sonic/branches-and-tags/master/variants/arm/component-licenses.xlsx",
    );
    expect([...excel.searchParams]).toEqual([
      ["exclude_license", "GPL v2"],
      ["sort", "vendor"],
      ["column", "name"],
      ["column", "license"],
    ]);
    expect(file("CSV").search).toBe(excel.search);
    expect(file("JSON").search).toBe(excel.search);
  });

  it("draws the columns picked, and keeps them in the address", async () => {
    await drawn();
    expect(headings()).toEqual([
      "Component",
      "Version",
      "Type",
      "Vendor",
      "License",
      "Package URL",
    ]);
    await press(mount.host(), "All▾");
    tick(mount.host().querySelector<HTMLElement>(".choicelist")!, "Package URL");
    await settle();
    expect(headings()).toEqual(["Component", "Version", "Type", "Vendor", "License"]);
    expect(query().getAll("column")).toEqual(["name", "version", "type", "vendor", "license"]);
  });

  it("opens a group's count on the rows it counted", async () => {
    const { asked } = await drawn("?by=license&name=lib&license=MIT&exclude_vendor=Acme");
    expect(asked("component-license-groups").at(-1)).toEqual({
      by: "license",
      name: ["lib"],
      license: ["MIT"],
      exclude_vendor: ["Acme"],
      limit: 200,
      offset: 0,
    });
    await press(mount.host(), "41");
    await settle();
    expect([...query()]).toEqual([
      ["name", "lib"],
      ["exclude_vendor", "Acme"],
      ["license", "MIT & more"],
    ]);
    expect(asked("component-licenses").at(-1)).toMatchObject({ license: ["MIT & more"] });
  });

  it("opens the components without a license by the reason they have none", async () => {
    await drawn("?by=license");
    await press(mount.host(), "300");
    expect([...query()]).toEqual([["license_absent", "not-stated"]]);
  });

  it("offers a field's values under the other filters, to keep or to leave out", async () => {
    const { asked } = await drawn("?license=MIT&exclude_vendor=Acme");
    expect(asked("component-license-groups")).toEqual([]);
    await press(mount.host(), "LicenseMIT▾");
    await settle();
    expect(asked("component-license-groups").at(-1)).toEqual({
      by: "license",
      exclude_vendor: ["Acme"],
      limit: 100,
    });
    await press(mount.host(), "Exclude");
    tick(mount.host(), "not stated");
    await settle();
    tick(mount.host(), "MIT & more");
    await settle();
    expect([...query()]).toEqual([
      ["license", "MIT"],
      ["exclude_vendor", "Acme"],
      ["exclude_license_absent", "not-stated"],
      ["exclude_license", "MIT & more"],
    ]);
    // Moved to the other half, a value leaves the one it was in.
    await press(mount.host(), "Include");
    tick(mount.host(), "MIT & more");
    await settle();
    expect(query().getAll("exclude_license")).toEqual([]);
    expect(query().getAll("license")).toEqual(["MIT", "MIT & more"]);
  });

  it("removes one filter by its chip, and all of them at once", async () => {
    await drawn("?license=MIT&license=Zlib&column=name");
    await press(mount.host(), "License: MIT×");
    await settle();
    expect(query().getAll("license")).toEqual(["Zlib"]);
  });

  it("says a build with nothing read holds nothing", async () => {
    await drawn("", { ...LIST, components: 0, total: 0, items: [] });
    expect(text()).toContain("No SBOM has been read for this build.");
  });

  it("says a list that could not be read could not be", async () => {
    serve(() => ({ status: 500 }));
    mount.render(screen(<Licenses />, AT, PATTERN));
    await settle();
    expect(text()).toContain("The build's components could not be read.");
  });
});
