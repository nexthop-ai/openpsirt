// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { Link } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { Licenses } from "./Licenses";
import { location, mounted, screen, serve, settle } from "../test/mount";
import { button, change, type Init, press, tick } from "../test/controls";

const mount = mounted();

const AT = "/products/sonic/branches-and-tags/master/variants/arm/licenses";
const PATTERN = "/products/:product/branches-and-tags/:branch_or_tag/variants/:variant/licenses";
const BUILD = "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}";

const LIST = {
  components: 1200,
  without_license: 300,
  without_vendor: 900,
  not_recorded: 0,
  without_spdx_license: 0,
  partly_spdx_license: 0,
  total: 2,
  items: [
    {
      name: "zlib",
      version: "1.3",
      ecosystem: "deb",
      vendor: "Debian",
      license: "zlib license",
      spdx_license: "Zlib",
      purl: "pkg:deb/debian/zlib@1.3",
    },
    {
      name: "mux",
      version: "",
      vendor_absent: "not-stated",
      license_absent: "not-recorded",
      spdx_license_absent: "not-recorded",
    },
  ],
};
const GROUPS = {
  total: 2,
  items: [
    { absent: "not-stated", components: 300 },
    { value: "MIT & more", components: 41 },
  ],
};

// The screen beside what a person moves on to: the scope picker's other build,
// a link asking this one something else, and the next control along.
const BESIDE = (
  <>
    <Licenses />
    <Link to={AT.replace("master", "v1")}>another build</Link>
    <Link to={`${AT}?license=MIT`}>another question</Link>
    <button type="button">the next control</button>
  </>
);
const follow = async (link: string) => {
  const found = Array.from(mount.host().querySelectorAll("a")).find(
    (each) => each.textContent === link,
  );
  await act(async () => found?.click());
  await settle();
};

const TYPES = {
  total: 3,
  items: [
    { value: "deb", components: 700 },
    { value: "pypi", components: 90 },
    { absent: "not-stated", components: 12 },
  ],
};
const offered = () =>
  Array.from(mount.host().querySelectorAll(".valuepicker .check")).map(
    (each) => each.querySelector("span")?.textContent,
  );

async function drawn(query = "", list: object = LIST, groups: object = GROUPS) {
  const spy = serve((path) => {
    if (path === `${BUILD}/component-licenses`) return { data: list };
    if (path === `${BUILD}/component-license-groups`) return { data: groups };
    return { data: { items: [] } };
  });
  vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
  mount.render(screen(BESIDE, AT + query, PATTERN));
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
    expect(text()).toContain("1,200 components: 300 with no license stated, 900 with no vendor");
    const rows = Array.from(mount.host().querySelectorAll("tbody tr"));
    expect(rows[0]?.textContent).toBe(
      "zlib1.3DebianDebianzlib licenseZlibFullpkg:deb/debian/zlib@1.3",
    );
    expect(rows[1]?.textContent).toBe("mux——not statednot recordednot recorded——");
  });

  it("says when a build's vendors and licenses are not recorded", async () => {
    await drawn("", { ...LIST, not_recorded: 1200 });
    expect(text()).toContain("Vendor and license not recorded for 1,200 components");
    // The SBOM at hand is not advice: sent again, it is not read.
    expect(text()).toContain("the same file again does not");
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
      "SBOM license: MIT",
      "SBOM license: Zlib",
      "SBOM license: not stated",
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
      "SBOM license",
      "SPDX license",
      "SPDX match",
      "Package URL",
    ]);
    await press(mount.host(), "All▾");
    tick(mount.host().querySelector<HTMLElement>(".choicelist")!, "Package URL");
    await settle();
    expect(headings()).toEqual([
      "Component",
      "Version",
      "Type",
      "Vendor",
      "SBOM license",
      "SPDX license",
      "SPDX match",
    ]);
    expect(query().getAll("column")).toEqual([
      "name",
      "version",
      "type",
      "vendor",
      "license",
      "spdx_license",
      "spdx_match",
    ]);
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

  it("offers a field's values under every filter but its own", async () => {
    const { asked } = await drawn(
      "?license=MIT&license_absent=not-stated&exclude_license=GPL" +
        "&exclude_license_absent=not-recorded&exclude_vendor=Acme",
    );
    await press(mount.host(), "SBOM licenseMIT +3▾");
    await settle();
    expect(asked("component-license-groups").at(-1)).toEqual({
      by: "license",
      exclude_vendor: ["Acme"],
      limit: 100,
    });
  });

  it("offers SPDX licenses under every filter but their own, searched on the server", async () => {
    const { asked } = await drawn(
      "?spdx_license=MIT&spdx_license_absent=no-spdx-name&exclude_spdx_license=ISC" +
        "&exclude_spdx_license_absent=not-stated&license=Expat&license_contains=MIT",
    );
    await press(mount.host(), "SPDX licenseMIT +3▾");
    await settle();
    const others = {
      by: "spdx_license",
      license: ["Expat"],
      license_contains: ["MIT"],
      limit: 100,
    };
    expect(asked("component-license-groups").at(-1)).toEqual(others);
    change(
      mount.host().querySelector<HTMLInputElement>('[aria-label="Search SPDX license"]'),
      "no spdx",
    );
    await settle();
    expect(asked("component-license-groups").at(-1)).toEqual({ ...others, search: "no spdx" });
  });

  it("offers a field's values to keep or to leave out", async () => {
    const { asked } = await drawn("?license=MIT&exclude_vendor=Acme");
    expect(asked("component-license-groups")).toEqual([]);
    await press(mount.host(), "SBOM licenseMIT▾");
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
    await drawn("?license=MIT&license=Zlib&exclude_name=a&vendor_absent=not-stated&column=name");
    await press(mount.host(), "SBOM license: MIT×");
    await settle();
    expect(query().getAll("license")).toEqual(["Zlib"]);
    await press(mount.host(), "Clear all 3 filters");
    await settle();
    // The columns are no filter.
    expect([...query()]).toEqual([["column", "name"]]);
  });

  it("removes every license filter at once, whichever name it asks by", async () => {
    await drawn(
      "?license_contains=GPL-3.0&exclude_license_contains=ISC&spdx_license=MIT" +
        "&spdx_license_absent=no-spdx-name&exclude_spdx_license=Zlib" +
        "&exclude_spdx_license_absent=not-stated&by=vendor",
    );
    await press(mount.host(), "Clear all 6 filters");
    await settle();
    expect([...query()]).toEqual([["by", "vendor"]]);
  });

  it("goes back to the first page when a license is asked for by name", async () => {
    const { asked } = await drawn("", { ...LIST, total: 1000 });
    for (const label of ["License contains", "License excludes"]) {
      await press(mount.host(), "Next");
      await settle();
      expect(asked("component-licenses").at(-1)).toMatchObject({ offset: 200 });
      const box = Array.from(mount.host().querySelectorAll("label"))
        .find((each) => each.textContent?.startsWith(label))
        ?.querySelector<HTMLInputElement>("input");
      expect(box?.maxLength).toBe(191);
      change(box ?? null, "Apache License, Version 2.0");
      act(() => {
        box?.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
      });
      await settle();
      expect(asked("component-licenses").at(-1)).toMatchObject({ offset: 0 });
    }
    expect([...query()]).toEqual([
      ["license_contains", "Apache License, Version 2.0"],
      ["exclude_license_contains", "Apache License, Version 2.0"],
    ]);
  });

  it("finds a type by what it is called here, and by its own word", async () => {
    const { asked } = await drawn("", LIST, TYPES);
    await press(mount.host(), "TypeAny▾");
    await settle();
    const search = () => mount.host().querySelector<HTMLInputElement>('input[type="search"]');
    expect(offered()).toEqual(["Debian", "Python", "not stated"]);
    change(search(), "PYTH");
    expect(offered()).toEqual(["Python"]);
    change(search(), "pypi");
    expect(offered()).toEqual(["Python"]);
    change(search(), "not st");
    expect(offered()).toEqual(["not stated"]);
    // The server knows no type by its name here, so it is never asked to look.
    expect(asked("component-license-groups")).toEqual([{ by: "ecosystem", limit: 500 }]);
  });

  it("works its pickers from the keyboard", async () => {
    await drawn("", LIST, TYPES);
    const trigger = button(mount.host(), "TypeAny▾");
    const list = () => mount.host().querySelector(".valuepicker");
    const at = () => document.activeElement;
    const key = (name: string) =>
      act(() => {
        at()?.dispatchEvent(new KeyboardEvent("keydown", { key: name, bubbles: true }));
      });
    const boxes = () =>
      Array.from(mount.host().querySelectorAll<HTMLInputElement>(".valuepicker .check input"));
    act(() => trigger.focus());
    key("ArrowDown");
    await settle();
    expect(at()?.getAttribute("aria-label")).toBe("Search type");
    key("ArrowDown");
    expect(at()).toBe(boxes()[0]);
    key("ArrowUp");
    expect(at()).toBe(boxes()[2]);
    key("Home");
    expect(at()).toBe(boxes()[0]);
    key("End");
    expect(at()).toBe(boxes()[2]);
    // One stop for Tab, which is the value last reached.
    expect(boxes().map((each) => each.tabIndex)).toEqual([-1, -1, 0]);
    key("Escape");
    expect(list()).toBeNull();
    expect(at()).toBe(trigger);
    key("ArrowDown");
    await settle();
    // Tab moves focus on, and the list does not stay over what it moves to.
    act(() => button(mount.host(), "the next control").focus());
    expect(list()).toBeNull();
  });

  it("goes back to the first page when the build or the question moves", async () => {
    const { asked } = await drawn("", { ...LIST, total: 1000 });
    await press(mount.host(), "Next");
    await settle();
    expect(asked("component-licenses").at(-1)).toMatchObject({ offset: 200 });
    await follow("another build");
    expect(asked("component-licenses").at(-1)).toEqual({ limit: 200, offset: 0 });
    await press(mount.host(), "Next");
    await settle();
    await follow("another question");
    expect(asked("component-licenses").at(-1)).toMatchObject({ license: ["MIT"], offset: 0 });
  });

  it("draws nothing of the last build under the next one's name", async () => {
    await drawn();
    expect(text()).toContain("zlib");
    vi.spyOn(api, "GET").mockImplementation((() => new Promise(() => undefined)) as never);
    await follow("another build");
    expect(text()).not.toContain("zlib");
    expect(text()).not.toContain("1,200");
  });

  it("says how much of a license the SPDX list knows, and what it does not", async () => {
    await drawn("", {
      ...LIST,
      without_spdx_license: 700,
      partly_spdx_license: 12,
      items: [
        { name: "a", version: "", license: "GPL", spdx_license_absent: "no-spdx-name" },
        {
          name: "b",
          version: "",
          license: "Expat AND GPL",
          spdx_license: "MIT AND GPL",
          unlisted_licenses: ["GPL"],
        },
        {
          name: "c",
          version: "",
          license_absent: "not-stated",
          spdx_license_absent: "not-stated",
        },
      ],
    });
    expect(text()).toContain(
      "with no license stated, 700 with no SPDX name, 12 with a partial one, ",
    );
    const cells = Array.from(mount.host().querySelectorAll("tbody tr")).map((row) =>
      Array.from(row.querySelectorAll("td"))
        .slice(4, 7)
        .map((cell) => cell.textContent),
    );
    expect(cells).toEqual([
      ["GPL", "no SPDX name", "None"],
      ["Expat AND GPL", "MIT AND GPL", "Partial"],
      ["not stated", "not stated", "—"],
    ]);
    expect(
      mount.host().querySelector('[title="Not on the SPDX License List: GPL"]')?.textContent,
    ).toBe("Partial");
  });

  it("asks for a license inside an expression, and says what it matched", async () => {
    const { asked } = await drawn(
      "?license_contains=GPL-3.0&exclude_license_contains=ISC&spdx_license=MIT" +
        "&spdx_license_absent=no-spdx-name&vendor_absent=no-spdx-name",
      {
        ...LIST,
        license_names: [
          { asked: "GPL-3.0", found: ["GPL-3.0-only", "GPL-3.0-or-later"] },
          { asked: "ISC", found: [] },
        ],
      },
    );
    // A vendor is never without an SPDX name, and the server refuses to be asked.
    expect(asked("component-licenses").at(-1)).toEqual({
      license_contains: ["GPL-3.0"],
      exclude_license_contains: ["ISC"],
      spdx_license: ["MIT"],
      spdx_license_absent: ["no-spdx-name"],
      limit: 200,
      offset: 0,
    });
    expect(text()).toContain("GPL-3.0 matches GPL-3.0-only, GPL-3.0-or-later");
    expect(text()).toContain("ISC matches no license in this build");
    // Each picker shows its own field, and not one whose name holds its.
    expect(text()).toContain("SBOM licenseAny▾");
    await press(mount.host(), "SPDX license: no SPDX name×");
    await settle();
    expect(query().getAll("spdx_license_absent")).toEqual([]);
    expect(query().getAll("spdx_license")).toEqual(["MIT"]);
  });

  it("shows a group's other wording, and opens the group by its own", async () => {
    const counted = (items: object[]) =>
      serve((path) =>
        path === `${BUILD}/component-license-groups`
          ? { data: { total: items.length, items } }
          : { data: LIST },
      );
    const rows = () =>
      Array.from(mount.host().querySelectorAll("tbody tr")).map((row) =>
        Array.from(row.querySelectorAll("td")).map((cell) => cell.textContent),
      );
    vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
    counted([
      { absent: "no-spdx-name", components: 90, licenses: ["GPL", "BSD"], licenses_total: 9 },
      {
        value: "MIT AND GPL",
        components: 7,
        unlisted_licenses: ["GPL"],
        licenses: ["Expat AND GPL"],
        licenses_total: 1,
      },
      { absent: "not-stated", components: 3 },
    ]);
    mount.render(screen(<Licenses />, `${AT}?by=spdx_license&license=GPL`, PATTERN));
    await settle();
    expect(headings()).toEqual(["SPDX license", "SBOM license", "Components"]);
    expect(rows()).toEqual([
      ["no SPDX name", "GPL · BSD and 7 more", "90"],
      ["MIT AND GPL partly SPDX", "Expat AND GPL", "7"],
      ["not stated", "—", "3"],
    ]);
    await press(mount.host(), "90");
    await settle();
    // The other license filter is kept: the group was counted under it.
    expect([...query()]).toEqual([
      ["license", "GPL"],
      ["spdx_license_absent", "no-spdx-name"],
    ]);
  });

  it("names the SPDX license of each wording", async () => {
    serve((path) =>
      path === `${BUILD}/component-license-groups`
        ? {
            data: {
              total: 4,
              items: [
                { value: "GPL", components: 9, spdx_license_absent: "no-spdx-name" },
                { value: "Expat", components: 4, spdx_license: "MIT" },
                {
                  value: "Expat AND GPL",
                  components: 2,
                  spdx_license: "MIT AND GPL",
                  unlisted_licenses: ["GPL"],
                },
                { absent: "not-stated", components: 1, spdx_license_absent: "not-stated" },
              ],
            },
          }
        : { data: LIST },
    );
    mount.render(screen(<Licenses />, `${AT}?by=license`, PATTERN));
    await settle();
    expect(headings()).toEqual(["SBOM license", "SPDX license", "Components"]);
    const rows = Array.from(mount.host().querySelectorAll("tbody tr"));
    expect(rows.map((row) => row.textContent)).toEqual([
      "GPLno SPDX name9",
      "ExpatMIT4",
      "Expat AND GPLMIT AND GPL partly SPDX2",
      "not statednot stated1",
    ]);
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
