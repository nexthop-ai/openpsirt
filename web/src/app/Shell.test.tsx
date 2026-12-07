// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { Fragment, act } from "react";
import { describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { Shell } from "./Shell";
import { answer, location, mounted, screen, serve, settle, type Answer } from "../test/mount";
import type { Who } from "./session";
import { keep, restore } from "./drafts";
import { change } from "../test/controls";

// A full load has no meaning in a test, and jsdom will not let one be
// replaced, so the reload clearing this browser asks for is recorded here and
// everything else it does runs as written.
const reloaded = vi.fn();
vi.mock("./session", async (actual) => {
  const session = await actual<typeof import("./session")>();
  return { ...session, clearHere: () => session.clearHere(reloaded) };
});

const mount = mounted();

const who = {
  identity: "ana",
  name: "Ana",
  admin: false,
  kind: "person" as const,
  reach: [],
  outcomes: [],
};

// Where the top search lands for a term, given how the issue route answers.
async function searched(term: string, issue: Answer): Promise<string> {
  // A search that lands somewhere scrolls to the top, and jsdom has no scroll.
  vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
  serve((path) => (path === "/v1/issues/{issue}" ? issue : { data: { items: [], total: 0 } }));
  mount.render(screen(<Shell who={who}>{null}</Shell>, "/start"));
  await settle();
  const box = mount
    .host()
    .querySelector<HTMLInputElement>('input[aria-label="Find an issue, or a component"]');
  if (!box) throw new Error("no top search");
  change(box, term);
  await act(async () => box.form?.requestSubmit());
  await settle();
  return location();
}

describe("the top search", () => {
  it("opens an issue somebody here carries", async () => {
    const at = await searched("CVE-2026-1", { data: { items: [{}], total: 1 } });
    expect(at).toContain("CVE-2026-1");
  });

  it("lands on the component chooser for a term no issue here answers to", async () => {
    const at = await searched("openssl", { data: { items: [], total: 0 } });
    expect(at).toBe("/search/openssl");
    expect(mount.host().textContent).not.toContain("could not be looked up");
  });

  it("stays put when the issue could not be read", async () => {
    const at = await searched("openssl", { status: 503 });
    expect(at).toBe("/start");
    expect(mount.host().textContent).toContain("could not be looked up");
  });
});

// The sign-out under the person's menu, for one answer from the server.
async function signedOut(status: number): Promise<string> {
  serve(() => ({ data: { items: [], total: 0 } }));
  answer("DELETE", (path) => (path === "/v1/session" ? { status } : undefined));
  mount.render(screen(<Shell who={who}>{null}</Shell>, "/start"));
  await settle();
  const press = (label: string) =>
    Array.from(mount.host().querySelectorAll("button")).find(
      (each) => each.getAttribute("aria-label") === label || each.textContent?.startsWith(label),
    );
  await act(async () => press("You")?.click());
  await act(async () => press("Sign out")?.click());
  await settle();
  // Still here: leaving would be the signed-out page.
  expect(location()).toBe("/start");
  return mount.host().textContent ?? "";
}

describe("signing out", () => {
  it("is not offered where the proxy signed the reader in, and says where it happens", async () => {
    serve(() => ({ data: { items: [], total: 0 } }));
    const sent = answer("DELETE", () => ({ status: 204 }));
    mount.render(screen(<Shell who={{ ...who, by_proxy: true }}>{null}</Shell>, "/start"));
    await settle();
    const you = mount.host().querySelector<HTMLButtonElement>('button[aria-label="You"]');
    await act(async () => you?.click());
    const buttons = Array.from(mount.host().querySelectorAll("button")).map((b) => b.textContent);
    expect(buttons.some((text) => text?.startsWith("Sign out"))).toBe(false);
    expect(mount.host().textContent).toContain("Sign out there");
    expect(mount.host().textContent).toContain(who.identity);
    expect(buttons.some((text) => text?.startsWith("Clear this browser"))).toBe(true);
    expect(sent()).toHaveLength(0);
  });

  it("clears drafts and reloads where the proxy signed the reader in", async () => {
    serve(() => ({ data: { items: [], total: 0 } }));
    keep("revise:9", "text nobody outside should ever see");
    reloaded.mockClear();
    mount.render(screen(<Shell who={{ ...who, by_proxy: true }}>{null}</Shell>, "/start"));
    await settle();
    const press = (label: string) =>
      Array.from(mount.host().querySelectorAll("button")).find(
        (each) => each.getAttribute("aria-label") === label || each.textContent?.startsWith(label),
      );
    await act(async () => press("You")?.click());
    await act(async () => press("Clear this browser")?.click());
    expect(restore("revise:9")).toBe("");
    expect(reloaded).toHaveBeenCalledTimes(1);
  });

  it("says to sign out at the proxy where the proxy signed the reader in", async () => {
    const said = await signedOut(409);
    expect(said).toContain("Sign out there");
    // Offered again, it would clear the drafts again and be refused again.
    const offered = Array.from(mount.host().querySelectorAll("button")).map((b) => b.textContent);
    expect(offered.some((text) => text?.startsWith("Sign out"))).toBe(false);
    expect(said).not.toContain("didn’t reach the server");
  });

  it("offers it again where the server did not end the session", async () => {
    const said = await signedOut(503);
    expect(said).toContain("Try signing out again");
    expect(said).not.toContain("Sign out there");
  });
});

// The rail as drawn for one reach, at one address.
async function railAt(at: string, reach: Record<string, unknown>[]) {
  window.sessionStorage.clear();
  serve(() => ({ data: { items: [], total: 0 } }));
  mount.render(
    screen(<Shell who={{ ...who, reach: reach as unknown as Who["reach"] }}>{null}</Shell>, at),
  );
  await settle();
}

const entry = (label: string) =>
  [...mount.host().querySelectorAll<HTMLElement>("a, button")].find(
    (each) => each.textContent?.trim() === label,
  );

describe("the code findings entry", () => {
  it("is absent for somebody who reads security testing material nowhere", async () => {
    await railAt("/products/sonic", [{ product: "sonic", reads_private: true }]);
    expect(entry("Security testing")).toBeUndefined();
  });

  it("opens the queue across products where no product is picked", async () => {
    await railAt("/start", [{ product: "sonic", reads_security_testing: true }]);
    expect(entry("Security testing")?.getAttribute("href")).toBe("/code-findings");
  });

  it("declines and says so where the reader may not read security testing material", async () => {
    await railAt("/products/other", [
      { product: "sonic", reads_security_testing: true },
      { product: "other", reads_public: true },
    ]);
    expect(entry("Security testing")?.tagName).toBe("BUTTON");
    expect(entry("Security testing")?.title).toBe("You don't read code findings in other.");
  });

  it("opens the product's queue on the branch and variant picked", async () => {
    await railAt("/products/sonic/branches-and-tags/main/variants/x86", [
      { product: "sonic", reads_security_testing: true },
    ]);
    expect(entry("Security testing")?.getAttribute("href")).toBe(
      "/products/sonic/code-findings?branch_or_tag=main&variant=x86",
    );
  });

  it("opens every build's queue where only the product is picked", async () => {
    await railAt("/products/sonic", [{ product: "sonic", reads_security_testing: true }]);
    expect(entry("Security testing")?.getAttribute("href")).toBe("/products/sonic/code-findings");
  });
});

describe("the code findings over time entry", () => {
  const TREND = "Code findings over time";

  it("is absent for somebody who reads security testing material nowhere", async () => {
    await railAt("/products/sonic", [{ product: "sonic", reads_private: true }]);
    expect(entry(TREND)).toBeUndefined();
  });

  it("declines until a product is picked, saying so", async () => {
    await railAt("/start", [{ product: "sonic", reads_security_testing: true }]);
    expect(entry(TREND)?.tagName).toBe("BUTTON");
    expect(entry(TREND)?.title).toBe("Pick a product");
  });

  it("declines where the reader reads security testing material in another product", async () => {
    await railAt("/products/other", [
      { product: "sonic", reads_security_testing: true },
      { product: "other", reads_public: true },
    ]);
    expect(entry(TREND)?.tagName).toBe("BUTTON");
    expect(entry(TREND)?.title).toBe("You don't read code findings in other.");
  });

  it("opens the page for the product picked", async () => {
    await railAt("/products/sonic", [{ product: "sonic", reads_security_testing: true }]);
    expect(entry(TREND)?.getAttribute("href")).toBe("/analytics/code-findings-over-time");
  });
});

describe("the dependency findings entry", () => {
  it("names what it lists, and says SCA on hover", async () => {
    await railAt("/products/sonic", [{ product: "sonic", reads_private: true }]);
    expect(entry("Dependency findings")?.title).toBe("SCA");
  });
});

describe("the rail for a reader without dependency findings", () => {
  const securityTestingOnly = [
    {
      product: "sonic",
      may_see: true,
      reads_security_testing: true,
      triages_security_testing: true,
    },
  ];

  it("draws no Dependency findings entry for a reader holding them nowhere", async () => {
    await railAt("/products/sonic", securityTestingOnly);
    expect(entry("Dependency findings")).toBeUndefined();
  });

  it("opens the code findings nobody holds from Unassigned for a reader of code findings alone", async () => {
    await railAt("/products/sonic", securityTestingOnly);
    expect(entry("Unassigned")?.getAttribute("href")).toBe("/code-findings?assigned=nobody");
  });

  it("draws no dependency findings tab on the phone for a reader holding them nowhere", async () => {
    await railAt("/products/sonic", securityTestingOnly);
    const tabs = [...mount.host().querySelectorAll(".tabbar a")].map((each) => each.textContent);
    expect(tabs).toContain("Home");
    expect(tabs).not.toContain("Findings");
  });

  it("declines Dependency findings where they are read in another product, saying so", async () => {
    await railAt("/products/sonic", [
      { product: "edge", may_see: true, reads_private: true, reads_public: true },
      { product: "sonic", may_see: true, reads_security_testing: true },
    ]);
    expect(entry("Dependency findings")?.tagName).toBe("BUTTON");
    expect(entry("Dependency findings")?.title).toBe(
      "You don't read dependency findings in sonic.",
    );
  });

  it("asks no dependency count for a product the reader does not read them in", async () => {
    window.sessionStorage.clear();
    const spy = serve(() => ({ data: { items: [], total: 0 } }));
    const reach = [
      { product: "edge", may_see: true, reads_private: true, reads_public: true },
      { product: "sonic", may_see: true, reads_security_testing: true },
    ];
    mount.render(
      screen(
        <Shell who={{ ...who, reach: reach as unknown as Who["reach"] }}>{null}</Shell>,
        "/products/sonic",
      ),
    );
    await settle();
    const asked = (spy.mock.calls as unknown as [string][]).map(([path]) => path);
    expect(asked).toContain("/v1/findings");
    expect(asked).not.toContain("/v1/products/{product}/findings");
  });

  it("draws no Disclosure deadlines for a reader of no undisclosed work", async () => {
    await railAt("/start", securityTestingOnly);
    expect(entry("Disclosure deadlines")).toBeUndefined();
  });

  it("draws no Record a flaw for a reader who may record one nowhere", async () => {
    await railAt("/start", securityTestingOnly);
    expect(entry("Record a flaw")).toBeUndefined();
  });

  it("offers Disclosure deadlines and Record a flaw to a triager of undisclosed work", async () => {
    await railAt("/start", [
      { product: "sonic", may_see: true, reads_private: true, reads_public: true, may_hide: true },
    ]);
    expect(entry("Disclosure deadlines")).toBeDefined();
    expect(entry("Record a flaw")).toBeDefined();
  });

  it("offers Incidents to a reader of no dependency findings, whose own case may be on it", async () => {
    await railAt("/start", securityTestingOnly);
    expect(entry("Incidents")).toBeDefined();
  });

  it("offers Analytics to a reader of no finding, for the coverage reports", async () => {
    await railAt("/start", [{ product: "sonic" }]);
    expect(entry("Analytics")).toBeDefined();
  });

  it("offers Record a flaw to a triager of disclosed work alone, and no Disclosure deadlines", async () => {
    await railAt("/start", [
      { product: "sonic", may_see: true, reads_public: true, triages_public: true },
    ]);
    expect(entry("Record a flaw")).toBeDefined();
    expect(entry("Disclosure deadlines")).toBeUndefined();
  });

  it("says on the Unassigned badge that a disclosed-only reader's count is of disclosed findings", async () => {
    window.sessionStorage.clear();
    serve(() => ({ data: { items: [], total: 4 } }));
    const reach = [{ product: "sonic", may_see: true, reads_public: true }];
    mount.render(
      screen(
        <Shell who={{ ...who, reach: reach as unknown as Who["reach"] }}>{null}</Shell>,
        "/start",
      ),
    );
    await settle();
    const badge = entry("Unassigned4")?.querySelector(".count");
    expect(badge?.getAttribute("title")).toContain(
      "Counting disclosed findings, the ones you read here.",
    );
  });
});

describe("the Unassigned entry, one count of work", () => {
  // The rail with work nobody holds answered per family: four dependency
  // findings and three code findings, unless one count fails.
  async function unassigned(reach: Record<string, unknown>[], failing?: string) {
    window.sessionStorage.clear();
    const asked: string[] = [];
    serve((path) => {
      asked.push(path);
      if (path === failing) return { status: 500 };
      if (path === "/v1/findings") return { data: { items: [], total: 4 } };
      if (path === "/v1/code-findings") return { data: { items: [], total: 3 } };
      return { data: { items: [], total: 0 } };
    });
    mount.render(
      screen(
        <Shell who={{ ...who, reach: reach as unknown as Who["reach"] }}>{null}</Shell>,
        "/start",
      ),
    );
    await settle();
    const link = [...mount.host().querySelectorAll<HTMLElement>("a")].find((each) =>
      each.textContent?.startsWith("Unassigned"),
    );
    const badges = [...(link?.querySelectorAll(".count") ?? [])].map((each) => [
      each.textContent,
      each.getAttribute("title"),
    ]);
    return { href: link?.getAttribute("href"), badges, asked };
  }

  it("adds both families' work into one badge for a reader of both, naming each on hover", async () => {
    const got = await unassigned([
      {
        product: "sonic",
        may_see: true,
        reads_public: true,
        reads_private: true,
        reads_security_testing: true,
      },
    ]);
    expect(got.href).toBe("/unassigned");
    expect(got.badges).toEqual([
      [
        "7",
        "7 items nobody holds: 4 dependency findings nobody holds and nobody has decided, and 3 code findings nobody holds",
      ],
    ]);
  });

  it("draws no total for a reader of both where one family's count fails", async () => {
    const got = await unassigned(
      [
        {
          product: "sonic",
          may_see: true,
          reads_public: true,
          reads_private: true,
          reads_security_testing: true,
        },
      ],
      "/v1/code-findings",
    );
    expect(got.badges).toEqual([["—", "This count could not be read"]]);
  });

  it("asks no code count for a reader of no code finding", async () => {
    const got = await unassigned([
      { product: "sonic", may_see: true, reads_public: true, reads_private: true },
    ]);
    expect(got.asked).not.toContain("/v1/code-findings");
    expect(got.badges.map(([n]) => n)).toEqual(["4"]);
    expect(got.href).toContain("/findings?");
  });

  it("asks no dependency count for a reader of code findings alone", async () => {
    const got = await unassigned([{ product: "sonic", reads_security_testing: true }]);
    expect(got.asked).not.toContain("/v1/findings");
    expect(got.badges.map(([n]) => n)).toEqual(["3"]);
    expect(got.href).toBe("/code-findings?assigned=nobody");
  });
});

describe("the rail by workflow", () => {
  // Somebody reading and triaging both families in sonic, administering the
  // deployment: every entry is drawn for them.
  const everything = [
    {
      product: "sonic",
      may_see: true,
      reads_public: true,
      reads_private: true,
      reads_security_testing: true,
      may_hide: true,
    },
  ];

  // The rail's entries under each group heading, in order, with every group
  // unfolded.
  async function grouped(at: string, reach: Record<string, unknown>[], admin = true) {
    window.localStorage.setItem("openpsirt.rail", "[]");
    window.sessionStorage.clear();
    serve(() => ({ data: { items: [], total: 0 } }));
    mount.render(
      screen(
        <Shell who={{ ...who, admin, reach: reach as unknown as Who["reach"] }}>{null}</Shell>,
        at,
      ),
    );
    await settle();
    window.localStorage.removeItem("openpsirt.rail");
    const groups: [string, string[]][] = [];
    for (const each of mount.host().querySelectorAll<HTMLElement>(".rail .group, .rail .nav")) {
      if (each.classList.contains("group")) {
        groups.push([each.querySelector(".what")?.textContent ?? "", []]);
      } else {
        groups[groups.length - 1]?.[1].push(each.textContent?.trim() ?? "");
      }
    }
    return groups;
  }

  it("groups every entry by the work it serves", async () => {
    expect(
      await grouped("/products/sonic/branches-and-tags/main/variants/x86", everything),
    ).toEqual([
      ["Work", ["Home", "Review queue", "Unassigned", "Assignments"]],
      [
        "Investigate",
        [
          "Components",
          "Dependency findings",
          "Security testing",
          "Dependencies",
          "Builds and releases",
          "Uploads",
          "Planned upgrades",
        ],
      ],
      [
        "Respond",
        [
          "Vulnerability reports",
          "Disclosure deadlines",
          "Incidents",
          "Published advisories",
          "Record a flaw",
        ],
      ],
      ["Reports", ["Analytics", "Code findings over time", "Audit log"]],
      [
        "Manage",
        [
          "Products",
          "Branches and tags",
          "Variants",
          "Teams",
          "Access",
          "Auto-assignment",
          "Settings",
          "System",
        ],
      ],
    ]);
  });

  it("starts with Manage folded and every other group open", async () => {
    window.localStorage.removeItem("openpsirt.rail");
    await railAt("/start", everything);
    const headings = [...mount.host().querySelectorAll(".rail .group")].map((each) => [
      each.querySelector(".what")?.textContent,
      each.getAttribute("aria-expanded"),
    ]);
    expect(headings).toEqual([
      ["Work", "true"],
      ["Investigate", "true"],
      ["Respond", "true"],
      ["Reports", "true"],
      ["Manage", "false"],
    ]);
  });

  it("draws no Components entry for a reader of neither family", async () => {
    await railAt("/start", [{ product: "sonic" }]);
    expect(entry("Components")).toBeUndefined();
  });

  it("opens the components screen for a reader of code findings alone", async () => {
    await railAt("/start", [{ product: "sonic", reads_security_testing: true }]);
    expect(entry("Components")?.getAttribute("href")).toBe("/components");
  });

  it("declines Builds and releases until a product is picked, saying so", async () => {
    await railAt("/start", everything);
    expect(entry("Builds and releases")?.tagName).toBe("BUTTON");
    expect(entry("Builds and releases")?.title).toBe("Pick a product");
  });

  it("opens the product page from Builds and releases where only a product is picked", async () => {
    await railAt("/products/sonic/findings", everything);
    expect(entry("Builds and releases")?.getAttribute("href")).toBe("/products/sonic");
  });

  it("opens the branch or tag's own page from Builds and releases where one is picked", async () => {
    await railAt("/products/sonic/branches-and-tags/v1.2/variants/x86/findings", everything);
    expect(entry("Builds and releases")?.getAttribute("href")).toBe(
      "/products/sonic/branches-and-tags/v1.2",
    );
  });
});

describe("the scope across the rail", () => {
  // Every entry is drawn, enabled where the scope allows, for this reader.
  const everything = [
    {
      product: "sonic",
      may_see: true,
      reads_public: true,
      reads_private: true,
      reads_security_testing: true,
      may_hide: true,
    },
  ];

  // The shell at an address, drawn afresh with every rail group unfolded.
  async function shellAt(at: string, round: number) {
    window.localStorage.setItem("openpsirt.rail", "[]");
    window.sessionStorage.clear();
    serve(() => ({ data: { items: [], total: 0 } }));
    mount.render(
      <Fragment key={round}>
        {screen(
          <Shell who={{ ...who, admin: true, reach: everything as unknown as Who["reach"] }}>
            {null}
          </Shell>,
          at,
        )}
      </Fragment>,
    );
    await settle();
    window.localStorage.removeItem("openpsirt.rail");
  }

  // Every link the rail and the phone tab bar draw, in order.
  const links = () => [...mount.host().querySelectorAll<HTMLAnchorElement>(".rail a, .tabbar a")];

  // The three levels the bar shows.
  const bar = () =>
    [...mount.host().querySelectorAll(".scopebar > button")].map((each) => each.textContent);

  it.each([
    ["a whole build", "/products/sonic/branches-and-tags/main/variants/x86/findings"],
    ["a product and a branch", "/products/sonic/findings?branch_or_tag=main"],
    ["a product and a variant", "/products/sonic/findings?variant=x86"],
    ["a product", "/products/sonic/findings"],
  ])(
    "keeps %s picked through every entry",
    async (_, at) => {
      // An entry scrolls to the top on arrival, and jsdom has no scroll.
      vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
      await shellAt(at, 0);
      const picked = bar();
      expect(picked[0]).toContain("sonic");
      const count = links().length;
      expect(count, "the rail drew no link, so this checked nothing").toBeGreaterThan(0);
      for (let each = 0; each < count; each++) {
        await shellAt(at, each + 1);
        const link = links()[each];
        const label = link?.textContent?.trim() || link?.getAttribute("href");
        await act(async () => link?.click());
        await settle();
        expect(bar(), `${label} opened ${location()}`).toEqual(picked);
      }
      // The shell is drawn afresh for every entry, so a case does a few dozen
      // mounts: about a second on an idle machine, and past the default five on a
      // loaded one.
    },
    30_000,
  );
});

describe("the phone tab bar", () => {
  const tabs = () =>
    [...mount.host().querySelectorAll(".tabbar a")].map((each) => [
      each.textContent,
      each.getAttribute("href"),
    ]);

  it("opens the Security testing queue from its findings tab for a reader of code findings alone", async () => {
    await railAt("/start", [{ product: "sonic", reads_security_testing: true }]);
    expect(tabs()).toContainEqual(["Code findings", "/code-findings"]);
  });

  it("opens the picked product's queue for a reader of code findings alone", async () => {
    await railAt("/products/sonic", [{ product: "sonic", reads_security_testing: true }]);
    expect(tabs()).toContainEqual(["Code findings", "/products/sonic/code-findings"]);
  });

  it("draws no findings tab for a reader of neither family", async () => {
    await railAt("/start", [{ product: "sonic" }]);
    expect(tabs().map(([label]) => label)).toEqual(["Home", "Queue"]);
  });
});

describe("who is signed in", () => {
  it("draws initials from the name the label shows, without its provider", async () => {
    serve(() => ({ data: { items: [], total: 0 } }));
    mount.render(screen(<Shell who={{ ...who, name: "github:alice" }}>{null}</Shell>, "/start"));
    await settle();
    expect(mount.host().querySelector(".me b")?.textContent).toBe("alice");
    expect(mount.host().querySelector('button[aria-label="You"]')?.textContent).toBe("AL");
  });
});

describe("the review queue entry", () => {
  it("draws no count until the report rulings it adds are in", async () => {
    window.sessionStorage.clear();
    vi.spyOn(api, "GET").mockImplementation(((path: string) =>
      path === "/v1/report-rulings"
        ? new Promise(() => undefined)
        : Promise.resolve({
            data: { items: [], total: path === "/v1/review-queue" ? 3 : 0 },
            response: new Response(null, { status: 200 }),
          })) as never);
    mount.render(screen(<Shell who={who}>{null}</Shell>, "/start"));
    await settle();
    const link = [...mount.host().querySelectorAll<HTMLElement>("a")].find((each) =>
      each.textContent?.startsWith("Review queue"),
    );
    expect(link).toBeDefined();
    expect(link?.querySelector(".count")).toBeNull();
  });
});
