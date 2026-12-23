// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import * as routes from "./routes";
import { findingAt } from "./routes";
// @ts-expect-error - a gate script, which is plain ESM with no types of its own
import { app, mountedIn, table, unrouted } from "../../scripts/addresses.mjs";

// Awkward on purpose: a separator of every kind an address has, so a part
// left unescaped moves a segment or starts a query and fails the match.
// The fragment mark comes last, because everything after it is not checked.
const odd = "a/b c?d&f=g%#e";
const build = { product: odd, branch_or_tag: odd, variant: odd };

// One call of every builder, with every part it takes. The set of names is
// held against what the module exports, so a builder added without a sample
// fails here rather than going unchecked.
const SAMPLES: Record<string, () => string[]> = {
  productAt: () => [routes.productAt(odd)],
  branchesAndTagsAt: () => [routes.branchesAndTagsAt(odd)],
  branchOrTagAt: () => [routes.branchOrTagAt(odd, odd)],
  variantsAt: () => [routes.variantsAt(odd)],
  comparisonAt: () => [routes.comparisonAt(odd), routes.comparisonAt(odd, { from: odd, to: odd })],
  inventoryComparisonAt: () => [routes.inventoryComparisonAt(odd, { from: odd, to: odd })],
  vulnerabilityReportsAt: () => [
    routes.vulnerabilityReportsAt(odd),
    routes.vulnerabilityReportsAt(odd, true),
  ],
  vulnerabilityReportAt: () => [routes.vulnerabilityReportAt(odd, odd)],
  codeFindingsAt: () => [
    routes.codeFindingsAt(odd),
    routes.codeFindingsAt(odd, { state: "no-longer-detected", branch_or_tag: odd, variant: odd }),
    routes.codeFindingsAt(odd, { component: odd, component_version: odd }),
    routes.codeFindingsAt(odd, {
      beneath: odd,
      beneath_version: odd,
      beneath_ecosystem: odd,
      beneath_namespace: odd,
    }),
  ],
  codeFindingsAcrossAt: () => [
    routes.codeFindingsAcrossAt(),
    routes.codeFindingsAcrossAt({ assigned: "nobody", state: "dismissed", series: odd }),
    routes.codeFindingsAcrossAt({ component: odd, component_version: odd, method: "sast" }),
  ],
  codeFindingAt: () => [routes.codeFindingAt(build, odd)],
  suppressionRulesAt: () => [routes.suppressionRulesAt(odd)],
  repositoriesAt: () => [routes.repositoriesAt(odd)],
  componentSearchAt: () => [routes.componentSearchAt(odd)],
  componentsAt: () => [routes.componentsAt()],
  homeAt: () => [routes.homeAt(), routes.homeAt("security-testing")],
  componentAt: () => [routes.componentAt(odd, odd), routes.componentAt(odd, odd, odd, build)],
  allFindingsAt: () => [routes.allFindingsAt(), routes.allFindingsAt({ q: odd })],
  productFindingsAt: () => [routes.productFindingsAt(odd, { q: odd })],
  buildFindingsAt: () => [routes.buildFindingsAt(build, { q: odd })],
  findingAt: () => [
    routes.findingAt(build, { vulnerability: odd, component: odd }),
    routes.findingAt(
      build,
      { vulnerability: odd, component: odd, version: odd, ecosystem: odd, namespace: odd },
      odd,
      odd,
    ),
  ],
  findingOf: () => [
    routes.findingOf({ ...build, vulnerability: odd, component: odd }),
    routes.findingOf({
      ...build,
      vulnerability: odd,
      component: odd,
      version: odd,
      namespace: odd,
    }),
  ],
  dependenciesAt: () => [
    routes.dependenciesAt(build),
    routes.dependenciesAt(build, { at: odd, path: odd }),
  ],
  bulkDecisionAt: () => [
    routes.bulkDecisionAt(build, odd, { version: odd, ecosystem: odd, namespace: odd }),
  ],
  uploadsAt: () => [routes.uploadsAt(build), routes.uploadsAt(build, "sarif")],
  inventoryChangesAt: () => [routes.inventoryChangesAt(build, 7)],
  runAt: () => [routes.runAt(build, 7)],
  plannedUpgradesAt: () => [routes.plannedUpgradesAt(build)],
  unmatchedComponentsAt: () => [routes.unmatchedComponentsAt(build)],
  licensesAt: () => [routes.licensesAt(build)],
  vexAt: () => [routes.vexAt(build)],
  sameScreenAt: () => [
    routes.sameScreenAt(build, ""),
    routes.sameScreenAt(build, "dependencies"),
    routes.sameScreenAt(build, "findings/CVE-1/components/a%2Fb"),
  ],
  sameProductScreenAt: () => [routes.sameProductScreenAt(odd, "/vulnerability-reports")],
  decisionAt: () => [routes.decisionAt(7)],
  decisionOccurrenceAt: () => [routes.decisionOccurrenceAt(7)],
  issueAt: () => [routes.issueAt(odd)],
  fromStreamsAt: () => [
    routes.fromStreamsAt(odd, ""),
    routes.fromStreamsAt(odd, "main/variants/v/findings"),
  ],
  personAt: () => [routes.personAt(odd)],
  advisoryAt: () => [routes.advisoryAt(odd)],
  chartBuilderAt: () => [
    routes.chartBuilderAt(),
    routes.chartBuilderAt({
      layers: [
        { q: odd, show: "lines" },
        { q: odd, show: "bars", panel: 1 },
      ],
      display: { title: odd, series: { open: { color: "accent" } } },
    }),
  ],
  countedAt: () => [
    routes.countedAt({ text: odd }),
    routes.countedAt({ text: odd, count: odd, from: odd, through: odd, value: [odd, odd] }),
  ],
  analyticsReportAt: () => [
    routes.analyticsReportAt(odd),
    routes.analyticsReportAt(odd, { branch_or_tag: "", variant: odd, series: odd, beneath: odd }),
  ],
  settingsAt: () => [routes.settingsAt(odd)],
  reviewQueueAt: () => [routes.reviewQueueAt(), routes.reviewQueueAt({ product: odd, mine: true })],
  recordFlawAt: () => [
    routes.recordFlawAt(odd, odd),
    routes.recordFlawAt(odd, undefined, "outside"),
  ],
  incidentsAt: () => [routes.incidentsAt(), routes.incidentsAt(odd)],
  auditLogAt: () => [routes.auditLogAt({ alone: "true", outcome: odd })],
  requeried: () => [
    routes.requeried(
      routes.productFindingsAt(odd, { q: odd }),
      new URLSearchParams({ state: odd }),
    ),
  ],
  refiled: () => [routes.refiled(routes.issueAt("CVE-1"), "CVE-1", odd)],
};

describe("an address refiled under another name", () => {
  it("renames the finding and leaves a branch that begins with the name alone", () => {
    const at = routes.findingAt(
      { product: "sonic", branch_or_tag: "CVE-2024-6387-fix", variant: "x" },
      { vulnerability: "CVE-2024-6387", component: "github.com/a/b" },
    );
    const out = routes.refiled(at, "CVE-2024-6387", "CVE-2024-9999");
    expect(out).toContain("/branches-and-tags/CVE-2024-6387-fix/");
    expect(out).toContain("/findings/CVE-2024-9999/");
    expect(out).toContain("github.com%2Fa%2Fb");
  });

  it("escapes a component's name once, whatever characters it holds", () => {
    for (const component of ["libstdc++6", "@scope/x", "50%/y"]) {
      const before = { product: "sonic", branch_or_tag: "main", variant: "x" };
      const at = routes.findingAt(before, { vulnerability: "CVE-1", component });
      expect(routes.refiled(at, "CVE-1", "CVE-2")).toBe(
        routes.findingAt(before, { vulnerability: "CVE-2", component }),
      );
    }
  });

  it("does not take one name for another it begins", () => {
    expect(routes.refiled(routes.issueAt("CVE-10"), "CVE-1", "CVE-2")).toBe(
      routes.issueAt("CVE-10"),
    );
  });
});

describe("an address naming a dot segment", () => {
  // A browser resolves "." and ".." before it navigates, percent-encoded or
  // not, so the address would open the screen above the thing it names.
  const ok = { product: "sonic", branch_or_tag: "main", variant: "x" };
  for (const dots of [".", ".."]) {
    it(`is the front page where a part is "${dots}"`, () => {
      const built = [
        routes.productAt(dots),
        routes.branchOrTagAt("sonic", dots),
        routes.variantsAt(dots),
        routes.componentAt("sonic", dots),
        routes.findingAt({ ...ok, variant: dots }, { vulnerability: "CVE-1", component: "a" }),
        routes.findingAt(ok, { vulnerability: "CVE-1", component: dots }),
        routes.issueAt(dots),
        routes.sameScreenAt({ ...ok, branch_or_tag: dots }, "uploads"),
        routes.refiled(routes.issueAt("CVE-1"), "CVE-1", dots),
      ];
      for (const at of built) expect(at).toBe("/");
    });
  }

  it("is left alone where dots are only part of a name", () => {
    for (const name of ["...", "release-2.4", ".hidden"]) {
      const at = routes.branchOrTagAt("sonic", name);
      expect(new URL(at, "http://psirt.example").pathname).toBe(at);
    }
  });
});

describe("every address the interface builds", () => {
  it("has a sample here for every builder, and a builder for every sample", () => {
    const builders = Object.entries(routes)
      .filter(([, value]) => typeof value === "function")
      .map(([name]) => name)
      .sort();
    expect(
      builders.length,
      "routes.ts exports no builder, so this checked nothing",
    ).toBeGreaterThan(0);
    expect(Object.keys(SAMPLES).sort()).toEqual(builders);
  });

  it("is a route the router answers, asking only for what the screen reads", () => {
    const known = table();
    let checked = 0;
    for (const [name, make] of Object.entries(SAMPLES)) {
      for (const address of make()) {
        checked++;
        expect(unrouted(known, address), `${name} built ${address}`).toBe("");
      }
    }
    expect(checked).toBeGreaterThan(0);
  });

  it("is mounted by the router, every one", () => {
    const mounted = mountedIn(app());
    expect(mounted.length, "the router mounts no route, so this checked nothing").toBeGreaterThan(
      0,
    );
    expect([...new Set(mounted)].sort()).toEqual(Object.keys(table()).sort());
  });

  it("reads which routes the router mounts", () => {
    expect(mountedIn(`<Route path={ROUTES.home} element={<Home />} />`)).toEqual(["home"]);
    expect(mountedIn(`<Route path="/elsewhere" element={<Home />} />`)).toEqual([]);
    expect(mountedIn(`<Route\n  path={ROUTES.home}\n  element={<Home />}\n/>`)).toEqual(["home"]);
  });
});

describe("where a row opens", () => {
  it("carries the version, because a component name is not unique in a build", () => {
    expect(
      findingAt(
        { product: "sonic", branch_or_tag: "main", variant: "broadcom" },
        {
          vulnerability: "CVE-2024-1",
          component: "zlib",
          version: "1.2.11",
        },
      ),
    ).toBe(
      "/products/sonic/branches-and-tags/main/variants/broadcom/findings/CVE-2024-1/components/zlib?version=1.2.11",
    );
  });

  it("carries the list as one value, so a filter added to the list needs nothing here", () => {
    const at = findingAt(
      { product: "sonic", branch_or_tag: "main", variant: "broadcom" },
      { vulnerability: "CVE-2024-1", component: "zlib", version: "" },
      "state=undecided&offset=50",
    );
    const asked = new URLSearchParams(at.split("?")[1]);
    expect(asked.get("from")).toBe("state=undecided&offset=50");
    expect(asked.has("version")).toBe(false);
  });

  // A rule prepares a decision and a person proposes it, so what travels to the
  // finding is which filter was picked. The name rather than the words: the
  // filter decides what it says, and a copy in the address would go stale the
  // moment somebody saved over the name.
  it("names the saved filter a prepared decision comes from", () => {
    const at = findingAt(
      { product: "sonic", branch_or_tag: "main", variant: "broadcom" },
      { vulnerability: "CVE-2024-1", component: "zlib", version: "" },
      "state=undecided",
      "overdue kernel",
    );
    expect(new URLSearchParams(at.split("?")[1]).get("rule")).toBe("overdue kernel");
  });

  it("says nothing about a rule where no filter prepares one", () => {
    const at = findingAt(
      { product: "sonic", branch_or_tag: "main", variant: "broadcom" },
      { vulnerability: "CVE-2024-1", component: "zlib", version: "" },
      "",
    );
    expect(new URLSearchParams(at.split("?")[1]).has("rule")).toBe(false);
  });
});

describe("a code findings address", () => {
  it("carries only a state and a method the list takes", () => {
    // @ts-expect-error - a state the code findings list does not have
    expect(routes.codeFindingsAt("sonic", { state: "closed" })).toContain("state=closed");
    // @ts-expect-error - a method the code findings list does not have
    expect(routes.codeFindingsAcrossAt({ method: "fuzzing" })).toContain("method=fuzzing");
  });
});
