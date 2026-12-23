// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import type { Who } from "../app/session";
import { describe, expect, it } from "vitest";
import { Decision } from "./Decision";
import { accept, client, mounted, screen, serve, settle, watchInvalidations } from "../test/mount";
import { change, only } from "../test/controls";

const mount = mounted();

const ANA: Who = {
  identity: "ana",
  name: "Ana",
  admin: false,
  kind: "person",
  reach: [],
  outcomes: [],
};

describe("re-affirming a lapsed decision from its own page", () => {
  it("refreshes every list the re-made decision joins, the proposer's own among them", async () => {
    serve((path) => {
      if (path === "/v1/session/me") return { data: ANA };
      if (path === "/v1/decisions/{id}") {
        return {
          data: {
            decision: { id: 4, proposed_by: "ana" },
            occurrence: { product: "sonic", vulnerability: "CVE-2026-1" },
            argument: { outcome: "not-applicable" },
            issues: 1,
            occurrences: 1,
            age_days: 1,
            reaffirmable: true,
          },
        };
      }
      return { data: { items: [], total: 0 } };
    });
    accept(() => ({ data: { decision_id: 9, waiting: false } }));
    const queries = client();
    mount.render(screen(<Decision who={ANA} />, "/decisions/4", "/decisions/:id", queries));
    await settle();
    const invalidated = watchInvalidations(queries);
    const box = mount
      .host()
      .querySelector<HTMLTextAreaElement>(
        'textarea[placeholder="The reason it still holds, having checked again"]',
      );
    if (!box) throw new Error("no re-affirm form");
    change(box, "Checked again.");
    const button = Array.from(mount.host().querySelectorAll("button")).find((each) =>
      each.textContent?.startsWith("Re-affirm all"),
    );
    await act(async () => button?.click());
    await settle();
    expect(invalidated()).toEqual(expect.arrayContaining(["decision", "my-decisions", "decided"]));
  });
});

describe("the stripe on a decision's page", () => {
  it("draws a proposed decision nothing waits on as in force", async () => {
    serve((path) => {
      if (path === "/v1/session/me") return { data: ANA };
      if (path === "/v1/decisions/{id}") {
        return {
          data: {
            decision: { id: 4, proposed_by: "ana" },
            occurrence: { product: "sonic", vulnerability: "CVE-2026-1" },
            argument: { outcome: "not-applicable" },
            happened: "waiting",
            issues: 1,
            occurrences: 1,
            age_days: 1,
          },
        };
      }
      return { data: { items: [], total: 0 } };
    });
    mount.render(screen(<Decision who={ANA} />, "/decisions/4", "/decisions/:id", client()));
    await settle();
    const card = mount.host().querySelector(".card.standing");
    expect(card?.classList.contains("approved")).toBe(true);
    expect(card?.classList.contains("pending")).toBe(false);
  });
});

describe("a correction by source paths on its own page", () => {
  it("names no severity, version or finding of the issue it is stored against", async () => {
    serve((path) => {
      if (path === "/v1/session/me") return { data: ANA };
      if (path === "/v1/decisions/{id}") {
        return {
          data: {
            decision: { id: 2, kind: "source", proposed_by: "ana" },
            occurrence: { product: "sonic", vulnerability: "CVE-2026-64066" },
            argument: { outcome: "mismatched" },
            finding: {
              product: "sonic",
              branch_or_tag: "202611",
              variant: "mellanox",
              vulnerability: "CVE-2026-64066",
              component: "linux-perf",
              version: "6.12.115-2",
              severity: "critical",
            },
            source: { package: "linux-perf", source: "linux", paths: ["tools/perf"] },
            happened: "waiting",
            issues: 661,
            occurrences: 1,
            age_days: 1,
          },
        };
      }
      return { data: { items: [], total: 0 } };
    });
    mount.render(screen(<Decision who={ANA} />, "/decisions/2", "/decisions/:id", client()));
    await settle();
    const text = mount.host().textContent ?? "";
    expect(text).toContain("tools/perf");
    expect(text).not.toContain("Open the finding");
    expect(text).not.toContain("6.12.115-2");
  });

  it("is headed by the rule, not the issue it is stored against", async () => {
    serve((path) => {
      if (path === "/v1/session/me") return { data: ANA };
      if (path === "/v1/decisions/{id}") {
        return {
          data: {
            decision: { id: 2, kind: "source", proposed_by: "ana" },
            occurrence: { product: "sonic", vulnerability: "CVE-2026-64066" },
            argument: { outcome: "mismatched" },
            source: { package: "linux-perf", source: "linux", paths: ["tools/perf"] },
            happened: "waiting",
            issues: 1,
            occurrences: 1,
            age_days: 1,
          },
        };
      }
      return { data: { items: [], total: 0 } };
    });
    mount.render(screen(<Decision who={ANA} />, "/decisions/2", "/decisions/:id", client()));
    await settle();
    const heading = mount.host().querySelector("h2")?.textContent ?? "";
    expect(heading).toContain("linux-perf through linux");
    expect(heading).not.toContain("CVE-2026-64066");
  });

  it("is headed by the name where it is a correction by name", async () => {
    serve((path) => {
      if (path === "/v1/session/me") return { data: ANA };
      if (path === "/v1/decisions/{id}") {
        return {
          data: {
            decision: { id: 2, kind: "name", proposed_by: "ana" },
            occurrence: { product: "sonic", vulnerability: "CVE-2026-64066" },
            argument: { outcome: "mismatched" },
            source: { package: "curl", source: "haxx:libcurl", paths: [] },
            happened: "waiting",
            issues: 1,
            occurrences: 1,
            age_days: 1,
          },
        };
      }
      return { data: { items: [], total: 0 } };
    });
    mount.render(screen(<Decision who={ANA} />, "/decisions/2", "/decisions/:id", client()));
    await settle();
    const heading = mount.host().querySelector("h2")?.textContent ?? "";
    expect(heading).toContain("curl as haxx:libcurl");
    expect(heading).not.toContain("CVE-2026-64066");
    expect(mount.host().textContent).toContain("matched under this name alone");
    expect(mount.host().textContent).not.toContain("Built from");
  });
});

describe("the answer a second person gives", () => {
  // The decision waits on somebody who agrees to public findings in sonic.
  function waiting(proposedBy: string, undisclosed = false, securityTesting = false) {
    return {
      decision: { id: 4, proposed_by: proposedBy },
      occurrence: { product: "sonic", vulnerability: "CVE-2026-1" },
      argument: { outcome: "not-applicable" },
      happened: "waiting",
      undisclosed,
      security_testing: securityTesting,
      issues: 1,
      occurrences: 1,
      age_days: 1,
    };
  }

  async function drawn(decision: object, who: Who) {
    serve((path) => {
      if (path === "/v1/session/me") return { data: who };
      if (path === "/v1/decisions/{id}") return { data: decision };
      return { data: { items: [], total: 0 } };
    });
    const sent = accept(() => ({ data: {} }));
    mount.render(screen(<Decision who={who} />, "/decisions/4", "/decisions/:id"));
    await settle();
    return sent;
  }

  const BO: Who = {
    ...ANA,
    identity: "bo",
    name: "Bo",
    reach: [{ product: "sonic", agrees_public: true }] as unknown as Who["reach"],
  };
  const agree = () =>
    Array.from(mount.host().querySelectorAll("button")).find(
      (each) => each.textContent === "Agree",
    );

  it("offers the proposer no Agree, whatever they hold", async () => {
    await drawn(waiting("bo"), BO);
    expect(agree()).toBeUndefined();
  });

  it("offers somebody else who may agree an Agree, and sends it for this decision", async () => {
    const sent = await drawn(waiting("ana"), BO);
    await act(async () => agree()?.click());
    await settle();
    const [path, init] = only(sent);
    expect(path).toBe("/v1/decisions/{id}/approval");
    expect(init.params?.path).toEqual({ id: 4 });
  });

  it("offers no Agree on an undisclosed decision to somebody who agrees only to public ones", async () => {
    await drawn(waiting("ana", true), BO);
    expect(agree()).toBeUndefined();
  });

  // A code finding decision is at security testing visibility, and its second person holds the approver
  // capability: a private triager is refused it, and a security testing approver
  // who triages nothing undisclosed is not.
  it("offers no Agree on a code finding decision to a triager of undisclosed work", async () => {
    const privateTriager: Who = {
      ...BO,
      reach: [{ product: "sonic", agrees_private: true }] as unknown as Who["reach"],
    };
    await drawn(waiting("ana", true, true), privateTriager);
    expect(agree()).toBeUndefined();
  });

  it("offers Agree on a code finding decision to an approver of security testing work", async () => {
    const reviewer: Who = {
      ...BO,
      reach: [{ product: "sonic", agrees_security_testing: true }] as unknown as Who["reach"],
    };
    await drawn(waiting("ana", true, true), reviewer);
    expect(agree()).toBeDefined();
  });
});

describe("a decision about security testing material read by somebody who may not argue it", () => {
  async function drawn(may: Record<string, boolean>) {
    const reader: Who = {
      ...ANA,
      identity: "bo",
      reach: [{ product: "sonic", ...may }] as unknown as Who["reach"],
    };
    serve((path) => {
      if (path === "/v1/session/me") return { data: reader };
      if (path === "/v1/decisions/{id}") {
        return {
          data: {
            decision: { id: 4, proposed_by: "ana" },
            occurrence: { product: "sonic", vulnerability: "clang-tidy/leak" },
            argument: { outcome: "confirmed" },
            happened: "waiting",
            security_testing: true,
            issues: 1,
            occurrences: 1,
            age_days: 1,
          },
        };
      }
      return { data: { items: [], total: 0 } };
    });
    mount.render(screen(<Decision who={reader} />, "/decisions/4", "/decisions/:id", client()));
    await settle();
    const text = mount.host().textContent ?? "";
    const buttons = Array.from(mount.host().querySelectorAll("button")).map((b) => b.textContent);
    return {
      comments: text.includes("Add a comment"),
      links: buttons.includes("Link it"),
      revises: buttons.includes("Revise reasoning") && buttons.includes("Withdraw…"),
    };
  }

  it("offers no comment box, link, revision or withdrawal to somebody who only reads it", async () => {
    expect(await drawn({ reads_private: true })).toEqual({
      comments: false,
      links: false,
      revises: false,
    });
  });

  it("offers a comment box to an approver and every write to a triager", async () => {
    expect(await drawn({ agrees_security_testing: true })).toEqual({
      comments: true,
      links: false,
      revises: false,
    });
    expect(await drawn({ triages_security_testing: true })).toEqual({
      comments: true,
      links: true,
      revises: true,
    });
  });
});
