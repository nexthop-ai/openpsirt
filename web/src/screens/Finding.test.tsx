// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { Link } from "react-router-dom";
import { beforeEach, describe, expect, it } from "vitest";
import { belongTo } from "../app/drafts";
import { Finding } from "./Finding";
import { press } from "../test/controls";
import { location, mounted, screen, serve, settle } from "../test/mount";

const mount = mounted();

beforeEach(() => {
  window.localStorage.clear();
  belongTo("oidc:ana");
});

const ADDRESS =
  "/products/sonic/branches-and-tags/master/variants/broadcom/findings/CVE-2026-1/components/libnl";
const PATTERN =
  "/products/:product/branches-and-tags/:branch_or_tag/variants/:variant/findings/:issue/components/:component";

// Two decisions standing on one finding, each with a summary of its own.
const finding = {
  vulnerability: "CVE-2026-1",
  component: "libnl",
  severity: "high",
  occurrences: [],
  standing: [
    { decision_occurrence_id: 11, decision_id: 101, occurrences: 3, state: "proposed" },
    { decision_occurrence_id: 12, decision_id: 102, occurrences: 7, state: "proposed" },
  ],
};

function decision(id: number, decisionId: number) {
  return {
    decision_occurrence: { id, decision_id: decisionId, outcome: "wont-fix", state: "proposed" },
    proposed_by: "bob",
  };
}

function serving(decisions: Record<number, unknown>, about: typeof finding = finding) {
  serve((path, init) => {
    if (path === "/v1/session/me") {
      return {
        data: {
          identity: "ana",
          name: "Ana",
          admin: false,
          kind: "person",
          reach: [{ product: "sonic", name: "sonic", triages_public: true, may_triage: true }],
        },
      };
    }
    if (path.endsWith("/components/{component}")) return { data: about };
    if (path === "/v1/decision-occurrences/{id}") {
      const id = (init as { params: { path: { id: number } } }).params.path.id;
      const answer = decisions[id];
      return answer ? { data: answer } : { status: 500 };
    }
    return { data: { items: [], total: 0 } };
  });
}

function card(decisionId: number): HTMLElement | undefined {
  return Array.from(mount.host().querySelectorAll<HTMLElement>(".card.standing")).find(
    (each) => each.querySelector("h3 .id")?.textContent === `#${decisionId}`,
  );
}

describe("the decisions standing on a finding", () => {
  it("draws each decision with its own summary when an earlier read fails", async () => {
    serving({ 12: decision(12, 102) });
    mount.render(screen(<Finding />, ADDRESS, PATTERN));
    await settle();
    expect(card(101)).toBeUndefined();
    expect(card(102)?.textContent).toContain("7 occurrences here");
    expect(mount.host().textContent).toContain("CVE-2026-1");
  });

  it("draws both decisions, each with its own summary, when both are read", async () => {
    serving({ 11: decision(11, 101), 12: decision(12, 102) });
    mount.render(screen(<Finding />, ADDRESS, PATTERN));
    await settle();
    expect(card(101)?.textContent).toContain("3 occurrences here");
    expect(card(102)?.textContent).toContain("7 occurrences here");
  });

  it("draws every decision standing, however many there are", async () => {
    // Past any sample size: a decision left undrawn reads as an occurrence
    // nobody decided, with no control to approve or revise it.
    const many = Array.from({ length: 12 }, (_, i) => i + 1);
    serving(Object.fromEntries(many.map((n) => [n, decision(n, 100 + n)])), {
      ...finding,
      standing: many.map((n) => ({
        decision_occurrence_id: n,
        decision_id: 100 + n,
        occurrences: n,
        state: "proposed",
      })),
    });
    mount.render(screen(<Finding />, ADDRESS, PATTERN));
    await settle();
    for (const n of many) expect(card(100 + n)?.textContent).toContain(`${n} occurrence`);
  });
});

describe("what the build says about a finding", () => {
  it("shows a claim's status notes beside it, as written", async () => {
    const notes = "Backported from 3.9 in **patch 12**; <i>not</i> a version bump";
    serving({}, {
      ...finding,
      standing: [],
      claimed: [{ status: "fixed", subject: "libnl", version: "3.8", notes }],
    } as typeof finding);
    mount.render(screen(<Finding />, ADDRESS, PATTERN));
    await settle();
    const says = Array.from(mount.host().querySelectorAll<HTMLElement>(".card")).find(
      (each) => each.querySelector("h3")?.textContent === "Build says",
    );
    expect(says?.textContent).toContain("says fixed of libnl 3.8");
    expect(says?.textContent).toContain(notes);
    expect(says?.querySelector(".why i, .why strong")).toBeNull();
  });
});

describe("a finding matched under another name", () => {
  it("names it, and closes a correction begun on the finding before", async () => {
    serving({}, { ...finding, standing: [], matched_names: ["haxx:libcurl"] } as typeof finding);
    mount.render(
      screen(
        <>
          <Link to={ADDRESS}>first finding</Link>
          <Link to={ADDRESS.replace("CVE-2026-1", "CVE-2026-2")}>second finding</Link>
          <Finding />
        </>,
        ADDRESS,
        PATTERN,
      ),
    );
    const walk = async (to: string) => {
      const link = Array.from(mount.host().querySelectorAll("a")).find(
        (each) => each.textContent === to,
      );
      await act(async () => link?.click());
      await settle();
    };
    await settle();
    expect(mount.host().textContent).toContain("haxx:libcurl");
    // Both read once, so the walk after the press draws no loading state,
    // which would drop the form by itself.
    await walk("second finding");
    await walk("first finding");
    await press(mount.host(), "Different product");
    expect(mount.host().querySelector("#correctionreasoning")).not.toBeNull();
    await walk("second finding");
    expect(location()).toContain("CVE-2026-2");
    expect(mount.host().textContent).toContain("Different product");
    expect(mount.host().querySelector("#correctionreasoning")).toBeNull();
  });
});
