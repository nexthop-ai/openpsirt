// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { FindingsTable, type Decided } from "./FindingsTable";
import { identityOf, type Row } from "./list";
import { mounted, screen, settle } from "../test/mount";

const mount = mounted();

const row = (issue: string) =>
  ({
    product: "sonic",
    vulnerability: issue,
    fold: `libfoo ${issue}`,
    component: "libfoo",
    version: "1.2.3",
    state: "waiting",
  }) as unknown as Row;

async function draw(rows: Row[], decided: Decided) {
  mount.render(
    screen(
      <FindingsTable
        rows={rows}
        shownKeys={rows.map(identityOf)}
        picked={new Map()}
        pick={() => {}}
        pickAll={() => {}}
        spanning={false}
        oneBuild
        sortable={(label) => label}
        buildOf={() => ({ product: "sonic", branch_or_tag: "master", variant: "broadcom" })}
        siblings={new Map()}
        carrying=""
        prepared={null}
        set={() => {}}
        hide={() => {}}
        peeking={null}
        setPeeking={() => {}}
        onDecided={() => {}}
        cursor={-1}
        decided={decided}
        onDismiss={() => {}}
      />,
    ),
  );
  await settle();
}

// A decision that waits, recorded from the preview of the row named.
const decided = (key: string, next: string | null): Decided => ({
  key,
  next,
  issue: "CVE-2026-1",
  recorded: {
    decisionId: 7,
    recorded: 1,
    covered: 1,
    left: 0,
    needsApproval: true,
    applied: [],
    matching: 0,
    outcome: "not-applicable",
  },
});

describe("the confirmation of a decision taken from a row's preview", () => {
  // Verified by removing the fallback after the rows: the confirmation and
  // its link go with it and this fails.
  it("stays on the page when the decided row was the last and has left the list", async () => {
    const left = row("CVE-2026-1");
    await draw([row("CVE-2026-2")], decided(identityOf(left), null));
    const links = Array.from(mount.host().querySelectorAll("a")).map((each) => each.textContent);
    expect(links).toContain("Open the decision →");
  });

  it("is drawn once, in the decided row's place, when the row after it is listed", async () => {
    const left = row("CVE-2026-1");
    const next = row("CVE-2026-2");
    await draw([next], decided(identityOf(left), identityOf(next)));
    expect(mount.host().querySelectorAll('[role="status"]').length).toBe(1);
  });
});

describe("a row whose issue has no known date", () => {
  it("says the publication date is unknown", async () => {
    const undated = { ...row("CVE-2026-1"), publication_unknown: true } as Row;
    await draw([undated, row("CVE-2026-2")], decided("none", null));
    const said = mount.host().textContent ?? "";
    expect(said.match(/publication date unknown/g)).toHaveLength(1);
  });
});

describe("a row's package type", () => {
  const typeOf = () => mount.host().querySelector(".compline .hint");

  it("is named after the package in plain words, with the type on hover", async () => {
    await draw([{ ...row("CVE-2026-1"), ecosystem: "pypi" } as Row], decided("none", null));
    expect(typeOf()?.textContent).toBe("Python");
    expect(typeOf()?.getAttribute("title")).toBe("pypi");
  });

  it("is absent where the package identifier names no type", async () => {
    await draw([row("CVE-2026-1")], decided("none", null));
    expect(typeOf()).toBeNull();
  });
});
