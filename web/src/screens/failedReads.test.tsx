// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { sentText } from "../test/textAnswers";
import { act } from "react";
import type { Who } from "../app/session";
import { describe, expect, it } from "vitest";
import { Uploads } from "./Uploads";
import { InventoryCompare } from "./InventoryCompare";
import { Incidents } from "./Incidents";
import { GrantGrid } from "./GrantGrid";
import { Home } from "./Home";
import { Revisions, Standing } from "./FindingDecision";
import { Products } from "./Products";
import { Decide } from "../ui/Decide";
import { PUBLISHED } from "../test/outcomes";
import { DECIDING_AT } from "../test/deciding";
import { Notices } from "../ui/Notices";
import { answer, screen, serve, settle, mounted } from "../test/mount";
import { readingDependencies } from "../test/reach";

// A secondary read that fails is said, on the screens that read one beside
// their main list. Drawn as its empty answer, a failure states something
// nobody computed.
const mount = mounted();

const BUILD = "/products/:product/branches-and-tags/:branch_or_tag/variants/:variant";

function failing(path: string) {
  serve((asked) => {
    if (asked === path || (path.startsWith("*") && asked.endsWith(path.slice(1)))) {
      return { status: 503 };
    }
    if (asked === "/v1/session/me") {
      return {
        data: {
          identity: "ana",
          name: "Ana",
          admin: true,
          kind: "person",
          reach: [],
          outcomes: PUBLISHED,
        },
      };
    }
    return { data: { items: [], total: 0 } };
  });
}

type Queried = { from?: string; by?: string[]; every?: { column?: string; last?: number } };

// Every read answered, and each chart query refused where fails says so,
// answered with nothing otherwise.
function failingQuery(fails: (query: Queried, text: string) => boolean) {
  failing("none");
  answer("POST", (path, init) => {
    if (path !== "/v1/query") return undefined;
    const query = (init as { body: Queried }).body;
    if (fails(query, sentText(init))) return { status: 503 };
    return { data: { columns: [], rows: [], truncated: false, notes: {} } };
  });
}

const ANA: Who = {
  identity: "ana",
  name: "Ana",
  admin: false,
  kind: "person",
  reach: [readingDependencies("sonic")],
  outcomes: [],
};

describe("a secondary read that fails", () => {
  it("says which builds went quiet could not be read", async () => {
    failing("/v1/last-uploads");
    mount.render(
      screen(
        <Uploads />,
        "/products/sonic/branches-and-tags/master/variants/x/uploads",
        `${BUILD}/uploads`,
      ),
    );
    await settle();
    expect(mount.host().textContent).toContain("Which builds have gone quiet could not be read.");
  });

  it("says the windows could not be read rather than that none are declared", async () => {
    failing("/v1/response-windows");
    mount.render(screen(<Incidents />));
    await settle();
    const text = mount.host().textContent ?? "";
    expect(text).toContain("The windows could not be read.");
    expect(text).not.toContain("None declared.");
  });

  it("says the builds to compare could not be read", async () => {
    failing("/v1/products/{product}/branches-and-tags");
    mount.render(
      screen(
        <InventoryCompare />,
        "/products/sonic/comparison/inventory",
        "/products/:product/comparison/inventory",
      ),
    );
    await settle();
    expect(mount.host().textContent).toContain("The builds to compare could not be read.");
  });

  it("says the incidents figure could not be read rather than drawing no tile", async () => {
    failing("/v1/incidents");
    mount.render(screen(<Home who={ANA} />));
    await settle();
    const tile = Array.from(mount.host().querySelectorAll(".kpi")).find((each) =>
      each.textContent?.includes("Incidents"),
    );
    expect(tile).toBeDefined();
    expect(tile?.querySelector(".count-failed")).not.toBeNull();
  });

  it("says how long a build may go quiet could not be read rather than a week", async () => {
    failing("/v1/last-uploads");
    mount.render(screen(<Home who={ANA} />));
    await settle();
    const text = mount.host().textContent ?? "";
    expect(text).toContain("Quiet after");
    expect(text).not.toContain("7 days");
    expect(mount.host().querySelector(".count-failed")).not.toBeNull();
  });

  it("says the releases could not be read, beside the calendar's trend", async () => {
    failingQuery((query) => !!query.by?.includes("release"));
    mount.render(
      screen(<Home who={ANA} />, "/products/sonic/branches-and-tags/master/variants/x", BUILD),
    );
    await settle();
    expect(mount.host().textContent).toContain("The releases could not be read.");
    expect(mount.host().textContent).toContain("Trend: open, new and corrected issues");
  });

  it("says no build is flagged quiet where the setting could not be read", async () => {
    failing("/v1/last-uploads");
    mount.render(screen(<Products who={{ ...ANA, admin: true }} />));
    await settle();
    expect(mount.host().textContent).toContain(
      "How long a build may go unscanned could not be read, so nothing is flagged.",
    );
  });

  it("says other builds could not be read rather than that none match", async () => {
    failing("*/reach");
    mount.render(
      screen(
        <Decide
          at={DECIDING_AT}
          occurrences={[{ occurrence: "p1", component: "openssl" }]}
          onDone={() => undefined}
        />,
      ),
    );
    await settle();
    const text = mount.host().textContent ?? "";
    expect(text).toContain("Other builds with this component could not be read.");
    expect(text).not.toContain("other builds match");
  });

  it("says who approved a decision is unknown rather than that nobody had to", async () => {
    failing("/v1/decisions/{id}/approvals");
    mount.render(
      screen(
        <Standing
          decision={{
            decision_occurrence: {
              decision_id: 4,
              state: "approved",
              needs_approval: false,
              outcome: "not-applicable",
              reasoning: "Unreachable.",
            },
            age_days: 1,
            occurrence: { occurrence: "p1", product: "sonic", vulnerability: "CVE-2026-1" },
            proposed_at: "2026-10-01T00:00:00Z",
            proposed_by: "bo",
            reasoning: "Unreachable.",
          }}
          occurrences={[]}
          mine={false}
          mayApprove={false}
          onRevised={() => undefined}
          about={{ product: "sonic", vulnerability: "CVE-2026-1" }}
        />,
      ),
    );
    await settle();
    const text = mount.host().textContent ?? "";
    expect(text).toContain("who approved it could not be read");
    expect(text).not.toContain("needed nobody");
  });

  it("draws no severity ring over a trend that could not be read", async () => {
    failingQuery((_query, text) => text.includes("EVERY as_of"));
    mount.render(
      screen(
        <Home
          who={{
            identity: "ana",
            name: "Ana",
            admin: false,
            kind: "person",
            reach: [readingDependencies("sonic")],
            outcomes: [],
          }}
        />,
      ),
    );
    await settle();
    // The calendar's points, so the severity panel draws the read that failed.
    const scanned = [...mount.host().querySelectorAll("button")].find(
      (each) => each.textContent === "Scan date",
    );
    await act(async () => scanned?.click());
    await settle();
    const text = mount.host().textContent ?? "";
    expect(text).toContain("The trend could not be read.");
    expect(text).not.toContain("Nothing is open.");
    expect(text).not.toContain("Not enough history yet.");
  });

  it("draws no trend by build date that could not be read", async () => {
    failingQuery((_query, text) => text.includes("EVERY built_at"));
    mount.render(
      screen(
        <Home
          who={{
            identity: "ana",
            name: "Ana",
            admin: false,
            kind: "person",
            reach: [readingDependencies("sonic")],
            outcomes: [],
          }}
        />,
      ),
    );
    await settle();
    const text = mount.host().textContent ?? "";
    expect(text).toContain("The trend could not be read.");
    expect(text).not.toContain("No scanned uploads to plot.");
    expect(text).not.toContain("Not enough history yet.");
  });

  it("says the products could not be read rather than that none are declared", async () => {
    failing("/v1/products");
    mount.render(
      screen(
        <GrantGrid
          holds={[]}
          busy={false}
          onGrant={() => undefined}
          onWithdraw={() => undefined}
          onGrantEverywhere={() => undefined}
          onWithdrawEverywhere={() => undefined}
        />,
      ),
    );
    await settle();
    const text = mount.host().textContent ?? "";
    expect(text).toContain("The products could not be read.");
    expect(text).not.toContain("No products declared yet.");
  });

  it("says the notices could not be read rather than that nothing is waiting", async () => {
    failing("/v1/notifications");
    mount.render(screen(<Notices />));
    await settle();
    const bell = mount.host().querySelector<HTMLButtonElement>("button.bell");
    expect(bell?.getAttribute("aria-label")).toBe("Notices could not be read");
    await act(async () => bell?.click());
    await settle();
    const text = mount.host().textContent ?? "";
    expect(text).toContain("Notices could not be read.");
    expect(text).not.toContain("Nothing is waiting on you.");
  });

  it("says a decision's revisions could not be read rather than drawing none", async () => {
    failing("/v1/decisions/{id}/revisions");
    mount.render(screen(<Revisions decisionId={4} />));
    await settle();
    expect(mount.host().textContent).toContain("The revision history could not be read.");
  });

  it("says who approved a revision is unknown rather than that nobody did", async () => {
    serve((asked) => {
      if (asked === "/v1/decisions/{id}/approvals") return { status: 503 };
      if (asked === "/v1/decisions/{id}/revisions") {
        return { data: { items: [{ id: 1, ordinal: 1, body: "Unreachable." }] } };
      }
      return { data: { items: [], total: 0 } };
    });
    mount.render(screen(<Revisions decisionId={4} />));
    await settle();
    const text = mount.host().textContent ?? "";
    expect(text).toContain("Approvals could not be read");
    expect(text).not.toContain("Never approved");
  });
});
