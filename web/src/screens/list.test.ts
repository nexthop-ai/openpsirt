// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import {
  LEAST_FIRST,
  daysBack,
  ORDERS,
  SORTS,
  asAsked,
  fromAt,
  identityOf,
  listQuery,
  pageSize,
  where,
  widened,
  windowFor,
  withEach,
  withinBuild,
  acrossProducts,
  type Row,
} from "./list";

// The list's address is the list. What is tested here is the part a second
// screen depends on: the finding walks the list it came from by asking the
// server the same question, so the translation from address to query, and the
// arithmetic that finds the row either side, both have to be right somewhere
// nothing renders.

describe("the window a finding asks for", () => {
  it("reaches one row past the end of the page", () => {
    // The first page: there is nothing before it, and one row after it.
    expect(windowFor(0, 50)).toEqual({ offset: 0, limit: 51 });
  });

  it("reaches one row either side of a later page", () => {
    expect(windowFor(50, 50)).toEqual({ offset: 49, limit: 52 });
  });

  it("keeps the last row of the largest page inside its own window", () => {
    // At the largest page there is no room to widen, so the window is the page
    // itself and the walk ends at the page edge. Widening backward alone
    // shifted the window back a row, which put the page's last row outside it
    // — and the finding screen, which locates itself in the window by
    // identity, then drew no walk at all.
    expect(windowFor(0, 200)).toEqual({ offset: 0, limit: 200 });
    expect(windowFor(200, 200)).toEqual({ offset: 200, limit: 200 });
    expect(windowFor(400, 200)).toEqual({ offset: 400, limit: 200 });
  });
});

describe("the list a neighbor carries", () => {
  it("keeps the filters and drops an offset of zero", () => {
    expect(fromAt("state=undecided&offset=50", 3, 50)).toBe("state=undecided");
  });

  it("moves the page on when the walk crosses a boundary", () => {
    expect(fromAt("state=undecided", 50, 50)).toBe("state=undecided&offset=50");
    expect(fromAt("offset=50", 99, 50)).toBe("offset=50");
    expect(fromAt("offset=50", 100, 50)).toBe("offset=100");
  });
});

describe("the filters as the server takes them", () => {
  it("asks for nothing where the address says nothing", () => {
    expect(listQuery(new URLSearchParams())).toEqual({ limit: 50, offset: 0 });
  });

  it("sends a decision's states only with the decision", () => {
    expect(
      listQuery(new URLSearchParams("decision=12&decision_state=lapsed&decision_state=bogus")),
    ).toMatchObject({ decision: 12, decision_state: ["lapsed"] });
    const alone = listQuery(new URLSearchParams("decision_state=lapsed&decision=soon"));
    expect(alone).not.toHaveProperty("decision");
    expect(alone).not.toHaveProperty("decision_state");
  });

  it("carries what the address says", () => {
    const asked = listQuery(
      new URLSearchParams(
        "sort=severity&asc=yes&floor=high&exploited=1&state=undecided&hide=zlib&hide=curl&running=overdue&open_for=30",
      ),
    );
    expect(asked).toMatchObject({
      sort: "severity",
      asc: true,
      severity: "high",
      exploited: true,
      state: ["undecided"],
      exclude: ["zlib", "curl"],
      overdue: true,
      open_for: 30,
    });
    expect(asked).not.toHaveProperty("due_within");
  });

  it("reads a hidden name holding a comma as one name", () => {
    expect(listQuery(new URLSearchParams([["hide", "a,b"]]))).toMatchObject({ exclude: ["a,b"] });
  });

  it("asks for every value of a filter the address repeats", () => {
    // "Undecided or waiting" is one question — everything nobody has finished
    // with — and a single value could not ask it.
    const asked = listQuery(
      new URLSearchParams(
        "state=undecided&state=waiting&fix_state=none&fix_state=unscheduled" +
          "&ecosystem=deb&ecosystem=golang&outcome=deferred",
      ),
    );
    expect(asked).toMatchObject({
      state: ["undecided", "waiting"],
      fix_state: ["none", "unscheduled"],
      ecosystem: ["deb", "golang"],
      outcome: ["deferred"],
    });
  });

  it("asks for every word typed into a filter that holds words", () => {
    const asked = listQuery(
      new URLSearchParams(
        "component=openssl&component=libssl3&label=waiting&label=escalated" +
          "&weakness=CWE-787&weakness=CWE-125&vex_publisher=debian&assigned=me&assigned=nobody",
      ),
    );
    expect(asked).toMatchObject({
      component: ["openssl", "libssl3"],
      label: ["waiting", "escalated"],
      weakness: ["CWE-787", "CWE-125"],
      vex_publisher: ["debian"],
      assigned: ["me", "nobody"],
    });
  });

  it("asks for nothing where a repeated filter is empty", () => {
    // An empty word in the address is a filter that was cleared, not a value
    // nothing is ever in — left in, it would narrow the list to nothing.
    const asked = listQuery(
      new URLSearchParams(
        "state=&outcome=&fix_state=&ecosystem=&component=&label=&weakness=&vex_publisher=&assigned=",
      ),
    );
    expect(asked).toEqual({ limit: 50, offset: 0 });
  });

  it("leaves out what a promised upgrade answers, unless the address says otherwise", () => {
    // A promise is made instead of deciding covered work again one finding at
    // a time. Written into the address rather than applied on the way to the
    // server, so it is a chip like every other filter — and the
    // by-component view, where the upgrade is managed, is untouched.
    expect(asAsked(new URLSearchParams(), "issues").get("planned")).toBe("unplanned");
    expect(asAsked(new URLSearchParams(), "components").get("planned")).toBe(null);
    // Whatever the reader said stands, including asking for both.
    expect(asAsked(new URLSearchParams("planned=planned"), "issues").get("planned")).toBe(
      "planned",
    );
    expect(asAsked(new URLSearchParams("planned=either"), "issues").get("planned")).toBe("either");
    // And "either" is how the address says "ask for everything", which the
    // query then does not send at all.
    expect(listQuery(new URLSearchParams("planned=either"))).not.toHaveProperty("planned");
    expect(listQuery(new URLSearchParams("planned=unplanned"))).toMatchObject({
      planned: "unplanned",
    });
  });

  it("keeps to the releases work can land in, and says so in the address", () => {
    // No work lands in a tag whatever anybody decides about it, and none
    // lands in a release past end-of-life either. Both defaults are written
    // into the address, on every view, so each is a chip somebody can widen
    // rather than a narrowing the screen applies and does not mention.
    for (const view of ["issues", "components", "bumps"]) {
      const asked = asAsked(new URLSearchParams(), view);
      expect(asked.getAll("on")).toEqual(["branch"]);
      expect(asked.getAll("support")).toEqual(["in-support"]);
    }
    // Whatever the reader said stands, including both.
    const both = asAsked(new URLSearchParams("on=branch&on=tag&support=past-eol"), "issues");
    expect(both.getAll("on")).toEqual(["branch", "tag"]);
    expect(both.getAll("support")).toEqual(["past-eol"]);
    // And the two travel to the server separately, so widening one leaves the
    // other where it was.
    expect(listQuery(new URLSearchParams("on=branch&on=tag&support=in-support"))).toMatchObject({
      on: ["branch", "tag"],
      support: ["in-support"],
    });
  });

  it("takes a number of days as a window rather than as overdue", () => {
    expect(listQuery(new URLSearchParams("running=7"))).toMatchObject({ due_within: 7 });
  });

  it("leaves out a word the server would refuse, and keeps the rest", () => {
    // One stale word in a saved link otherwise refuses the whole request.
    const asked = listQuery(
      new URLSearchParams(
        "state=open&state=undecided&floor=severe&sort=newest&outcome=bogus&outcome=patch-needed" +
          "&origin=robot&planned=maybe&variants=some&on=trunk&assigned=them&fix_state=gone",
      ),
    );
    expect(asked).toMatchObject({ state: ["undecided"], outcome: ["patch-needed"] });
    for (const key of [
      "severity",
      "sort",
      "origin",
      "planned",
      "across_variants",
      "on",
      "assigned",
      "fix_state",
    ]) {
      expect(asked, key).not.toHaveProperty(key);
    }
  });

  it("sends both ends of a stretch a report links with", () => {
    expect(
      listQuery(
        new URLSearchParams(
          "open_for=7&open_under=28&opened_after=2026-01-01&opened_before=2026-04-01",
        ),
      ),
    ).toMatchObject({
      open_for: 7,
      open_under: 28,
      opened_after: "2026-01-01",
      opened_before: "2026-04-01",
    });
  });

  it("refuses a page size nobody offered", () => {
    // It reaches the server as a limit, and the server has its own bound; the
    // point here is that the screen and the query agree on one number.
    expect(pageSize(new URLSearchParams("page=1000"))).toBe(50);
    expect(pageSize(new URLSearchParams("page=200"))).toBe(200);
  });

  it("leaves out a build the address does not name", () => {
    expect(where(new URLSearchParams("branch_or_tag=main"))).toEqual({ branch_or_tag: "main" });
    expect(where(new URLSearchParams())).toEqual({});
  });
});

describe("a row's identity", () => {
  // A row is one issue at one fold, in one product on the list that spans
  // products — the grain the server groups the list by. The identity is what a
  // selection, a preview and a key are held by.
  const row = { vulnerability: "CVE-2024-1", fold: "openssl 3.0.13 deb debian" } as Row;

  it("tells apart the same issue at the same fold in two products", () => {
    expect(identityOf({ ...row, product: "sonic" })).not.toBe(
      identityOf({ ...row, product: "edge" }),
    );
  });

  it("tells apart two folds of one issue", () => {
    expect(identityOf(row)).not.toBe(identityOf({ ...row, fold: "openssl 3.0.14 deb debian" }));
  });

  it("is the same for a row read afresh", () => {
    expect(identityOf({ ...row, occurrences: 3 } as Row)).toBe(
      identityOf({ ...row, occurrences: 9 } as Row),
    );
  });
});

describe("a number the address carries", () => {
  // `Number("")` is 0 and `Number("soon")` is NaN, and both went to the server
  // as they were: NaN reached it as the text "NaN", and 0 reached a parameter
  // whose stated minimum is 1. The address is somebody else's text like any
  // other, and a value outside what the server takes is a parameter to leave
  // off rather than one to send wrong.
  it("is left off where it is not a number at all", () => {
    expect(listQuery(new URLSearchParams("running=soon")).due_within).toBeUndefined();
    expect(listQuery(new URLSearchParams("open_for=lately")).open_for).toBeUndefined();
  });

  it("is left off where it is outside what the server takes", () => {
    expect(listQuery(new URLSearchParams("open_for=0")).open_for).toBeUndefined();
    expect(listQuery(new URLSearchParams("running=0")).due_within).toBeUndefined();
    expect(listQuery(new URLSearchParams("open_for=-3")).open_for).toBeUndefined();
  });

  it("is sent where it is one", () => {
    expect(listQuery(new URLSearchParams("open_for=14")).open_for).toBe(14);
    expect(listQuery(new URLSearchParams("running=7")).due_within).toBe(7);
  });

  it("reads an offset that is not a number as the first page", () => {
    expect(listQuery(new URLSearchParams("offset=nowhere")).offset).toBe(0);
    expect(listQuery(new URLSearchParams("offset=100")).offset).toBe(100);
  });
});

describe("every order the list offers", () => {
  it("names each of the server's own orders", () => {
    // The typing is what enforces this; the assertion is here so that the
    // reason is written down beside the words. An order the server gains and
    // the control does not offer is reachable by typing an address and by
    // nothing else, which is what happened to urgency and age.
    expect(Object.keys(ORDERS).sort()).toEqual(
      ["age", "deadline", "epss", "occurrences", "severity", "urgency"].sort(),
    );
  });

  it("puts the four column headers among them", () => {
    for (const word of Object.values(SORTS)) expect(ORDERS).toHaveProperty(word);
  });

  it("opens a deadline at the soonest and everything else at the worst", () => {
    // Due opened at the furthest-away date, which answers a question nobody
    // asks. Age is the same shape: what has sat here longest is the question.
    expect(LEAST_FIRST).toContain("deadline");
    expect(LEAST_FIRST).toContain("age");
    for (const word of ["severity", "epss", "occurrences", "urgency"] as const) {
      expect(LEAST_FIRST).not.toContain(word);
    }
  });
});

describe("a date the address carries", () => {
  it("is the date rather than the word", () => {
    // A relative word in an address means something different whenever the
    // link is opened, and every filter here lives in the address so that a
    // list can be sent to somebody.
    expect(daysBack(1, new Date("2026-03-01T09:30:00Z"))).toBe("2026-02-28");
    expect(daysBack(7, new Date("2026-01-03T00:00:00Z"))).toBe("2025-12-27");
  });

  it("crosses a leap day like any other", () => {
    expect(daysBack(1, new Date("2028-03-01T12:00:00Z"))).toBe("2028-02-29");
  });
});

describe("widening out of a scope", () => {
  // The query half of what widened() built, since the rest of it is a path.
  const query = (address: string) => new URLSearchParams(address.split("?")[1] ?? "");

  // The selection rides on the path, so widening is a move. What it must not
  // do is drop the narrowing somebody actually chose on the way: that is the
  // second surprise on top of the one the scope chip exists to end.
  it("carries the filters across", () => {
    const asked = new URLSearchParams("assigned=nobody&state=undecided&on=branch");
    const out = query(widened("/findings", asked));
    expect(out.get("assigned")).toBe("nobody");
    expect(out.get("state")).toBe("undecided");
    expect(out.get("on")).toBe("branch");
  });

  it("lets the address being built own the branch and the variant", () => {
    // findingsPath puts back whichever of these the new scope still has, so
    // carrying the old ones would name a build the new path is not about.
    const asked = new URLSearchParams("state=undecided&branch_or_tag=master&variant=broadcom");
    const out = query(widened("/products/sonic/findings?branch_or_tag=master", asked));
    expect(out.getAll("branch_or_tag")).toEqual(["master"]);
    expect(out.getAll("variant")).toEqual([]);
    expect(out.get("state")).toBe("undecided");
  });

  it("keeps every value of a filter that has several", () => {
    const asked = new URLSearchParams("state=undecided&state=waiting&state=lapsed");
    const out = query(widened("/findings", asked));
    expect(out.getAll("state")).toEqual(["undecided", "waiting", "lapsed"]);
  });

  it("asks for nothing where nothing was asked", () => {
    expect(widened("/findings", new URLSearchParams())).toBe("/findings");
  });

  it("drops a subtree, which is a walk over the build being widened out of", () => {
    const asked = new URLSearchParams("beneath=curl&beneath_version=8&state=undecided");
    const out = query(widened("/products/sonic/findings?branch_or_tag=master", asked));
    expect(out.get("beneath")).toBeNull();
    expect(out.get("beneath_version")).toBeNull();
    expect(out.get("state")).toBe("undecided");
  });

  it("drops a subtree started at a package identifier with the build", () => {
    const asked = new URLSearchParams("beneath_purl=pkg:github/sonic-net/sonic-swss");
    const out = query(widened("/products/sonic/findings?branch_or_tag=master", asked));
    expect(out.get("beneath_purl")).toBeNull();
  });
});

describe("a subtree's root", () => {
  it("drops what qualified the old root when it changes", () => {
    const asked = new URLSearchParams(
      "beneath=openssl&beneath_version=3.0.2&beneath_ecosystem=deb&beneath_namespace=debian",
    );
    const out = withEach(asked, { beneath: "zlib" });
    expect(out.get("beneath")).toBe("zlib");
    expect(out.get("beneath_version")).toBeNull();
    expect(out.get("beneath_ecosystem")).toBeNull();
    expect(out.get("beneath_namespace")).toBeNull();
  });

  it("named by a component replaces one named by a package identifier", () => {
    const asked = new URLSearchParams("beneath_purl=pkg:github/sonic-net/sonic-swss");
    const out = withEach(asked, { beneath: "zlib" });
    expect(out.get("beneath")).toBe("zlib");
    expect(out.get("beneath_purl")).toBeNull();
  });

  it("named by a package identifier replaces one named by a component", () => {
    const asked = new URLSearchParams("beneath=openssl&beneath_version=3.0.2");
    const out = withEach(asked, { beneath_purl: "pkg:github/sonic-net/sonic-swss" });
    expect(out.get("beneath_purl")).toBe("pkg:github/sonic-net/sonic-swss");
    expect(out.get("beneath")).toBeNull();
    expect(out.get("beneath_version")).toBeNull();
  });

  it("keeps a qualifier the same change names", () => {
    const out = withEach(new URLSearchParams(), { beneath: "zlib", beneath_version: "1.3" });
    expect(out.get("beneath_version")).toBe("1.3");
  });

  it("is not asked of a selection that is not one build", () => {
    const query = listQuery(new URLSearchParams("beneath=curl&beneath_version=8"));
    expect(withinBuild(query, true)).toMatchObject({ beneath: "curl", beneath_version: "8" });
    expect(withinBuild(query, false)).not.toHaveProperty("beneath");
    expect(withinBuild(query, false)).not.toHaveProperty("beneath_version");
  });

  it("starts at every component of a package where the address names one", () => {
    const query = listQuery(new URLSearchParams("beneath_purl=pkg:github/sonic-net/sonic-swss"));
    expect(withinBuild(query, true)).toMatchObject({
      beneath_purl: "pkg:github/sonic-net/sonic-swss",
    });
    expect(withinBuild(query, false)).not.toHaveProperty("beneath_purl");
    expect(acrossProducts(query)).not.toHaveProperty("beneath_purl");
  });

  it("keeps a package identifier in one build, any selection and across products", () => {
    const query = listQuery(new URLSearchParams("purl=pkg:cargo/gimli"));
    expect(query).toMatchObject({ purl: "pkg:cargo/gimli" });
    expect(withinBuild(query, false)).toMatchObject({ purl: "pkg:cargo/gimli" });
    expect(acrossProducts(query)).toMatchObject({ purl: "pkg:cargo/gimli" });
  });
});

describe("a date filter the address carries", () => {
  it("is sent only where it is a day the server takes", () => {
    const query = listQuery(
      new URLSearchParams(
        "opened_after=yesterday&opened_before=2026-02-30&proposed_after=2026-3-1&closed_after=2026-01-01" +
          "&closed_before=2026-02-01",
      ),
    );
    expect(query).not.toHaveProperty("opened_after");
    expect(query).not.toHaveProperty("opened_before");
    expect(query).not.toHaveProperty("proposed_after");
    expect(query).toMatchObject({ closed_after: "2026-01-01", closed_before: "2026-02-01" });
  });

  it("sends the day the list is read on", () => {
    expect(listQuery(new URLSearchParams("open_on=2026-03-31"))).toMatchObject({
      open_on: "2026-03-31",
    });
    expect(listQuery(new URLSearchParams("open_on=last-week"))).not.toHaveProperty("open_on");
  });
});
