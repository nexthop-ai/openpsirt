// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { beforeEach, describe, expect, it } from "vitest";
import type { ChartQuery } from "../../api/chartQuery";
import { BANDS } from "../../ui/severities";

// Bands named once, from the ladder.
const [, high, , low] = BANDS;
import { chartBuilderAt } from "../../app/routes";
import { remember } from "../../app/scope";
import { queryText } from "../../ui/queryText";
import { charts } from "../../test/charts";
import { change, press } from "../../test/controls";
import { CATALOG } from "../../test/queryCatalog";
import { accept, location, mounted, screen, serve, settle } from "../../test/mount";
import { ChartBuilder } from "./ChartBuilder";

const mount = mounted();

beforeEach(() => window.sessionStorage.clear());

// The copy button is offered only where the browser has a clipboard.
beforeEach(() => {
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText: async () => undefined },
  });
  return () => {
    Reflect.deleteProperty(navigator, "clipboard");
  };
});

const BY_SEVERITY: ChartQuery = { measures: ["issues_at_components"], by: ["severity"] };
const BY_ECOSYSTEM: ChartQuery = { measures: ["findings"], by: ["ecosystem"] };
const BACKLOG: ChartQuery = {
  from: "backlog",
  measures: ["issues_at_components"],
  by: ["severity"],
  every: { column: "as_of", unit: "day", last: 2 },
};
const MOVES_WEEKLY: ChartQuery = {
  from: "moves",
  measures: ["moves"],
  by: ["move"],
  every: { column: "moved_at", unit: "week", last: 2 },
};

// The answer the fake server gives a tree, stating the tree as the server does.
function answered(tree: ChartQuery) {
  if (tree.every) {
    return {
      columns: [
        { name: tree.every.column, kind: "date" },
        { name: tree.by?.[0] ?? "", kind: "text" },
        { name: tree.measures?.[0] ?? "", kind: "count" },
      ],
      rows: [
        ["2026-11-01", high, 3],
        ["2026-11-02", high, 4],
      ],
      truncated: false,
      notes: {},
      query: tree,
    };
  }
  if (!tree.by?.length) {
    return {
      columns: [{ name: tree.measures?.[0] ?? "", kind: "count" }],
      rows: [[4]],
      truncated: false,
      notes: { limit: 500 },
      query: tree,
    };
  }
  return {
    columns: [
      { name: tree.by[0] ?? "", kind: "text" },
      { name: tree.measures?.[0] ?? "", kind: "count" },
    ],
    rows: [
      [high, 3],
      [low, 1],
    ],
    truncated: false,
    notes: { limit: 500 },
    query: tree,
  };
}

// A server that knows the trees given by their text, and refuses any other
// text as the server does, with its own message.
function server(...trees: ChartQuery[]) {
  serve((path) => (path === "/v1/query/catalog" ? { data: CATALOG } : undefined));
  const known = new Map(trees.map((tree) => [queryText(tree), tree]));
  return accept((path, init) => {
    if (path !== "/v1/query") return undefined;
    const text = (init as { body: { text: string } }).body.text;
    const tree = known.get(text);
    if (!tree) return { status: 422, data: undefined };
    return { data: answered(tree) };
  });
}

function sentTexts(sent: () => unknown[]): string[] {
  return (sent() as [string, { body: { text: string } }][]).map(([, init]) => init.body.text);
}

function textarea(at: number = 0): HTMLTextAreaElement {
  const found = mount.host().querySelectorAll("textarea")[at];
  if (!found) throw new Error("no query text");
  return found;
}

function chipsSaid(): string[] {
  return [...mount.host().querySelectorAll(".chip")].map((chip) =>
    (chip.textContent ?? "").replace("×", "").trim(),
  );
}

describe("the chart builder", () => {
  it("opens with no link on what is open now in the scope, each level a chip", async () => {
    remember({ product: "sonic", branch_or_tag: "master" });
    const scoped: ChartQuery = {
      ...BY_SEVERITY,
      where: [
        { field: "product", values: ["sonic"] },
        { field: "branch_or_tag", values: ["master"] },
      ],
    };
    const sent = server(scoped);
    mount.render(screen(<ChartBuilder />, "/analytics/chart"));
    await settle();
    expect(sentTexts(sent)).toEqual([queryText(scoped)]);
    expect(location()).toBe(chartBuilderAt([{ text: queryText(scoped), show: "" }]));
    expect(chipsSaid()).toEqual(["severity", "product: sonic", "branch_or_tag: master"]);
  });

  it("writes the form's change into the text at once, and runs it", async () => {
    const sent = server(BY_SEVERITY, { ...BY_SEVERITY, by: undefined });
    mount.render(
      screen(<ChartBuilder />, chartBuilderAt([{ text: queryText(BY_SEVERITY), show: "" }])),
    );
    await settle();
    const remove = [...mount.host().querySelectorAll<HTMLButtonElement>(".chip")].find(
      (chip) => chip.title === "Remove this breakdown",
    );
    await act(async () => remove?.click());
    await settle();
    const now = queryText({ measures: ["issues_at_components"] });
    expect(textarea().value).toBe(now);
    expect(sentTexts(sent)).toContain(now);
    expect(location()).toBe(chartBuilderAt([{ text: now, show: "" }]));
    // No breakdown and no time: a number.
    expect(mount.host().querySelector(".builder-numbers")?.textContent).toContain("4");
  });

  it("fills the form from the tree the server says the text wrote, on Run", async () => {
    const sent = server(BY_SEVERITY, BY_ECOSYSTEM);
    mount.render(
      screen(<ChartBuilder />, chartBuilderAt([{ text: queryText(BY_SEVERITY), show: "" }])),
    );
    await settle();
    const written = queryText(BY_ECOSYSTEM);
    change(textarea(), written);
    // Nothing runs while the text is written.
    expect(sentTexts(sent)).not.toContain(written);
    await press(mount.host(), "Run");
    await settle();
    expect(sentTexts(sent)).toContain(written);
    expect(chipsSaid()).toEqual(["ecosystem"]);
    expect([...mount.host().querySelectorAll("select")].map((each) => each.value)).toContain(
      "findings",
    );
  });

  it("shows the server's own refusal and keeps the form it had", async () => {
    serve((path) => (path === "/v1/query/catalog" ? { data: CATALOG } : undefined));
    accept((_, init) => {
      const text = (init as { body: { text: string } }).body.text;
      return text === queryText(BY_SEVERITY) ? { data: answered(BY_SEVERITY) } : { status: 422 };
    });
    mount.render(
      screen(<ChartBuilder />, chartBuilderAt([{ text: queryText(BY_SEVERITY), show: "" }])),
    );
    await settle();
    change(textarea(), "SELECT * FROM open_findings");
    await press(mount.host(), "Run");
    await settle();
    expect(mount.host().textContent).toContain("The query was refused.");
    expect(chipsSaid()).toEqual(["severity"]);
  });

  it("refuses a layer over other periods in plain words, and draws the first alone", async () => {
    server(BACKLOG, MOVES_WEEKLY);
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt([
          { text: queryText(BACKLOG), show: "lines" },
          { text: queryText(MOVES_WEEKLY), show: "bars" },
        ]),
      ),
    );
    await settle();
    expect(mount.host().textContent).toContain("A layer counts every day, like the first query.");
    const drawn = charts(mount.host())[0]?.option.series ?? [];
    expect(drawn.map((each) => each.name)).toEqual([high]);
  });

  it("draws a layer over the same periods on the chart beside the first", async () => {
    const moves = { ...MOVES_WEEKLY, every: { column: "moved_at", unit: "day", last: 2 } };
    server(BACKLOG, moves);
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt([
          { text: queryText(BACKLOG), show: "lines" },
          { text: queryText(moves), show: "bars" },
        ]),
      ),
    );
    await settle();
    const drawn = charts(mount.host())[0]?.option.series ?? [];
    expect(drawn).toHaveLength(2);
  });

  it("neither runs nor offers a link for text past the server's limit", async () => {
    const sent = server(BY_SEVERITY);
    const long = `${queryText(BY_SEVERITY)} ${"x".repeat(4096)}`;
    mount.render(screen(<ChartBuilder />, chartBuilderAt([{ text: long, show: "" }])));
    await settle();
    expect(sentTexts(sent)).toEqual([]);
    expect(mount.host().textContent).toContain("Over 4,096 characters");
    expect(mount.host().querySelector('a[href*="/v1/query."]')).toBeNull();
    const copy = [...mount.host().querySelectorAll("button")].find(
      (button) => button.textContent === "Copy link",
    );
    expect(copy?.disabled).toBe(true);
  });

  it("names the tables and units, bounds the periods and offers only the filters it keeps", async () => {
    const renamed = {
      ...CATALOG,
      label: "Open now",
      units: [
        { name: "day", label: "Each day", periods: "Day count", most: 9 },
        { name: "week", label: "Each week", periods: "Week count", most: 3 },
      ],
    };
    serve((path) => (path === "/v1/query/catalog" ? { data: renamed } : undefined));
    accept((path) => (path === "/v1/query" ? { data: answered(BACKLOG) } : undefined));
    mount.render(
      screen(<ChartBuilder />, chartBuilderAt([{ text: queryText(BACKLOG), show: "" }])),
    );
    await settle();
    const said = (label: string) =>
      [...mount.host().querySelectorAll(`select[aria-label="${label}"] option`)].map(
        (option) => option.textContent,
      );
    expect(mount.host().querySelector('option[value="open_findings"]')?.textContent).toBe(
      "Open now",
    );
    expect(said("Period")).toEqual(["Each day", "Each week"]);
    const count = mount.host().querySelector<HTMLInputElement>('input[aria-label="Day count"]');
    expect(count?.max).toBe("9");
    // A filter the form would drop on adding it is never offered.
    const filtersOffered = [
      ...mount.host().querySelectorAll('select[aria-label="Add a filter"] option'),
    ].map((option) => option.getAttribute("value"));
    expect(filtersOffered).toContain("severity");
    expect(filtersOffered).not.toContain("branch_or_tag");
    expect(filtersOffered).not.toContain("beneath_version");
  });

  it("asks for a query where the text is blank, and sends nothing", async () => {
    const sent = server(BY_SEVERITY);
    mount.render(screen(<ChartBuilder />, chartBuilderAt([{ text: "  ", show: "" }])));
    await settle();
    expect(sentTexts(sent)).toEqual([]);
    expect(mount.host().textContent).toContain("Write a query and run it.");
    expect(mount.host().textContent).not.toContain("Fix the text");
    expect(mount.host().querySelector(".loading")).toBeNull();
  });
});
