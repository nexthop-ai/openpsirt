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
import { EXAMPLES } from "../../ui/builderExamples";
import { ROW_HELP } from "./BuilderLayer";
import { ChartBuilder, QUERIES_GUIDE } from "./ChartBuilder";
import type { ChartType } from "../../ui/builder";
import type { Definition } from "../../ui/chart/definition";

// A chart's link from its queries' texts and types, as the builder writes it.
function linkOf(layers: { text: string; show: string }[]): Definition {
  return {
    layers: layers.map((layer) => ({ q: layer.text, show: layer.show as ChartType | "" })),
    display: {},
  };
}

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
  return [...mount.host().querySelectorAll<HTMLElement>(".chip")]
    .filter((chip) => chip.title.startsWith("Remove"))
    .map((chip) => (chip.textContent ?? "").replace("×", "").trim());
}

describe("the chart builder", () => {
  it("opens with no link on open findings every week in the scope, each level a chip", async () => {
    remember({ product: "sonic", branch_or_tag: "master" });
    const scoped: ChartQuery = {
      from: "backlog",
      ...BY_SEVERITY,
      every: { column: "as_of", unit: "week", last: 12 },
      where: [
        { field: "product", values: ["sonic"] },
        { field: "branch_or_tag", values: ["master"] },
      ],
    };
    const sent = server(scoped);
    mount.render(screen(<ChartBuilder />, "/analytics/chart"));
    await settle();
    expect(sentTexts(sent)).toEqual([queryText(scoped)]);
    expect(location()).toBe(chartBuilderAt(linkOf([{ text: queryText(scoped), show: "" }])));
    expect(chipsSaid()).toEqual(["severity", "product: sonic", "branch_or_tag: master"]);
  });

  it("writes the form's change into the text at once, and runs it", async () => {
    const sent = server(BY_SEVERITY, { ...BY_SEVERITY, by: undefined });
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(linkOf([{ text: queryText(BY_SEVERITY), show: "" }])),
      ),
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
    expect(location()).toBe(chartBuilderAt(linkOf([{ text: now, show: "" }])));
    // No breakdown and no time: a number.
    expect(mount.host().querySelector(".builder-numbers")?.textContent).toContain("4");
  });

  it("fills the form from the tree the server says the text wrote, on Run", async () => {
    const sent = server(BY_SEVERITY, BY_ECOSYSTEM);
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(linkOf([{ text: queryText(BY_SEVERITY), show: "" }])),
      ),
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

  it("adds several components in a row and leaves them out, the link following", async () => {
    const one = { ...BY_SEVERITY, where: [{ field: "component", values: ["linux"] }] };
    const two = {
      ...BY_SEVERITY,
      where: [{ field: "component", values: ["linux", "linux-libc-dev"] }],
    };
    const out = {
      ...BY_SEVERITY,
      where: [{ field: "component", values: ["linux", "linux-libc-dev"], exclude: true }],
    };
    const sent = server(BY_SEVERITY, one, two, out);
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(linkOf([{ text: queryText(BY_SEVERITY), show: "" }])),
      ),
    );
    await settle();
    change(
      mount.host().querySelector<HTMLSelectElement>('select[aria-label="Add a filter"]'),
      "component",
    );
    const typed = () =>
      mount.host().querySelector<HTMLInputElement>('input[aria-label="component"]');
    for (const name of ["linux", "linux-libc-dev"]) {
      change(typed(), name);
      await press(mount.host(), "Add");
      await settle();
    }
    expect(typed()).not.toBeNull();
    expect(chipsSaid()).toEqual(["severity", "component: linux", "component: linux-libc-dev"]);
    await press(mount.host(), "Not");
    await settle();
    expect(textarea().value).toBe(queryText(out));
    expect(textarea().value).toContain("component NOT IN ('linux', 'linux-libc-dev')");
    expect(sentTexts(sent)).toContain(queryText(out));
    expect(location()).toBe(chartBuilderAt(linkOf([{ text: queryText(out), show: "" }])));
    expect(chipsSaid()).toEqual([
      "severity",
      "component: not linux",
      "component: not linux-libc-dev",
    ]);
    expect(mount.host().querySelectorAll('button[aria-label="Leave out component"]')).toHaveLength(
      1,
    );
  });

  it("offers a start ending in * where the catalog takes one, and leaves it out", async () => {
    const kept = { ...BY_SEVERITY, where: [{ field: "component", values: ["linux-image-*"] }] };
    const out = {
      ...BY_SEVERITY,
      where: [{ field: "component", values: ["linux-image-*"], exclude: true }],
    };
    const sent = server(BY_SEVERITY, kept, out);
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(linkOf([{ text: queryText(BY_SEVERITY), show: "" }])),
      ),
    );
    await settle();
    const adding = () =>
      mount.host().querySelector<HTMLSelectElement>('select[aria-label="Add a filter"]');
    change(adding(), "product");
    expect(mount.host().querySelector<HTMLInputElement>('input[aria-label="product"]')?.title).toBe(
      "",
    );
    change(adding(), "component");
    const typed = () =>
      mount.host().querySelector<HTMLInputElement>('input[aria-label="component"]');
    expect(typed()?.title).toBe("End with * for everything starting with it");
    change(typed(), "linux-image-*");
    await press(mount.host(), "Add");
    await settle();
    await press(mount.host(), "Not");
    await settle();
    expect(textarea().value).toContain("component NOT IN ('linux-image-*')");
    expect(sentTexts(sent)).toContain(queryText(out));
    expect(chipsSaid()).toEqual(["severity", "component: not linux-image-*"]);
  });

  it("shows the server's own refusal and keeps the form it had", async () => {
    serve((path) => (path === "/v1/query/catalog" ? { data: CATALOG } : undefined));
    accept((_, init) => {
      const text = (init as { body: { text: string } }).body.text;
      return text === queryText(BY_SEVERITY) ? { data: answered(BY_SEVERITY) } : { status: 422 };
    });
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(linkOf([{ text: queryText(BY_SEVERITY), show: "" }])),
      ),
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
        chartBuilderAt(
          linkOf([
            { text: queryText(BACKLOG), show: "lines" },
            { text: queryText(MOVES_WEEKLY), show: "bars" },
          ]),
        ),
      ),
    );
    await settle();
    expect(mount.host().textContent).toContain("Use every day here, like the first query.");
    const drawn = charts(mount.host())[0]?.option.series ?? [];
    expect(drawn.map((each) => each.name)).toEqual([high]);
  });

  it("draws a layer over the same periods on the chart beside the first", async () => {
    const moves = { ...MOVES_WEEKLY, every: { column: "moved_at", unit: "day", last: 2 } };
    server(BACKLOG, moves);
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(
          linkOf([
            { text: queryText(BACKLOG), show: "lines" },
            { text: queryText(moves), show: "bars" },
          ]),
        ),
      ),
    );
    await settle();
    const drawn = charts(mount.host())[0]?.option.series ?? [];
    expect(drawn).toHaveLength(2);
  });

  it("draws small multiples by month with the month to date at its month's end", async () => {
    const monthly: ChartQuery = {
      from: "backlog",
      measures: ["issues_at_components"],
      by: ["severity", "fix_released"],
      every: { column: "as_of", unit: "month", last: 2 },
    };
    serve((path) => (path === "/v1/query/catalog" ? { data: CATALOG } : undefined));
    accept((path) =>
      path === "/v1/query"
        ? {
            data: {
              columns: [
                { name: "as_of", kind: "date" },
                { name: "severity", kind: "text" },
                { name: "fix_released", kind: "boolean" },
                { name: "issues_at_components", kind: "count" },
              ],
              rows: [
                ["2026-01-31", high, true, 3],
                ["2026-01-31", high, false, 1],
                ["2026-02-14", high, true, 4],
                ["2026-02-14", high, false, 2],
              ],
              truncated: false,
              notes: {},
              query: monthly,
            },
          }
        : undefined,
    );
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(linkOf([{ text: queryText(monthly), show: "bars" }])),
      ),
    );
    await settle();
    // The month to date is drawn at its month's end, and hover names its day.
    const end = Date.UTC(2026, 1, 28);
    const said = charts(mount.host()).map((chart) =>
      chart.option.tooltip?.[0]?.formatter?.([{ axisValue: end }]),
    );
    expect(said).toContainEqual(expect.stringContaining("2026-02-14, to date"));
  });

  it("neither runs nor offers a link for text past the server's limit", async () => {
    const sent = server(BY_SEVERITY);
    const long = `${queryText(BY_SEVERITY)} ${"x".repeat(4096)}`;
    mount.render(screen(<ChartBuilder />, chartBuilderAt(linkOf([{ text: long, show: "" }]))));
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
        { name: "day", label: "Each day", periods: "Day count", most: 9, window: 5 },
        { name: "week", label: "Each week", periods: "Week count", most: 3, window: 2 },
        { name: "month", label: "Each month", periods: "Month count", most: 4, window: 3 },
      ],
    };
    serve((path) => (path === "/v1/query/catalog" ? { data: renamed } : undefined));
    accept((path) => (path === "/v1/query" ? { data: answered(BACKLOG) } : undefined));
    mount.render(
      screen(<ChartBuilder />, chartBuilderAt(linkOf([{ text: queryText(BACKLOG), show: "" }]))),
    );
    await settle();
    const said = (label: string) =>
      [...mount.host().querySelectorAll(`select[aria-label="${label}"] option`)].map(
        (option) => option.textContent,
      );
    expect(mount.host().querySelector('option[value="open_findings"]')?.textContent).toBe(
      "Open now",
    );
    expect(said("Over")).toEqual(["Now", "Each day", "Each week", "Each month"]);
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
    mount.render(screen(<ChartBuilder />, chartBuilderAt(linkOf([{ text: "  ", show: "" }]))));
    await settle();
    expect(sentTexts(sent)).toEqual([]);
    expect(mount.host().textContent).toContain("Write a query and run it.");
    expect(mount.host().textContent).not.toContain("Fix the text");
    expect(mount.host().querySelector(".loading")).toBeNull();
  });

  it("moves open findings now to their trend when Over turns to a period, and back on Now", async () => {
    const scoped: ChartQuery = {
      ...BY_SEVERITY,
      where: [{ field: "product", values: ["sonic"] }],
    };
    const weekly: ChartQuery = {
      from: "backlog",
      ...scoped,
      every: { column: "as_of", unit: "week", last: 12 },
    };
    const sent = server(scoped, weekly);
    mount.render(
      screen(<ChartBuilder />, chartBuilderAt(linkOf([{ text: queryText(scoped), show: "" }]))),
    );
    await settle();
    const over = () => mount.host().querySelector<HTMLSelectElement>('select[aria-label="Over"]');
    change(over(), "week");
    await settle();
    expect(textarea().value).toBe(queryText(weekly));
    expect(sentTexts(sent)).toContain(queryText(weekly));
    expect(over()?.value).toBe("week");
    // From still says open findings, and the line under it says what is counted.
    expect(mount.host().querySelector<HTMLSelectElement>("select")?.value).toBe("open_findings");
    expect(mount.host().querySelector(".builder-summary")?.textContent).toBe(
      `${CATALOG.tables?.[0]?.summary}.`,
    );
    change(over(), "now");
    await settle();
    expect(textarea().value).toBe(queryText(scoped));
  });

  it("offers no Now on a table read over time, and says to change From for a ring", async () => {
    server(MOVES_WEEKLY);
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(linkOf([{ text: queryText(MOVES_WEEKLY), show: "" }])),
      ),
    );
    await settle();
    const over = [...mount.host().querySelectorAll('select[aria-label="Over"] option')].map(
      (option) => option.getAttribute("value"),
    );
    expect(over).toEqual(["day", "week", "month"]);
    const ring = [
      ...mount.host().querySelectorAll<HTMLButtonElement>('[aria-label="Show"] .chip'),
    ].find((each) => each.textContent === "Ring");
    expect(ring?.title).toBe("Ring: set From to Open findings and Over to Now");
    await act(async () => ring?.click());
    expect(textarea().value).toBe(queryText(MOVES_WEEKLY));
  });

  it("never shows the catalog's own descriptions as an option's hover", async () => {
    // Every description and summary made distinct, so a hover showing one is
    // seen whichever it is.
    let n = 0;
    const said = (): string => `catalog text ${++n}`;
    const described = JSON.parse(JSON.stringify(CATALOG), (key: string, value: unknown) =>
      key === "description" || key === "summary" ? said() : value,
    ) as typeof CATALOG;
    const definitions = new Set(JSON.stringify(described).match(/catalog text \d+/g) ?? []);
    serve((path) => (path === "/v1/query/catalog" ? { data: described } : undefined));
    accept((path) => (path === "/v1/query" ? { data: answered(BACKLOG) } : undefined));
    mount.render(
      screen(<ChartBuilder />, chartBuilderAt(linkOf([{ text: queryText(BACKLOG), show: "" }]))),
    );
    await settle();
    const hovers = [...mount.host().querySelectorAll<HTMLElement>("option, select")].map(
      (each) => each.title,
    );
    expect(hovers.length).toBeGreaterThan(0);
    expect(hovers.filter((title) => definitions.has(title))).toEqual([]);
    // The summary is shown once, under From.
    expect(definitions.size).toBeGreaterThan(0);
  });

  it("says what each row does on hover, and links the guide", async () => {
    server(BY_SEVERITY);
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(linkOf([{ text: queryText(BY_SEVERITY), show: "" }])),
      ),
    );
    await settle();
    const names = [...mount.host().querySelectorAll<HTMLElement>(".builder-name")];
    // Project is a row only where the query may project, which the burndown
    // test below opens.
    for (const [row, help] of Object.entries(ROW_HELP).filter(([row]) => row !== "Project")) {
      expect(names.find((each) => each.textContent === row)?.title, row).toBe(help);
    }
    expect(mount.host().querySelector(`a[href="${QUERIES_GUIDE}"]`)?.textContent).toBe(
      "How queries work",
    );
    // The head says nothing every screen already means.
    expect(mount.host().querySelector(".screen-head")?.textContent).toBe(
      "Build a chartHow queries work",
    );
    expect(textarea().placeholder).toContain("EVERY");
  });

  it("starts from an example in place of every query, in the scope picked", async () => {
    remember({ product: "sonic" });
    const example = EXAMPLES.find((each) => each.layers.length === 1 && each.layers[0]?.tree.every);
    const tree = example?.layers[0]?.tree;
    if (!example || !tree) throw new Error("no example over time");
    const narrowed = { ...tree, where: [{ field: "product", values: ["sonic"] }] };
    server(BACKLOG, MOVES_WEEKLY, narrowed);
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(
          linkOf([
            { text: queryText(BACKLOG), show: "lines" },
            { text: queryText(MOVES_WEEKLY), show: "bars" },
          ]),
        ),
      ),
    );
    await settle();
    await press(mount.host(), example.name);
    await settle();
    expect(location()).toBe(
      chartBuilderAt(linkOf([{ text: queryText(narrowed), show: example.layers[0]?.show ?? "" }])),
    );
    expect(mount.host().querySelectorAll("textarea")).toHaveLength(1);
  });

  it("lists every type, dims those the query cannot draw with what to change, and makes an Over change", async () => {
    const now: ChartQuery = { ...BY_SEVERITY };
    const weekly: ChartQuery = {
      from: "backlog",
      ...BY_SEVERITY,
      every: { column: "as_of", unit: "week", last: 12 },
    };
    server(now, weekly);
    mount.render(
      screen(<ChartBuilder />, chartBuilderAt(linkOf([{ text: queryText(weekly), show: "" }]))),
    );
    await settle();
    const types = () => [
      ...mount.host().querySelectorAll<HTMLButtonElement>('[aria-label="Show"] .chip'),
    ];
    expect(types().map((each) => each.textContent)).toEqual([
      "Lines",
      "Stacked area",
      "Bars",
      "Stacked bars",
      "Ring",
      "Heatmap",
      "Number",
      "Table only",
    ]);
    const heatmap = types().find((each) => each.textContent === "Heatmap");
    expect(heatmap?.getAttribute("aria-disabled")).toBe("true");
    expect(heatmap?.title).toBe("Heatmap: set Over to Now and add a second breakdown");
    // Heatmap needs more than Over: pressing it says what, and changes nothing.
    await act(async () => heatmap?.click());
    expect(mount.host().textContent).toContain(
      "Heatmap: set Over to Now and add a second breakdown.",
    );
    expect(textarea().value).toBe(queryText(weekly));
    // Ring needs Over alone, so pressing it makes the change and draws a ring.
    await press(mount.host(), "Ring");
    await settle();
    expect(location()).toBe(chartBuilderAt(linkOf([{ text: queryText(now), show: "ring" }])));
  });

  it("makes no Over change that would not draw the type pressed", async () => {
    // The backlog keeps no ecosystem, so a period leaves no breakdown to stack.
    server(BY_ECOSYSTEM);
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(linkOf([{ text: queryText(BY_ECOSYSTEM), show: "" }])),
      ),
    );
    await settle();
    const area = [
      ...mount.host().querySelectorAll<HTMLButtonElement>('[aria-label="Show"] .chip'),
    ].find((each) => each.textContent === "Stacked area");
    expect(area?.title).toBe("Stacked area: set Over to Every day, week or month");
    await act(async () => area?.click());
    expect(textarea().value).toBe(queryText(BY_ECOSYSTEM));
  });

  it("widens one period to its first window for a line", async () => {
    const lastDay: ChartQuery = { ...BACKLOG, every: { column: "as_of", unit: "day", last: 1 } };
    const month: ChartQuery = { ...BACKLOG, every: { column: "as_of", unit: "day", last: 30 } };
    server(lastDay, month);
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(linkOf([{ text: queryText(lastDay), show: "ring" }])),
      ),
    );
    await settle();
    const lines = [
      ...mount.host().querySelectorAll<HTMLButtonElement>('[aria-label="Show"] .chip'),
    ].find((each) => each.textContent === "Lines");
    expect(lines?.title).toBe("Lines: set Last above 1. Click to change it");
    await press(mount.host(), "Lines");
    await settle();
    expect(location()).toBe(chartBuilderAt(linkOf([{ text: queryText(month), show: "lines" }])));
  });

  it("keeps the form after starting from the example already on screen", async () => {
    const [example] = EXAMPLES;
    const layer = example?.layers[0];
    if (!example || !layer) throw new Error("no example");
    server(layer.tree);
    mount.render(
      screen(<ChartBuilder />, chartBuilderAt(linkOf([{ text: layer.text, show: layer.show }]))),
    );
    await settle();
    await press(mount.host(), example.name);
    await settle();
    expect(mount.host().querySelector('select[aria-label="Over"]')).not.toBeNull();
    expect(mount.host().textContent).not.toContain("Fix the text");
  });

  it("drops the left-out note, and its Undo, once another query is on screen", async () => {
    const wider: ChartQuery = { ...BY_SEVERITY, by: ["ecosystem"] };
    const weekly: ChartQuery = {
      from: "backlog",
      measures: ["issues_at_components"],
      every: { column: "as_of", unit: "week", last: 12 },
    };
    const sent = server(wider, weekly, BY_SEVERITY);
    mount.render(
      screen(<ChartBuilder />, chartBuilderAt(linkOf([{ text: queryText(wider), show: "" }]))),
    );
    await settle();
    change(mount.host().querySelector<HTMLSelectElement>('select[aria-label="Over"]'), "week");
    await settle();
    expect(mount.host().textContent).toContain("Dropped ecosystem");
    await act(async () => {
      const text = textarea();
      const set = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")?.set;
      set?.call(text, queryText(BY_SEVERITY));
      text.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await press(mount.host(), "Run");
    await settle();
    expect(sentTexts(sent)).toContain(queryText(BY_SEVERITY));
    expect(mount.host().textContent).not.toContain("Dropped");
  });

  it("opens the burndown example's counts and projection in the form, and writes what it changes", async () => {
    const burndown = EXAMPLES.find((example) => example.name === "Burndown");
    if (!burndown) throw new Error("no burndown example");
    const sent = server(...burndown.layers.map((layer) => layer.tree));
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(
          linkOf(burndown.layers.map((layer) => ({ text: layer.text, show: layer.show }))),
        ),
      ),
    );
    await settle();
    const select = (label: string) =>
      mount.host().querySelector<HTMLSelectElement>(`select[aria-label="${label}"]`);
    const input = (label: string) =>
      mount.host().querySelector<HTMLInputElement>(`input[aria-label="${label}"]`);
    expect(input("Count 1 name")?.value).toBe("open");
    expect(select("Count 2 only where")?.value).toBe("severity");
    expect(mount.host().querySelector('.chip[aria-label="Count 2 value critical"]')).not.toBeNull();
    expect(select("Project")?.value).toBe("open");
    const targets = [...mount.host().querySelectorAll(".chip[aria-pressed]")].map(
      (chip) => chip.textContent,
    );
    expect(targets).toEqual(expect.arrayContaining(["no_fix_yet×", "0×"]));
    expect(mount.host().querySelector(".builder-name[title]")).not.toBeNull();
    change(select("Pace"), "4 week");
    await settle();
    expect(textarea().value).toContain("PACE LAST 4 WEEKS");
    change(select("Project"), "");
    await settle();
    expect(textarea().value).not.toContain("PROJECT");
    expect(sentTexts(sent)).toContain(burndown.layers[0]?.text);
  });

  it("edits every value of the burndown's added and done in the form, and writes them", async () => {
    const burndown = EXAMPLES.find((example) => example.name === "Burndown");
    if (!burndown) throw new Error("no burndown example");
    server(...burndown.layers.map((layer) => layer.tree));
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(
          linkOf(burndown.layers.map((layer) => ({ text: layer.text, show: layer.show }))),
        ),
      ),
    );
    await settle();
    // The count named so, and a control of its own by the words its label ends in.
    const count = (named: string) => {
      const found = [...mount.host().querySelectorAll<HTMLElement>(".builder-measure")].find(
        (each) =>
          each.querySelector<HTMLInputElement>('input[aria-label$=" name"]')?.value === named,
      );
      if (!found) throw new Error(`no count named ${named}`);
      return found;
    };
    const valuesOf = (named: string) =>
      [...count(named).querySelectorAll<HTMLElement>(".chip[aria-pressed]")].map((chip) =>
        (chip.getAttribute("aria-label") ?? "").replace(/^Count \d+ value /, ""),
      );
    const chip = (named: string, value: string) => {
      const found = count(named).querySelector<HTMLButtonElement>(
        `.chip[aria-label$=" value ${value}"]`,
      );
      if (!found) throw new Error(`no ${value} on ${named}`);
      return found;
    };
    const adding = (named: string) =>
      count(named).querySelector<HTMLSelectElement>('select[aria-label$=" add a value"]');
    expect(valuesOf("added")).toEqual(["new", "returned"]);
    expect(valuesOf("done")).toEqual(["fixed", "dismissed"]);
    await act(async () => chip("added", "returned").click());
    await settle();
    expect(textarea(1).value).toContain("COUNT(*) FILTER (WHERE move = 'new') AS added");
    change(adding("added"), "fixed");
    await settle();
    expect(textarea(1).value).toContain(
      "COUNT(*) FILTER (WHERE move IN ('new', 'fixed')) AS added",
    );
    await act(async () => chip("done", "dismissed").click());
    await settle();
    expect(textarea(1).value).toContain("COUNT(*) FILTER (WHERE move = 'fixed') AS done");
    change(adding("done"), "dismissed");
    await settle();
    expect(textarea(1).value).toContain(
      "COUNT(*) FILTER (WHERE move IN ('fixed', 'dismissed')) AS done",
    );
    expect(valuesOf("added")).toEqual(["new", "fixed"]);
  });

  it("refuses a style past what a link holds, keeping the link's display and saying why", async () => {
    server(BY_SEVERITY);
    // Series named in the link, styled, up to just under the bound.
    const series: Record<string, { color: "muted" }> = {};
    for (let i = 0; JSON.stringify({ series }).length < 4096 - 16; i++) {
      series[`s${String(i).padStart(4, "0")}`] = { color: "muted" };
    }
    const definition: Definition = {
      layers: [{ q: queryText(BY_SEVERITY), show: "bars" }],
      display: { series },
    };
    mount.render(screen(<ChartBuilder />, chartBuilderAt(definition)));
    await settle();
    const before = new URL(location(), "http://here").searchParams.get("display");
    expect(before).not.toBeNull();
    const color = mount.host().querySelector<HTMLSelectElement>('select[aria-label$=" color"]');
    change(color, "accent");
    await settle();
    expect(new URL(location(), "http://here").searchParams.get("display")).toBe(before);
    expect(mount.host().textContent).toContain("The display is as long as a link holds.");
  });

  it("keeps a style picked for a series named like an object's own keys", async () => {
    serve((path) => (path === "/v1/query/catalog" ? { data: CATALOG } : undefined));
    accept((path) =>
      path === "/v1/query"
        ? {
            data: {
              ...answered(BY_SEVERITY),
              rows: [
                ["__proto__", 3],
                [low, 1],
              ],
            },
          }
        : undefined,
    );
    mount.render(
      screen(
        <ChartBuilder />,
        chartBuilderAt(linkOf([{ text: queryText(BY_SEVERITY), show: "bars" }])),
      ),
    );
    await settle();
    change(
      mount.host().querySelector<HTMLSelectElement>('select[aria-label="__proto__ color"]'),
      "accent",
    );
    await settle();
    const display = new URL(location(), "http://here").searchParams.get("display");
    expect(display).toBe('{"series":{"__proto__":{"color":"accent"}}}');
  });
});
