// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { ChartQuery, QueryCatalog } from "../api/chartQuery";
import type { NowAt } from "./builder";
import { OPEN_FINDINGS, columnOf, measureOf } from "./queryText";

// The chart builder's form over a query tree: what the catalog offers for the
// table chosen, and each edit as a new tree that offers nothing the table or
// measure refuses. Pure, so each edit is tested without a screen.

type Field = NonNullable<QueryCatalog["fields"]>[number];
type Measure = NonNullable<QueryCatalog["measures"]>[number];
type Time = NonNullable<QueryCatalog["time"]>[number];
type Condition = NonNullable<ChartQuery["where"]>[number];
export type Every = NonNullable<ChartQuery["every"]>;

// What one table offers: its measures, fields and time columns, whether it is
// read over time, split one way at most, and read over a window only.
type Offered = {
  measures: Measure[];
  fields: Field[];
  time: Time[];
  overTime: boolean;
  oneBreakdown: boolean;
  windowed: boolean;
};

// What the catalog offers for the table a tree reads: open findings, or one
// of the tables read over time, which take EVERY always.
export function offered(catalog: QueryCatalog, from: string | undefined): Offered {
  const name = from || OPEN_FINDINGS;
  if (name === OPEN_FINDINGS) {
    return {
      measures: catalog.measures ?? [],
      fields: catalog.fields ?? [],
      time: catalog.time ?? [],
      overTime: false,
      oneBreakdown: false,
      windowed: false,
    };
  }
  const table = (catalog.tables ?? []).find((each) => each.name === name);
  return {
    measures: table?.measures ?? [],
    fields: table?.fields ?? [],
    time: table?.time ?? [],
    overTime: !(table?.now ?? false),
    oneBreakdown: table?.one_breakdown ?? false,
    windowed: table?.windowed ?? false,
  };
}

// The tables From offers, as the catalog names them and says what each
// answers: open findings first, which reads the table counting them over time
// when Over is a period, so that table is not offered on its own.
export function tables(catalog: QueryCatalog): { name: string; label: string; summary: string }[] {
  return [
    { name: OPEN_FINDINGS, label: catalog.label, summary: catalog.summary },
    ...(catalog.tables ?? [])
      .filter((table) => table.name !== catalog.over_time)
      .map((table) => ({ name: table.name, label: table.label, summary: table.summary })),
  ];
}

// The table From shows for a tree: open findings for the table counting them
// over time.
export function fromOf(catalog: QueryCatalog, tree: ChartQuery): string {
  const from = tree.from || OPEN_FINDINGS;
  return from === catalog.over_time ? OPEN_FINDINGS : from;
}

// What the table a tree reads answers, in the catalog's words.
export function summaryOf(catalog: QueryCatalog, tree: ChartQuery): string {
  const from = tree.from || OPEN_FINDINGS;
  if (from === OPEN_FINDINGS) return catalog.summary;
  return (catalog.tables ?? []).find((table) => table.name === from)?.summary ?? "";
}

// The breakdowns a tree may add: fields its table breaks down by that every
// measure asked supports.
export function breakdowns(catalog: QueryCatalog, tree: ChartQuery): Field[] {
  const table = offered(catalog, tree.from);
  const names = (tree.measures ?? []).map((measure) => measureOf(measure).measure);
  const asked = table.measures.filter((measure) => names.includes(measure.name));
  const lacks = lacked(catalog, tree);
  return table.fields.filter(
    (field) =>
      field.breakdown &&
      !lacks.includes(field.name) &&
      asked.every((measure) => (measure.breakdowns ?? []).includes(field.name)),
  );
}

// The fields the tree's time column has none of.
function lacked(catalog: QueryCatalog, tree: ChartQuery): string[] {
  const column = tree.every?.column;
  return offered(catalog, tree.from).time.find((time) => time.name === column)?.lacks ?? [];
}

// Whether a tree keeps exactly one product, which a field whose values repeat
// across products needs beside it. A product left out names none.
function oneProduct(tree: ChartQuery): boolean {
  return (tree.where ?? []).some(
    (condition) =>
      condition.field === "product" && !condition.exclude && (condition.values ?? []).length === 1,
  );
}

// The breakdowns the form offers to add: those the tree may take that it does
// not hold, none past the table's or the deployment's bound, and none needing
// one product where the tree names none.
export function moreBreakdowns(catalog: QueryCatalog, tree: ChartQuery): Field[] {
  const by = tree.by ?? [];
  const most = offered(catalog, tree.from).oneBreakdown ? 1 : catalog.limits.breakdowns;
  if (by.length >= most) return [];
  const product = oneProduct(tree);
  return breakdowns(catalog, tree).filter(
    (field) => !by.includes(field.name) && (product || !field.needs_product),
  );
}

// The fields a tree may filter on.
function filters(catalog: QueryCatalog, tree: ChartQuery): Field[] {
  const lacks = lacked(catalog, tree);
  return offered(catalog, tree.from).fields.filter(
    (field) => field.filter && !lacks.includes(field.name),
  );
}

// The filters the form offers to add: none needing one product where the tree
// names none, and none refining a filter the tree does not hold.
export function moreFilters(catalog: QueryCatalog, tree: ChartQuery): Field[] {
  const product = oneProduct(tree);
  const named = new Set((tree.where ?? []).map((condition) => condition.field));
  return filters(catalog, tree).filter(
    (field) => (product || !field.needs_product) && (!field.needs || named.has(field.needs)),
  );
}

// Whether a tree's time column is an event column, whose periods hold the
// rows that fell in them.
export function eventColumn(catalog: QueryCatalog, tree: ChartQuery): boolean {
  const column = tree.every?.column;
  return offered(catalog, tree.from).time.some(
    (time) => time.name === column && time.kind === "event",
  );
}

// A tree with what its table and measures no longer offer left out: a
// breakdown, a filter, a sort on either, and the sort and limit EVERY refuses.
// A field needing one product goes where the tree names none, a filter needing
// another goes without it, and a table split one way keeps the first.
function kept(catalog: QueryCatalog, tree: ChartQuery): ChartQuery {
  const table = offered(catalog, tree.from);
  const product = oneProduct(tree);
  const allowed = (field: Field | undefined) => !!field && (product || !field.needs_product);
  const by = new Map(breakdowns(catalog, tree).map((field) => [field.name, field]));
  const filtered = new Map(filters(catalog, tree).map((field) => [field.name, field]));
  const out: ChartQuery = { ...tree };
  const keptBy = (tree.by ?? [])
    .filter((name) => allowed(by.get(name)))
    .slice(0, table.oneBreakdown ? 1 : undefined);
  const named = new Set((tree.where ?? []).map((condition) => condition.field));
  const keptWhere = (tree.where ?? [])
    .map((condition) => started(condition, filtered.get(condition.field)))
    .filter((condition) => {
      const field = filtered.get(condition.field);
      return (
        (condition.values ?? []).length > 0 &&
        allowed(field) &&
        (!field?.needs || named.has(field.needs)) &&
        (!condition.exclude || !!field?.excludes)
      );
    });
  if (keptBy.length > 0) out.by = keptBy;
  else delete out.by;
  if (keptWhere.length > 0) out.where = keptWhere;
  else delete out.where;
  const sortable = [...keptBy, ...(tree.measures ?? []).map(columnOf)];
  if (out.every || (out.sort && !sortable.includes(out.sort.by))) delete out.sort;
  if (out.every) delete out.limit;
  if (out.project && !projectable(out)) delete out.project;
  return out;
}

// A condition without the values ending in * where its field takes no start,
// which the checker refuses there.
function started(condition: Condition, field: Field | undefined): Condition {
  if (!field || field.wildcard) return condition;
  const values = (condition.values ?? []).filter(
    (value) => typeof value !== "string" || !value.endsWith("*"),
  );
  return values.length === (condition.values ?? []).length ? condition : { ...condition, values };
}

// The window a table over time starts with: the last twelve weeks.
const FIRST_WINDOW = { unit: "week", last: 12 } as const;

// How many periods of a unit a window starts with, as the catalog says.
export function firstLast(catalog: QueryCatalog, unit: string): number {
  return (catalog.units ?? []).find((each) => each.name === unit)?.window ?? FIRST_WINDOW.last;
}

// A tree reading another table: its measure, and a time column where the
// table is read over time, keeping the window asked where there was one.
export function withTable(catalog: QueryCatalog, tree: ChartQuery, from: string): ChartQuery {
  const table = offered(catalog, from);
  const measures = (tree.measures ?? []).filter((asked) =>
    table.measures.some((measure) => measure.name === measureOf(asked).measure),
  );
  const next: ChartQuery = {
    ...tree,
    measures: measures.length > 0 ? measures : [table.measures[0]?.name ?? ""],
  };
  if (from === OPEN_FINDINGS) delete next.from;
  else next.from = from;
  // A table read now whose rows are its first breakdown's values, as
  // code_releases is a row a release, starts broken down by it.
  const lead = table.overTime ? undefined : table.fields.find((field) => field.leads);
  if (lead && next.by?.[0] !== lead.name) {
    next.by = [lead.name, ...(next.by ?? []).filter((name) => name !== lead.name)];
  }
  const column = table.time.find((time) => time.name === tree.every?.column) ?? table.time[0];
  if (table.overTime && column) {
    const window = tree.every ?? FIRST_WINDOW;
    const unit = column.units?.includes(window.unit) ? window.unit : (column.units?.[0] ?? "day");
    // A table read over a window only takes no window from the start.
    const held = windowOf(window);
    next.every = {
      ...(table.windowed && !held.since && !held.last ? { last: firstLast(catalog, unit) } : held),
      column: column.name,
      unit,
    };
  } else if (!table.time.some((time) => time.name === tree.every?.column)) {
    delete next.every;
  }
  return kept(catalog, next);
}

// The since or last of a window, whichever it holds.
function windowOf(every: { since?: string; last?: number }): { since?: string; last?: number } {
  if (every.since) return { since: every.since };
  if (every.last) return { last: every.last };
  return {};
}

// The table From names: open findings over time where the tree runs over
// periods, so a trend stays a trend.
export function withFrom(catalog: QueryCatalog, tree: ChartQuery, from: string): ChartQuery {
  const over = from === OPEN_FINDINGS && periodOf(tree) !== NOW;
  return withTable(catalog, tree, over ? catalog.over_time : from);
}

// What Over says of a tree: now, where it runs over no periods, or the unit
// of its periods.
export const NOW = "now";
export function periodOf(tree: ChartQuery): string {
  return tree.every ? tree.every.unit : NOW;
}

// Whether Over offers Now on a tree's table: open findings, and the table
// counting them over time, which Now moves back to open findings. Any other
// table is read over time only, and its last day alone counts so little of
// a period that Now there would mislead.
export function nowOffered(catalog: QueryCatalog, tree: ChartQuery): boolean {
  const from = tree.from || OPEN_FINDINGS;
  return from === OPEN_FINDINGS || from === catalog.over_time || !offered(catalog, from).overTime;
}

// The table of open findings' moves, whose Now is open findings.
const MOVES = "moves";

// Where a tree's table counts what holds now: on the table itself where Over
// offers Now, on open findings for their moves, and nowhere for the code
// finding tables.
export function nowAt(catalog: QueryCatalog, tree: ChartQuery): NowAt {
  if (nowOffered(catalog, tree)) return "here";
  return tree.from === MOVES ? "open" : "none";
}

// A tree counting what is open now: open findings with no periods.
export function withNow(catalog: QueryCatalog, tree: ChartQuery): ChartQuery {
  const rest: ChartQuery = { ...tree };
  delete rest.every;
  return withTable(catalog, rest, OPEN_FINDINGS);
}

// A tree over periods of a unit. Open findings now move to the table counting
// them over time, keeping what it offers; a window held is kept, and a tree
// that held none starts on the unit's first window.
export function withPeriod(catalog: QueryCatalog, tree: ChartQuery, unit: string): ChartQuery {
  const last = firstLast(catalog, unit);
  if (periodOf(tree) === NOW) {
    const from = tree.from || OPEN_FINDINGS;
    const to = from === OPEN_FINDINGS ? catalog.over_time : from;
    const time = offered(catalog, to).time.find((each) => each.units?.includes(unit));
    if (!time) return tree;
    return withTable(catalog, { ...tree, every: { column: time.name, unit, last } }, to);
  }
  const every = tree.every;
  if (!every) return tree;
  const most = (catalog.units ?? []).find((each) => each.name === unit)?.most;
  const window = windowOf(every);
  return withEvery(catalog, tree, {
    column: every.column,
    unit,
    ...(window.last && most && window.last > most ? { last: most } : window),
  });
}

// The time columns a tree's periods may be counted by, with the table each
// is on: open findings by when each opened beside the table counting them
// over time.
export function columnsOf(catalog: QueryCatalog, tree: ChartQuery): (Time & { table: string })[] {
  const from = tree.from || OPEN_FINDINGS;
  const family =
    from === OPEN_FINDINGS || from === catalog.over_time
      ? [catalog.over_time, OPEN_FINDINGS]
      : [from];
  const unit = tree.every?.unit;
  return family.flatMap((table) =>
    offered(catalog, table)
      .time.filter((time) => !unit || (time.units ?? []).includes(unit))
      .map((time) => ({ ...time, table })),
  );
}

// A tree counted by another time column, on the table holding it.
export function withColumn(
  catalog: QueryCatalog,
  tree: ChartQuery,
  table: string,
  column: string,
): ChartQuery {
  const every = tree.every;
  if (!every) return tree;
  return withTable(catalog, { ...tree, every: { ...every, column } }, table);
}

// What a change left out, by the labels each had: a measure the new table
// does not count, then its breakdowns and filters. A count picked in place
// of another is a choice, and left out of it.
export function leftOut(catalog: QueryCatalog, before: ChartQuery, after: ChartQuery): string[] {
  const table = offered(catalog, before.from);
  const takes = offered(catalog, after.from).measures;
  const counted = (before.measures ?? [])
    .map((asked) => measureOf(asked).measure)
    .filter((name) => !takes.some((measure) => measure.name === name))
    .map((name) => table.measures.find((measure) => measure.name === name)?.label ?? name);
  const fields = table.fields;
  const labelOf = (name: string) => fields.find((field) => field.name === name)?.label ?? name;
  const by = (before.by ?? []).filter((name) => !(after.by ?? []).includes(name));
  const kept = new Set((after.where ?? []).map((condition) => condition.field));
  const where = (before.where ?? [])
    .map((condition) => condition.field)
    .filter((name) => !kept.has(name));
  return [...counted, ...[...new Set([...by, ...where])].map(labelOf)];
}

// A tree divided into other periods, or into none where the table allows it.
export function withEvery(
  catalog: QueryCatalog,
  tree: ChartQuery,
  every: Every | undefined,
): ChartQuery {
  const next: ChartQuery = { ...tree };
  if (every) next.every = every;
  else delete next.every;
  return kept(catalog, next);
}

// A tree with its breakdowns replaced.
export function withBy(catalog: QueryCatalog, tree: ChartQuery, by: string[]): ChartQuery {
  return kept(catalog, { ...tree, by });
}

// A tree with one more value kept by a field's filter: added beside the
// values already kept, or in place of them where the field takes one value.
// A filter keeping a band and every worse one keeps the bands down to the
// value given.
export function withValue(
  catalog: QueryCatalog,
  tree: ChartQuery,
  field: string,
  value: string | boolean,
): ChartQuery {
  const offeredField = filters(catalog, tree).find((each) => each.name === field);
  const where = [...(tree.where ?? [])];
  const at = where.findIndex((condition) => condition.field === field);
  const held = at < 0 ? [] : (where[at]?.values ?? []);
  let values: unknown[];
  if (offeredField?.and_worse) {
    const bands = offeredField.values ?? [];
    values = bands.slice(0, bands.indexOf(String(value)) + 1);
  } else if (offeredField?.one || offeredField?.kind === "boolean") {
    values = [value];
  } else {
    values = held.includes(value) ? held : [...held, value];
  }
  const condition: Condition = { field, values };
  if (at >= 0 && where[at]?.exclude) condition.exclude = true;
  if (at < 0) where.push(condition);
  else where[at] = condition;
  return kept(catalog, { ...tree, where });
}

// A tree whose filter on a field keeps its values, or leaves them out and
// keeps the rest.
export function withExclude(
  catalog: QueryCatalog,
  tree: ChartQuery,
  field: string,
  exclude: boolean,
): ChartQuery {
  const where = (tree.where ?? []).map((condition) => {
    if (condition.field !== field) return condition;
    const next: Condition = { field, values: condition.values };
    if (exclude) next.exclude = true;
    return next;
  });
  return kept(catalog, { ...tree, where });
}

// A tree no longer keeping one value of a field, or the field at all where it
// kept that alone. A filter keeping a band and every worse one goes whole.
export function withoutValue(
  catalog: QueryCatalog,
  tree: ChartQuery,
  field: string,
  value: unknown,
): ChartQuery {
  const offeredField = filters(catalog, tree).find((each) => each.name === field);
  const where = (tree.where ?? []).flatMap((condition) => {
    if (condition.field !== field) return [condition];
    if (offeredField?.and_worse) return [];
    const values = (condition.values ?? []).filter((each) => each !== value);
    if (values.length === 0) return [];
    return [condition.exclude ? { field, values, exclude: true } : { field, values }];
  });
  return kept(catalog, { ...tree, where });
}

// The chips a tree's filters are drawn as: one per value, or one per filter
// keeping a band and every worse one. A value left out is said with "not",
// and a chip of a field that may leave values out offers to.
export function chips(
  catalog: QueryCatalog,
  tree: ChartQuery,
): {
  field: string;
  label: string;
  value: unknown;
  said: string;
  exclude: boolean;
  excludes: boolean;
}[] {
  const fields = offered(catalog, tree.from).fields;
  return (tree.where ?? []).flatMap((condition) => {
    const field = fields.find((each) => each.name === condition.field);
    const label = field?.label ?? condition.field;
    const values = condition.values ?? [];
    if (field?.and_worse) {
      // The least band kept, in the catalog's order, whatever order the
      // text named them in.
      const held = values.map((value) => String(value).toLowerCase());
      const least =
        (field.values ?? []).filter((band) => held.includes(band)).at(-1) ??
        String(values.at(-1) ?? "");
      return [
        {
          field: condition.field,
          label,
          value: least,
          said: `${least} and worse`,
          exclude: false,
          excludes: false,
        },
      ];
    }
    const exclude = !!condition.exclude;
    return values.map((value) => {
      const said = value === true ? "Yes" : value === false ? "No" : String(value);
      return {
        field: condition.field,
        label,
        value,
        said: exclude ? `not ${said}` : said,
        exclude,
        excludes: !!field?.excludes,
      };
    });
  });
}

// A tree narrowed to the scope picked, each level a filter of its own after
// those it holds.
export function scoped(tree: ChartQuery, scope: Record<string, string | undefined>): ChartQuery {
  const where = (["product", "branch_or_tag", "variant"] as const)
    .filter((field) => !!scope[field])
    .map((field) => ({ field, values: [scope[field] ?? ""] }));
  const all = [...(tree.where ?? []), ...where];
  return all.length > 0 ? { ...tree, where: all } : tree;
}

// The query the builder opens on with no link: the issues at components
// open each week of the last twelve, by severity, narrowed to the scope
// picked.
export function firstTree(scope: Record<string, string | undefined>): ChartQuery {
  return scoped(
    {
      from: "backlog",
      measures: ["issues_at_components"],
      by: ["severity"],
      every: { column: "as_of", unit: "week", last: 12 },
    },
    scope,
  );
}

// A layer to draw over a first query: its moves over the same periods, by
// move where the first reads the backlog, and otherwise the same table again.
export function nextLayer(catalog: QueryCatalog, first: ChartQuery): ChartQuery {
  const every = first.every;
  const from =
    first.from === catalog.over_time
      ? MOVES
      : first.from === "code_findings"
        ? "code_moves"
        : first.from;
  const table = offered(catalog, from);
  const column =
    table.time.find((time) => time.name === every?.column) ??
    table.time.find((time) => time.kind === "event") ??
    table.time[0];
  const tree: ChartQuery = {
    ...(from && from !== OPEN_FINDINGS ? { from } : {}),
    measures: [table.measures[0]?.name ?? ""],
    ...(first.where ? { where: first.where } : {}),
    ...(every && column ? { every: { ...every, column: column.name } } : {}),
  };
  const byMove = table.fields.some((field) => field.name === "move" && field.breakdown);
  return kept(catalog, byMove ? { ...tree, by: ["move"] } : tree);
}

// One count as the form edits it: its measure, the one condition of its own
// the form offers, and its name.
// A count's condition holds every value it names, as words: a boolean's are
// "true" and "false".
// The form edits a count's first condition; rest is any further one the text
// gave, carried through every edit untouched.
// Exclude is a condition leaving its values out, as the text wrote it.
export type CountForm = {
  measure: string;
  field: string;
  values: string[];
  as: string;
  exclude?: boolean;
  rest?: NonNullable<ChartQuery["where"]>;
};

// A tree's counts as the form edits them.
export function countsOf(tree: ChartQuery): CountForm[] {
  return (tree.measures ?? []).map((measure) => {
    const { measure: name, where, as } = measureOf(measure);
    const condition = where[0];
    return {
      measure: name,
      field: condition?.field ?? "",
      values: (condition?.values ?? []).map(String),
      as,
      ...(condition?.exclude ? { exclude: true } : {}),
      ...(where.length > 1 ? { rest: where.slice(1) } : {}),
    };
  });
}

// The fields a count may hold a condition of its own on: those the table's
// catalog marks counted.
export function countedFields(catalog: QueryCatalog, tree: ChartQuery): Field[] {
  return offered(catalog, tree.from).fields.filter((field) => field.counted);
}

// A tree with its counts replaced, each held as a bare measure where it has
// no condition and no name. A projection naming a count no longer asked is
// dropped with it.
export function withCounts(
  catalog: QueryCatalog,
  tree: ChartQuery,
  counts: CountForm[],
): ChartQuery {
  const fields = countedFields(catalog, tree);
  // A boolean field's value is a boolean, which the form holds as its words.
  const valuesOf = (count: CountForm): unknown[] =>
    fields.find((field) => field.name === count.field)?.kind === "boolean"
      ? count.values.map((value) => value === "true")
      : count.values;
  const measures = counts.map((count) => {
    const where = [
      ...(count.field && count.values.length > 0
        ? [
            count.exclude
              ? { field: count.field, values: valuesOf(count), exclude: true }
              : { field: count.field, values: valuesOf(count) },
          ]
        : []),
      ...(count.rest ?? []).filter((condition) => condition.field !== count.field),
    ];
    return where.length === 0 && !count.as
      ? count.measure
      : {
          measure: count.measure,
          ...(where.length > 0 ? { where } : {}),
          ...(count.as ? { as: count.as } : {}),
        };
  });
  const next = kept(catalog, { ...tree, measures });
  const names = measures.map(columnOf);
  const project = next.project;
  if (
    project &&
    (!names.includes(project.measure) ||
      (project.toward ?? []).some((target) => target.measure && !names.includes(target.measure)))
  ) {
    delete next.project;
  }
  return next;
}

// Whether a tree may project a count: a table the server projects on, by
// scan date, with no breakdown.
export function projectable(tree: ChartQuery): boolean {
  return (
    (tree.from === "backlog" || tree.from === "code_findings") &&
    tree.every?.column === "as_of" &&
    (tree.by ?? []).length === 0
  );
}

// A tree projecting one of its counts, or none.
export function withProject(tree: ChartQuery, project: ChartQuery["project"]): ChartQuery {
  const next: ChartQuery = { ...tree };
  if (project) next.project = project;
  else delete next.project;
  return next;
}
