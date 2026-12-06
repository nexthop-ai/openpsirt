// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { Counts, Project } from "./BuilderCounts";
import { useState } from "react";
import type { ChartQuery, QueryCatalog } from "../../api/chartQuery";
import {
  LAYER_TYPES,
  TYPES,
  TYPE_WORDS,
  type ChartType,
  type Shape,
  overFor,
  shapeOf,
  typeNote,
  typesFor,
} from "../../ui/builder";
import {
  type Every,
  NOW,
  chips,
  columnsOf,
  eventColumn,
  firstLast,
  fromOf,
  leftOut,
  moreFilters,
  moreBreakdowns,
  nowAt,
  nowOffered,
  offered,
  periodOf,
  summaryOf,
  tables,
  withBy,
  withColumn,
  withEvery,
  withFrom,
  withNow,
  withPeriod,
  withExclude,
  withValue,
  withoutValue,
} from "../../ui/builderForm";
import { queryText } from "../../ui/queryText";

// What each row of the form does, said on hover over its name.
export const ROW_HELP = {
  From: "What to count: open findings, new and fixed ones, or code findings",
  Count:
    "Count findings, issues at components, issues or components. Add another count, say only the critical ones",
  Project: "Where the latest pace takes one count over time, and the day it reaches each target",
  Over: "Now, or a line over time: every day, week or month",
  By: "Split it up, say one line or bar per severity",
  Where: "Only count what matches, say one product, or critical and high",
  Show: "Chart type. Hover a dimmed one to see what it needs",
} as const;

// A hint for an option whose label leaves something out, said the way the
// screen says it. Every other option's label is the whole of it, so it has
// no hover; the catalog's descriptions define names for the API and are never
// shown here.
// eslint-disable-next-line no-restricted-syntax -- keyed on the query catalog's measure and time column names, which have no generated union
const OPTION_HINTS: Record<string, string> = {
  issues_at_components: "Each issue once per component, however many builds have it",
  as_of: "As each day ended",
  built_at: "As each build left it",
  opened_at: "When each open finding first showed up",
  moved_at: "When each one came in or left",
};

// A row's name, with what the row does on hover.
function RowName({ row }: { row: keyof typeof ROW_HELP }) {
  return (
    <span className="builder-name" title={ROW_HELP[row]}>
      {row}
    </span>
  );
}

// One query's form: what it reads and counts, over which periods, broken
// down and narrowed by what, and how it is drawn. Every control offers only
// what the catalog allows for the table chosen, and each change hands back a
// new tree, with the type to draw it as where the change was made for one.
export function LayerForm({
  catalog,
  tree,
  show,
  shape,
  layer,
  onTree,
  onShow,
}: {
  catalog: QueryCatalog;
  tree: ChartQuery;
  show: ChartType;
  shape: Shape | undefined;
  layer: boolean;
  onTree: (tree: ChartQuery, show?: ChartType) => void;
  onShow: (show: ChartType) => void;
}) {
  const table = offered(catalog, tree.from);
  const by = tree.by ?? [];
  const more = moreBreakdowns(catalog, tree);
  const labelOf = (name: string) =>
    table.fields.find((field) => field.name === name)?.label ?? name;
  // What the last change of table or periods left out, and the tree before
  // it, so it can be taken back.
  // The note holds the text of the tree it was made for, and shows only
  // while that tree is on screen, so Undo never throws away a later query.
  const [lost, setLost] = useState<{
    names: string[];
    before: ChartQuery;
    after: string;
  } | null>(null);
  const change = (next: ChartQuery, drawn?: ChartType) => {
    const names = leftOut(catalog, tree, next);
    setLost(names.length > 0 ? { names, before: tree, after: queryText(next) } : null);
    onTree(next, drawn);
  };
  // The tree an Over change makes: Now; or a period, which on one period
  // alone is its first window rather than another unit.
  const overTree = (over: "now" | "every"): ChartQuery => {
    if (over === "now") return withNow(catalog, tree);
    const every = tree.every;
    if (every?.last === 1)
      return withEvery(catalog, tree, { ...every, last: firstLast(catalog, every.unit) });
    return withPeriod(catalog, tree, "week");
  };
  // The Over change that draws a type, where one does: the tree it makes,
  // with whatever that leaves out, has to take the type.
  const oneClick = (type: ChartType): "now" | "every" | null => {
    const over = shape ? overFor(type, shape) : null;
    if (!over) return null;
    const next = overTree(over);
    const made = shapeOf(next, eventColumn(catalog, next), nowAt(catalog, next));
    return typesFor(made).includes(type) ? over : null;
  };
  const plain = (next: ChartQuery) => {
    setLost(null);
    onTree(next);
  };
  return (
    <>
      <div className="controls builder-row">
        <label>
          <RowName row="From" />
          <select
            value={fromOf(catalog, tree)}
            onChange={(event) => change(withFrom(catalog, tree, event.target.value))}
          >
            {tables(catalog).map((each) => (
              <option key={each.name} value={each.name}>
                {each.label}
              </option>
            ))}
          </select>
        </label>
        <Over catalog={catalog} tree={tree} onTree={change} />
      </div>
      <Counts
        catalog={catalog}
        tree={tree}
        name={<RowName row="Count" />}
        hints={OPTION_HINTS}
        onTree={(next) => change(next)}
      />
      {!layer && <Project tree={tree} name={<RowName row="Project" />} onTree={plain} />}
      <p className="hint builder-summary">{summaryOf(catalog, tree)}.</p>
      <div className="controls builder-row">
        <RowName row="By" />
        {by.map((name) => (
          <button
            key={name}
            type="button"
            className="chip"
            aria-pressed
            title="Remove this breakdown"
            onClick={() =>
              plain(
                withBy(
                  catalog,
                  tree,
                  by.filter((each) => each !== name),
                ),
              )
            }
          >
            {labelOf(name)}
            <span aria-hidden>&times;</span>
          </button>
        ))}
        {more.length > 0 && (
          <select
            aria-label="Add a breakdown"
            value=""
            onChange={(event) => plain(withBy(catalog, tree, [...by, event.target.value]))}
          >
            <option value="">+ Breakdown</option>
            {more.map((field) => (
              <option key={field.name} value={field.name}>
                {field.label}
              </option>
            ))}
          </select>
        )}
        {by.length === 0 && more.length === 0 && <span className="hint">None available</span>}
      </div>
      <Where catalog={catalog} tree={tree} onTree={plain} />
      {layer ? (
        <div className="controls builder-row">
          <label>
            <RowName row="Show" />
            <select value={show} onChange={(event) => onShow(event.target.value as ChartType)}>
              {LAYER_TYPES.map((type) => (
                <option key={type} value={type}>
                  {TYPE_WORDS[type]}
                </option>
              ))}
            </select>
          </label>
        </div>
      ) : (
        <Show
          shape={shape}
          show={show}
          onShow={onShow}
          oneClick={oneClick}
          onOver={(over, type) => change(overTree(over), type)}
        />
      )}
      {lost && lost.after === queryText(tree) && (
        <p className="hint" role="status">
          Dropped {lost.names.join(" and ")}: not available here.{" "}
          <button
            type="button"
            className="linkish"
            onClick={() => {
              const { before } = lost;
              setLost(null);
              onTree(before);
            }}
          >
            Undo
          </button>
        </p>
      )}
    </>
  );
}

// Every chart type, the ones the query's shape cannot draw dimmed with what to
// change to get them. Where Over alone is that change, picking the type makes
// it.
function Show({
  shape,
  show,
  onShow,
  oneClick,
  onOver,
}: {
  shape: Shape | undefined;
  show: ChartType;
  onShow: (show: ChartType) => void;
  oneClick: (type: ChartType) => "now" | "every" | null;
  onOver: (over: "now" | "every", type: ChartType) => void;
}) {
  const [said, setSaid] = useState<string | null>(null);
  return (
    <>
      <div className="controls builder-row" role="group" aria-label="Show">
        <RowName row="Show" />
        {TYPES.map((type) => {
          const note = shape ? typeNote(type, shape) : null;
          const over = note ? oneClick(type) : null;
          return (
            <button
              key={type}
              type="button"
              className="chip"
              aria-pressed={type === show}
              aria-disabled={!!note}
              title={note ? (over ? `${note}. Click to change it` : note) : undefined}
              onClick={() => {
                if (!note) {
                  setSaid(null);
                  onShow(type);
                } else if (over) {
                  setSaid(null);
                  onOver(over, type);
                } else setSaid(note);
              }}
            >
              {TYPE_WORDS[type]}
            </button>
          );
        })}
      </div>
      {said && (
        <p className="hint" role="status">
          {said}.
        </p>
      )}
    </>
  );
}

// The periods a query is divided into: now, on open findings alone, or every
// day, week or month, by the time column chosen where more than one counts them,
// over a window. A period on open findings reads the table counting them
// over time.
function Over({
  catalog,
  tree,
  onTree,
}: {
  catalog: QueryCatalog;
  tree: ChartQuery;
  onTree: (tree: ChartQuery) => void;
}) {
  const table = offered(catalog, tree.from);
  const every = tree.every;
  const period = periodOf(tree);
  const set = (next: Every | undefined) => onTree(withEvery(catalog, tree, next));
  const unitOf = (name: string) => (catalog.units ?? []).find((unit) => unit.name === name);
  const offeredUnits = new Set(
    columnsOf(catalog, { ...tree, every: undefined }).flatMap((time) => time.units ?? []),
  );
  const columns = columnsOf(catalog, tree);
  const window = every?.since ? "since" : every?.last ? "last" : "start";
  return (
    <>
      <label>
        <RowName row="Over" />
        <select
          aria-label="Over"
          value={period}
          onChange={(event) =>
            onTree(
              event.target.value === NOW
                ? withNow(catalog, tree)
                : withPeriod(catalog, tree, event.target.value),
            )
          }
        >
          {nowOffered(catalog, tree) && (
            <option value={NOW} title="What's open today">
              Now
            </option>
          )}
          {(catalog.units ?? [])
            .filter((unit) => offeredUnits.has(unit.name))
            .map((unit) => (
              <option key={unit.name} value={unit.name}>
                {unit.label}
              </option>
            ))}
        </select>
      </label>
      {every && period !== NOW && (
        <>
          {columns.length > 1 && (
            <label>
              <span className="hint">by</span>
              <select
                aria-label="Counted by"
                title={OPTION_HINTS[every.column]}
                value={`${tree.from || "open_findings"} ${every.column}`}
                onChange={(event) => {
                  const [to = "", column = ""] = event.target.value.split(" ");
                  onTree(withColumn(catalog, tree, to, column));
                }}
              >
                {columns.map((time) => (
                  <option
                    key={`${time.table} ${time.name}`}
                    value={`${time.table} ${time.name}`}
                    title={OPTION_HINTS[time.name]}
                  >
                    {time.label}
                  </option>
                ))}
              </select>
            </label>
          )}
          <select
            aria-label="Window"
            value={window}
            onChange={(event) => {
              const { column: name, unit } = every;
              if (event.target.value === "last") {
                set({ column: name, unit, last: firstLast(catalog, unit) });
              } else if (event.target.value === "since") {
                set({ column: name, unit, since: daysAgo(30) });
              } else set({ column: name, unit });
            }}
          >
            <option value="last">Last</option>
            <option value="since">Since</option>
            {!table.windowed && <option value="start">From the start</option>}
          </select>
          {window === "last" && (
            <input
              type="number"
              aria-label={unitOf(every.unit)?.periods ?? every.unit}
              className="builder-count"
              min={1}
              max={unitOf(every.unit)?.most}
              value={every.last ?? ""}
              onChange={(event) => {
                const last = Number(event.target.value);
                if (Number.isInteger(last) && last > 0) set({ ...every, last });
              }}
            />
          )}
          {window === "since" && (
            <input
              type="date"
              aria-label="Since"
              value={every.since ?? ""}
              onChange={(event) =>
                event.target.value && set({ ...windowless(every), since: event.target.value })
              }
            />
          )}
        </>
      )}
    </>
  );
}

// A window's column and unit alone.
function windowless(every: Every): Every {
  return { column: every.column, unit: every.unit };
}

// A day so many days before today, as YYYY-MM-DD in UTC.
function daysAgo(days: number): string {
  return new Date(Date.now() - days * 86_400_000).toISOString().slice(0, 10);
}

// The filters a query is narrowed by, a chip per value, each removed on its
// own, with Not before a field's first chip where it may leave its values
// out; and the one being added, its field and then its value. A typed field
// taking several values stays open after each, so several names are added in
// a row.
function Where({
  catalog,
  tree,
  onTree,
}: {
  catalog: QueryCatalog;
  tree: ChartQuery;
  onTree: (tree: ChartQuery) => void;
}) {
  const [adding, setAdding] = useState("");
  const [typed, setTyped] = useState("");
  const offeredFilters = moreFilters(catalog, tree);
  const field = offeredFilters.find((each) => each.name === adding);
  const add = (value: string | boolean) => {
    onTree(withValue(catalog, tree, adding, value));
    const several = field && !field.one && !field.values?.length && field.kind !== "boolean";
    if (!several) setAdding("");
    setTyped("");
  };
  return (
    <div className="controls builder-row">
      <RowName row="Where" />
      {chips(catalog, tree).map((chip, at, all) => (
        <span key={`${chip.field} ${String(chip.value)}`} className="builder-filter">
          {chip.excludes && all[at - 1]?.field !== chip.field && (
            <button
              type="button"
              className="chip"
              aria-pressed={chip.exclude}
              aria-label={`Leave out ${chip.label}`}
              title={chip.exclude ? "Count only these" : "Count everything but these"}
              onClick={() => onTree(withExclude(catalog, tree, chip.field, !chip.exclude))}
            >
              Not
            </button>
          )}
          <button
            type="button"
            className="chip"
            aria-pressed
            title="Remove this filter"
            onClick={() => onTree(withoutValue(catalog, tree, chip.field, chip.value))}
          >
            <span className="l">{chip.label}:</span> {chip.said}
            <span aria-hidden>&times;</span>
          </button>
        </span>
      ))}
      <select
        aria-label="Add a filter"
        value={adding}
        onChange={(event) => {
          setAdding(event.target.value);
          setTyped("");
        }}
      >
        <option value="">+ Filter</option>
        {offeredFilters.map((each) => (
          <option key={each.name} value={each.name}>
            {each.label}
          </option>
        ))}
      </select>
      {field?.kind === "boolean" ? (
        <select
          aria-label={field.label}
          value=""
          onChange={(event) => event.target.value && add(event.target.value === "true")}
        >
          <option value="">Pick</option>
          <option value="true">Yes</option>
          <option value="false">No</option>
        </select>
      ) : field?.values?.length ? (
        <select
          aria-label={field.label}
          value=""
          onChange={(event) => event.target.value && add(event.target.value)}
        >
          <option value="">{field.and_worse ? "At least" : "Pick"}</option>
          {field.values.map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </select>
      ) : field ? (
        <form
          className="builder-value"
          onSubmit={(event) => {
            event.preventDefault();
            if (typed.trim()) add(typed.trim());
          }}
        >
          <input
            aria-label={field.label}
            value={typed}
            placeholder={field.label}
            title={field.wildcard ? "End with * for everything starting with it" : undefined}
            onChange={(event) => setTyped(event.target.value)}
          />
          <button type="submit" className="btn quiet">
            Add
          </button>
        </form>
      ) : null}
    </div>
  );
}
