// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import type { ChartQuery, QueryCatalog } from "../../api/chartQuery";
import { TYPE_WORDS, type ChartType } from "../../ui/builder";
import {
  type Every,
  breakdowns,
  chips,
  filters,
  offered,
  tables,
  withBy,
  withEvery,
  withMeasure,
  withTable,
  withValue,
  withoutValue,
} from "../../ui/builderForm";

// One query's form: what it reads and counts, over which periods, broken
// down and narrowed by what, and how it is drawn. Every control offers only
// what the catalog allows for the table chosen, and each change hands back a
// new tree.
export function LayerForm({
  catalog,
  tree,
  show,
  types,
  onTree,
  onShow,
}: {
  catalog: QueryCatalog;
  tree: ChartQuery;
  show: ChartType;
  types: readonly ChartType[];
  onTree: (tree: ChartQuery) => void;
  onShow: (show: ChartType) => void;
}) {
  const table = offered(catalog, tree.from);
  const by = tree.by ?? [];
  const more = breakdowns(catalog, tree).filter((field) => !by.includes(field.name));
  const full = by.length >= catalog.limits.breakdowns;
  const labelOf = (name: string) =>
    table.fields.find((field) => field.name === name)?.label ?? name;
  return (
    <>
      <div className="controls builder-row">
        <label>
          <span>From</span>
          <select
            value={tree.from || "open_findings"}
            onChange={(event) => onTree(withTable(catalog, tree, event.target.value))}
          >
            {tables(catalog).map((each) => (
              <option key={each.name} value={each.name}>
                {each.label}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>Count</span>
          <select
            value={tree.measures?.[0] ?? ""}
            onChange={(event) => onTree(withMeasure(catalog, tree, event.target.value))}
          >
            {table.measures.map((measure) => (
              <option key={measure.name} value={measure.name} title={measure.description}>
                {measure.label}
              </option>
            ))}
          </select>
        </label>
        <Over catalog={catalog} tree={tree} onTree={onTree} />
        <label>
          <span>Show</span>
          <select value={show} onChange={(event) => onShow(event.target.value as ChartType)}>
            {types.map((type) => (
              <option key={type} value={type}>
                {TYPE_WORDS[type]}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="controls builder-row">
        <span>By</span>
        {by.map((name) => (
          <button
            key={name}
            type="button"
            className="chip"
            aria-pressed
            title="Remove this breakdown"
            onClick={() =>
              onTree(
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
        {more.length > 0 && !full && (
          <select
            aria-label="Add a breakdown"
            value=""
            onChange={(event) => onTree(withBy(catalog, tree, [...by, event.target.value]))}
          >
            <option value="">+ Breakdown</option>
            {more.map((field) => (
              <option key={field.name} value={field.name} title={field.description}>
                {field.label}
              </option>
            ))}
          </select>
        )}
        {by.length === 0 && more.length === 0 && <span className="hint">None offered</span>}
      </div>
      <Where catalog={catalog} tree={tree} onTree={onTree} />
    </>
  );
}

// The periods a query is divided into: a time column, its unit and its
// window; on open findings, none at all, which counts what is open now.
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
  const column = table.time.find((time) => time.name === every?.column);
  const set = (next: Every | undefined) => onTree(withEvery(catalog, tree, next));
  const window = every?.since ? "since" : every?.last ? "last" : "start";
  return (
    <>
      <label>
        <span>Over</span>
        <select
          value={every?.column ?? ""}
          onChange={(event) => {
            const time = table.time.find((each) => each.name === event.target.value);
            set(
              time
                ? {
                    column: time.name,
                    unit: every?.unit ?? time.units?.[0] ?? "day",
                    ...(every ? windowOf(every) : { last: 30 }),
                  }
                : undefined,
            );
          }}
        >
          {!table.overTime && <option value="">Now</option>}
          {table.time.map((time) => (
            <option key={time.name} value={time.name} title={time.description}>
              {time.label}
            </option>
          ))}
        </select>
      </label>
      {every && (
        <>
          <select
            aria-label="Period"
            value={every.unit}
            onChange={(event) => set({ ...every, unit: event.target.value })}
          >
            {(column?.units ?? ["day", "week"]).map((unit) => (
              <option key={unit} value={unit}>
                {unit === "day" ? "Daily" : "Weekly"}
              </option>
            ))}
          </select>
          <select
            aria-label="Window"
            value={window}
            onChange={(event) => {
              const { column: name, unit } = every;
              if (event.target.value === "last") set({ column: name, unit, last: 30 });
              else if (event.target.value === "since") {
                set({ column: name, unit, since: daysAgo(30) });
              } else set({ column: name, unit });
            }}
          >
            <option value="last">Last</option>
            <option value="since">Since</option>
            <option value="start">From the start</option>
          </select>
          {window === "last" && (
            <input
              type="number"
              aria-label={every.unit === "day" ? "Days" : "Weeks"}
              className="builder-count"
              min={1}
              max={every.unit === "day" ? 730 : 104}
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

// The since or last of a window, whichever it holds.
function windowOf(every: Every): { since?: string; last?: number } {
  if (every.since) return { since: every.since };
  if (every.last) return { last: every.last };
  return {};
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
// own; and the one being added, its field and then its value.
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
  const offeredFilters = filters(catalog, tree);
  const field = offeredFilters.find((each) => each.name === adding);
  const add = (value: string | boolean) => {
    onTree(withValue(catalog, tree, adding, value));
    setAdding("");
    setTyped("");
  };
  return (
    <div className="controls builder-row">
      <span>Where</span>
      {chips(catalog, tree).map((chip) => (
        <button
          key={`${chip.field} ${String(chip.value)}`}
          type="button"
          className="chip"
          aria-pressed
          title="Remove this filter"
          onClick={() => onTree(withoutValue(catalog, tree, chip.field, chip.value))}
        >
          <span className="l">{chip.label}:</span> {chip.said}
          <span aria-hidden>&times;</span>
        </button>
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
          <option key={each.name} value={each.name} title={each.description}>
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
