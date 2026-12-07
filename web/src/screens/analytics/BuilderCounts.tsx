// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { ReactNode } from "react";
import type { ChartQuery, QueryCatalog } from "../../api/chartQuery";
import {
  type CountForm,
  countedFields,
  countsOf,
  offered,
  projectable,
  withCounts,
  withProject,
} from "../../ui/builderForm";
import { columnOf } from "../../ui/queryText";
import { labelOf } from "../../ui/chart/definition";

// The builder's Count and Project rows: every count a query asks, each with
// a condition of its own and a name, and where a query may, the count it
// projects at its pace.

type Pace = NonNullable<NonNullable<ChartQuery["project"]>["pace"]>;

// The paces offered, the default first: every day the chart draws.
const PACES: { pace?: Pace; said: string }[] = [
  { said: "Every day drawn" },
  { pace: { last: 7, unit: "day" }, said: "Last 7 days" },
  { pace: { last: 14, unit: "day" }, said: "Last 14 days" },
  { pace: { last: 28, unit: "day" }, said: "Last 28 days" },
  { pace: { last: 4, unit: "week" }, said: "Last 4 weeks" },
  { pace: { last: 13, unit: "week" }, said: "Last 13 weeks" },
];

type Field = NonNullable<QueryCatalog["fields"]>[number];

// The values a count's condition may name: a boolean's two, or the field's.
const valuesOf = (field: Field | undefined): string[] =>
  field?.kind === "boolean" ? ["true", "false"] : (field?.values ?? []);

const paceKey = (pace: Pace | undefined) => (pace ? `${pace.last} ${pace.unit}` : "every");

export function Counts({
  catalog,
  tree,
  name,
  hints,
  onTree,
}: {
  catalog: QueryCatalog;
  tree: ChartQuery;
  name: ReactNode;
  // A hover for a measure whose label leaves something out.
  hints: Partial<Record<string, string>>;
  onTree: (tree: ChartQuery) => void;
}) {
  const table = offered(catalog, tree.from);
  const counts = countsOf(tree);
  const fields = countedFields(catalog, tree);
  const set = (at: number, change: Partial<CountForm>) =>
    onTree(
      withCounts(
        catalog,
        tree,
        counts.map((count, i) => (i === at ? { ...count, ...change } : count)),
      ),
    );
  return (
    <div className="controls builder-row">
      {name}
      {counts.map((count, at) => {
        const field = fields.find((each) => each.name === count.field);
        return (
          <span key={at} className="builder-measure">
            <select
              aria-label={at === 0 ? "Count" : `Count ${at + 1}`}
              value={count.measure}
              onChange={(event) => set(at, { measure: event.target.value })}
            >
              {table.measures.map((measure) => (
                <option key={measure.name} value={measure.name} title={hints[measure.name]}>
                  {measure.label}
                </option>
              ))}
            </select>
            {fields.length > 0 && (
              <select
                aria-label={`Count ${at + 1} only where`}
                title="Count only what holds this, on top of the query's filters"
                value={count.field}
                onChange={(event) => {
                  const first = valuesOf(
                    fields.find((each) => each.name === event.target.value),
                  )[0];
                  set(at, {
                    field: event.target.value,
                    values: first ? [first] : [],
                    exclude: false,
                  });
                }}
              >
                <option value="">Everything</option>
                {fields.map((each) => (
                  <option key={each.name} value={each.name}>
                    Only by {each.label.toLowerCase()}
                  </option>
                ))}
              </select>
            )}
            {field &&
              count.values.map((value) => (
                <button
                  key={value}
                  type="button"
                  className="chip"
                  aria-pressed
                  aria-label={`Count ${at + 1} value ${value}`}
                  title={count.exclude ? "Count this value again" : "Stop counting this value"}
                  onClick={() => set(at, { values: count.values.filter((each) => each !== value) })}
                >
                  {count.exclude ? `not ${labelOf(field, value)}` : labelOf(field, value)}
                  <span aria-hidden>&times;</span>
                </button>
              ))}
            {field && valuesOf(field).some((value) => !count.values.includes(value)) && (
              <select
                aria-label={`Count ${at + 1} add a value`}
                title={count.exclude ? "Leave this value out as well" : "Count this value as well"}
                value=""
                onChange={(event) =>
                  event.target.value && set(at, { values: [...count.values, event.target.value] })
                }
              >
                <option value="">+ Value</option>
                {valuesOf(field)
                  .filter((value) => !count.values.includes(value))
                  .map((value) => (
                    <option key={value} value={value}>
                      {labelOf(field, value)}
                    </option>
                  ))}
              </select>
            )}
            {count.rest && count.rest.length > 0 && (
              <span
                className="hint"
                title={`Also only where ${count.rest.map((each) => each.field).join(" and ")}: kept as the text writes it, and edited there`}
              >
                and {count.rest.length} more
              </span>
            )}
            <input
              type="text"
              aria-label={`Count ${at + 1} name`}
              title="The column's name: lower-case letters, digits and underscores"
              placeholder="name"
              size={12}
              value={count.as}
              onChange={(event) => set(at, { as: event.target.value })}
            />
            {counts.length > 1 && (
              <button
                type="button"
                className="chip"
                title="Remove this count"
                onClick={() =>
                  onTree(
                    withCounts(
                      catalog,
                      tree,
                      counts.filter((_, i) => i !== at),
                    ),
                  )
                }
              >
                <span aria-hidden>&times;</span>
              </button>
            )}
          </span>
        );
      })}
      <button
        type="button"
        className="linkish"
        title="Another count in the same query, say only the critical ones"
        onClick={() =>
          onTree(
            withCounts(catalog, tree, [
              ...counts,
              { measure: counts[0]?.measure ?? "", field: "", values: [], as: "" },
            ]),
          )
        }
      >
        + Count
      </button>
    </div>
  );
}

export function Project({
  tree,
  name,
  onTree,
}: {
  tree: ChartQuery;
  name: ReactNode;
  onTree: (tree: ChartQuery) => void;
}) {
  if (!projectable(tree)) return null;
  const columns = (tree.measures ?? []).map(columnOf);
  const project = tree.project;
  const toward = project?.toward ?? [];
  const set = (change: Partial<NonNullable<ChartQuery["project"]>>) =>
    onTree(
      withProject(tree, {
        measure: project?.measure ?? columns[0] ?? "",
        toward: project?.toward ?? [{ count: 0 }],
        ...(project?.pace ? { pace: project.pace } : {}),
        ...(project?.as ? { as: project.as } : {}),
        ...change,
      }),
    );
  const targetKey = (target: { measure?: string; count?: number }) =>
    target.measure ?? `#${target.count ?? 0}`;
  return (
    <div className="controls builder-row">
      {name}
      <select
        aria-label="Project"
        value={project?.measure ?? ""}
        onChange={(event) =>
          event.target.value === ""
            ? onTree(withProject(tree, undefined))
            : set({
                measure: event.target.value,
                toward: toward.filter((target) => target.measure !== event.target.value),
              })
        }
      >
        <option value="">Nothing</option>
        {columns.map((column) => (
          <option key={column} value={column}>
            {column}
          </option>
        ))}
      </select>
      {project && (
        <>
          <span className="hint">toward</span>
          {toward.map((target, at) => (
            <button
              key={targetKey(target)}
              type="button"
              className="chip"
              aria-pressed
              title="Remove this target"
              onClick={() => set({ toward: toward.filter((_, i) => i !== at) })}
            >
              {target.measure ?? String(target.count ?? 0)}
              <span aria-hidden>&times;</span>
            </button>
          ))}
          <select
            aria-label="Add a target"
            title="Each target is answered with the day the pace reaches it; the line runs to the first"
            value=""
            onChange={(event) =>
              set({
                toward: [
                  ...toward,
                  event.target.value === "#0" ? { count: 0 } : { measure: event.target.value },
                ],
              })
            }
          >
            <option value="">+ Target</option>
            {!toward.some((target) => target.measure === undefined) && (
              <option value="#0">Zero</option>
            )}
            {columns
              .filter(
                (column) =>
                  column !== project.measure && !toward.some((target) => target.measure === column),
              )
              .map((column) => (
                <option key={column} value={column}>
                  {column}
                </option>
              ))}
          </select>
          <select
            aria-label="Pace"
            title="The days the pace is fitted over"
            value={paceKey(project.pace)}
            onChange={(event) => {
              const picked = PACES.find((each) => paceKey(each.pace) === event.target.value);
              const next = { ...project };
              if (picked?.pace) next.pace = picked.pace;
              else delete next.pace;
              onTree(withProject(tree, next));
            }}
          >
            {PACES.map((each) => (
              <option key={paceKey(each.pace)} value={paceKey(each.pace)}>
                {each.said}
              </option>
            ))}
          </select>
          <input
            type="text"
            aria-label="Projection name"
            title="The projected line's name: lower-case letters, digits and underscores"
            placeholder="projected"
            size={12}
            value={project.as ?? ""}
            onChange={(event) => {
              const next = { ...project };
              if (event.target.value) next.as = event.target.value;
              else delete next.as;
              onTree(withProject(tree, next));
            }}
          />
        </>
      )}
    </div>
  );
}
