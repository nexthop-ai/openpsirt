// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useQuery } from "@tanstack/react-query";
import { Link, useLocation, useSearchParams } from "react-router-dom";
import {
  type Counted as Listed,
  type CountedAsked,
  countedFile,
  countedOf,
} from "../../api/chartQuery";
import type { Opened } from "../../ui/chart/counted";
import { Downloads } from "../../ui/Downloads";
import { Empty } from "../../ui/Empty";
import { Failed } from "../../ui/Failed";
import { Loading } from "../../ui/Loading";
import { Paged } from "../../ui/Paged";
import { usePageMove } from "../../ui/paging";
import { Wide } from "../../ui/Wide";
import {
  CODE,
  CodeRows,
  Groups,
  IssueRows,
  type Narrowing,
  Sides,
  Summaries,
  sharedOf,
} from "./countedParts";
import { backTo, filtersOf, headingOf, said } from "./countedWords";

// The list behind one count of a chart, or what changed over a range dragged
// across one: headed by what it counts, spread by component, build, upload
// and severity, and grouped by component.

const PAGE = 50;

// The count a link names, read from its address.
function askedOf(params: URLSearchParams): CountedAsked {
  return {
    text: params.get("text") ?? "",
    count: params.get("count") ?? undefined,
    from: params.get("from") ?? undefined,
    through: params.get("through") ?? undefined,
    value: params.getAll("value"),
    change: params.get("change") === "true",
    narrow: params.getAll("narrow"),
  };
}

// The keys a list is narrowed to, by field.
function narrowedOf(narrow: string[] | undefined): Map<string, string> {
  return new Map(
    (narrow ?? []).flatMap((each) => {
      const at = each.indexOf(":");
      return at > 0 ? [[each.slice(0, at), each.slice(at + 1)] as [string, string]] : [];
    }),
  );
}

// What a chart handed the list, where the list was opened from one.
function openedOf(state: unknown): Opened | undefined {
  return state && typeof state === "object" ? (state as Opened) : undefined;
}

// A summary key as its summary labels it, or the key where none does.
function labelOf(counted: Listed, field: string, key: string): string {
  const entry = counted.summaries
    ?.find((s) => s.field === field)
    ?.entries?.find((e) => e.key === key);
  return said(entry?.label ?? key);
}

export function Counted() {
  const [params, setParams] = useSearchParams();
  const opened = openedOf(useLocation().state);
  const asked = askedOf(params);
  const narrowed = narrowedOf(asked.narrow);
  const flat = params.get("flat") === "1" || narrowed.has("component");
  const offset = Math.max(0, Number(params.get("offset")) || 0);
  const back = backTo(params.get("back"));
  // Every move within the list keeps what the chart handed it.
  const moveTo = (next: URLSearchParams) => setParams(next, { state: opened });
  const { go, top } = usePageMove(offset, (to) => {
    const next = new URLSearchParams(params);
    if (to > 0) next.set("offset", String(to));
    else next.delete("offset");
    moveTo(next);
  });
  const narrow: Narrowing = (field, key) => {
    const next = new URLSearchParams(params);
    next.delete("offset");
    next.delete("narrow");
    const kept = new Map(narrowed);
    if (key === undefined) kept.delete(field);
    else kept.set(field, key);
    for (const [f, k] of kept) next.append("narrow", `${f}:${k}`);
    moveTo(next);
  };
  const setFlat = (on: boolean) => {
    const next = new URLSearchParams(params);
    next.delete("offset");
    if (on) next.set("flat", "1");
    else next.delete("flat");
    moveTo(next);
  };
  const read = useQuery({
    queryKey: ["query", "counted", asked, offset, flat],
    queryFn: () => countedOf(asked, PAGE, offset, !flat),
    enabled: asked.text !== "",
    retry: false,
    // A narrowed list keeps the last one on screen while it is read.
    placeholderData: (previous) => previous,
  });
  const counted = read.data;
  const rows = counted?.rows ?? [];
  const table = counted?.table ?? opened?.query?.from;
  const shared = sharedOf(counted);
  const filters = filtersOf(counted?.query ?? opened?.query, table, asked);
  // A field every row shares is said once here rather than as a column; a
  // change's moves are its sides, and a count's move and day are its heading.
  const sameRows = [...shared]
    .filter(
      ([field]) =>
        field !== "component" &&
        !(field === "move" && (counted?.moved || asked.count)) &&
        !(field === "day" && !asked.change),
    )
    .map(([field, label]) => (field === "severity" ? said(label) : label));
  const components = counted?.summaries?.find((s) => s.field === "component")?.values ?? 0;
  const groups = counted?.groups ?? [];
  const grouped = !flat && groups.length > 0;
  const whole = { ...asked, narrow: [] };

  return (
    <>
      <div className="screen-head" ref={top}>
        {back && (
          <Link to={back.to} className="back">
            ← {back.name}
          </Link>
        )}
        {asked.text !== "" && (
          <span className="noprint" style={{ marginLeft: "auto" }}>
            <Downloads href={(format) => countedFile(whole, format)} />
          </span>
        )}
      </div>
      {asked.text === "" ? (
        <Empty title="No count named." detail="Click a chart's bar, point or band." />
      ) : (
        <>
          <h2 className="counted-heading">{headingOf(asked, opened, counted)}</h2>
          <ul className="picked counted-filters" aria-label="Counted under">
            {filters.map((each) => (
              <li key={each} className="chip">
                {each}
              </li>
            ))}
            {sameRows.map((each) => (
              <li key={`same ${each}`} className="chip" title="Every row listed shares this">
                {each}
              </li>
            ))}
          </ul>
          <details className="counted-query">
            <summary>Show query</summary>
            <code>{asked.text}</code>
          </details>
          {read.isPending ? (
            <Loading />
          ) : read.isError ? (
            <Failed error={read.error} what="The count could not be opened." />
          ) : counted && counted.count === 0 ? (
            <Empty title="Nothing counted." detail="The chart counts nothing here you can read." />
          ) : counted ? (
            <>
              {counted.moved && (
                <Sides moved={counted.moved} narrowed={narrowed.get("move")} onNarrow={narrow} />
              )}
              <Summaries counted={counted} narrowed={narrowed} onNarrow={narrow} />
              {narrowed.size > 0 && (
                <ul className="picked" aria-label="Narrowed to">
                  {[...narrowed].map(([field, key]) => (
                    <li key={field} className="chip">
                      {said(field)}: {labelOf(counted, field, key)}
                      <button
                        type="button"
                        aria-label={`Show every ${said(field)}`}
                        onClick={() => narrow(field)}
                      >
                        ×
                      </button>
                    </li>
                  ))}
                </ul>
              )}
              <section className="panel">
                <div className="counted-rows-head">
                  <h3>
                    {counted.total.toLocaleString()} {counted.total === 1 ? "row" : "rows"}
                  </h3>
                  {!CODE.has(table ?? "") && components > 1 && !narrowed.has("component") && (
                    <button type="button" className="linkish" onClick={() => setFlat(!flat)}>
                      {flat ? "Group by component" : "Flat list"}
                    </button>
                  )}
                </div>
                {grouped ? (
                  <Groups
                    groups={groups}
                    components={components}
                    table={table}
                    shared={shared}
                    onNarrow={narrow}
                  />
                ) : (
                  <>
                    <Wide>
                      {CODE.has(table ?? "") ? (
                        <CodeRows table={table} rows={rows} offset={offset} />
                      ) : (
                        <IssueRows
                          table={table}
                          rows={rows}
                          offset={offset}
                          shared={shared}
                          label="Behind the count"
                        />
                      )}
                    </Wide>
                    <Paged
                      shown={rows.length}
                      total={counted.total}
                      offset={offset}
                      limit={PAGE}
                      onGo={go}
                      what="listed"
                    />
                  </>
                )}
              </section>
            </>
          ) : null}
        </>
      )}
    </>
  );
}
