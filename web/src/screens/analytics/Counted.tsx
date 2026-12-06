// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { type CountedAsked, type CountedRow, countedFile, countedOf } from "../../api/chartQuery";
import {
  type Build,
  codeFindingAt,
  decisionAt,
  findingOf,
  inventoryChangesAt,
  runAt,
} from "../../app/routes";
import { Downloads } from "../../ui/Downloads";
import { Empty } from "../../ui/Empty";
import { Failed } from "../../ui/Failed";
import { Loading } from "../../ui/Loading";
import { Paged } from "../../ui/Paged";
import { usePageMove } from "../../ui/paging";
import { Severity } from "../../ui/Severity";
import { Wide } from "../../ui/Wide";
import { TIERS } from "../codeTrend";

// The list behind one count of a chart: what moved, what was on the backlog,
// or what is open, as the chart counted it.

const PAGE = 50;

// The count a link names, read from its address.
function askedOf(params: URLSearchParams): CountedAsked {
  return {
    text: params.get("text") ?? "",
    count: params.get("count") ?? undefined,
    from: params.get("from") ?? undefined,
    through: params.get("through") ?? undefined,
    value: params.getAll("value"),
  };
}

// A value as the screen says it: an underscore a space.
function said(value: string | undefined): string {
  return (value ?? "").replaceAll("_", " ");
}

// What the count covers, in a line: its period or range and its values.
function covers(asked: CountedAsked): string {
  const period = asked.through ? `${asked.from} to ${asked.through}` : asked.from;
  // The field is said; the value is the name as stored, underscores kept.
  const values = (asked.value ?? []).map((each) => {
    const [field = "", ...rest] = each.split(":");
    return `${said(field)}: ${rest.join(":")}`;
  });
  return [period, ...values].filter(Boolean).join(" · ");
}

// The build a row's finding is in.
function buildOf(row: CountedRow): Build | undefined {
  return row.product && row.branch_or_tag && row.variant
    ? { product: row.product, branch_or_tag: row.branch_or_tag, variant: row.variant }
    : undefined;
}

// The run a row opened or closed with, and the upload it read: a link to what
// the upload changed, "Rescan" where an earlier run read it, or the run alone
// where the run is older than the record of what runs read.
function Moved({ row, closed }: { row: CountedRow; closed: boolean }) {
  const build = buildOf(row);
  const run = closed ? row.closed_run : row.opened_run;
  if (!build || run === undefined) return <>—</>;
  const upload = closed ? row.closed_upload : row.opened_upload;
  const rescan = closed ? row.closed_rescan : row.opened_rescan;
  const unknown = upload === undefined && !rescan;
  return (
    <>
      <Link
        to={runAt(build, run)}
        title={unknown ? "Ran before runs recorded their upload, or its upload failed" : undefined}
      >
        Run {run}
      </Link>
      {upload !== undefined ? (
        <>
          {" · "}
          <Link to={inventoryChangesAt(build, upload)} title="What this upload changed">
            Upload {upload}
          </Link>
        </>
      ) : rescan ? (
        <span title="Read an upload an earlier run already read"> · Rescan</span>
      ) : null}
    </>
  );
}

// Why a row left, or what answered it: the closure reason and the decision.
function Why({ row }: { row: CountedRow }) {
  return (
    <>
      {said(row.closed_because)}
      {row.decision && (
        <>
          {row.closed_because ? " · " : ""}
          <Link to={decisionAt(row.decision.id)}>{said(row.decision.outcome)}</Link>
        </>
      )}
    </>
  );
}

// The issue at a component a row names, opening its finding where it has one.
function Issue({ row }: { row: CountedRow }) {
  if (row.finding === undefined || !buildOf(row)) return <>{row.issue}</>;
  return (
    <Link
      to={findingOf({
        ...row,
        vulnerability: row.issue,
        component: row.component,
        version: row.version,
      })}
    >
      {row.issue}
    </Link>
  );
}

function Where({ row }: { row: CountedRow }) {
  return <>{buildOf(row) ? `${row.product} · ${row.branch_or_tag} · ${row.variant}` : "—"}</>;
}

// The tables of code findings, whose rows are code findings rather than
// issues at components.
const CODE = new Set(["code_findings", "code_moves", "code_releases"]);

// The rule a code finding row names, opening its evidence on the build.
function Rule({ row }: { row: CountedRow }) {
  const build = buildOf(row);
  if (!build || !row.occurrence) return <>{row.issue}</>;
  return <Link to={codeFindingAt(build, row.occurrence)}>{row.issue}</Link>;
}

// The code findings behind a count of a code finding table.
function CodeRows({ table, rows, offset }: { table?: string; rows: CountedRow[]; offset: number }) {
  const releases = table === "code_releases";
  return (
    <table className="counted" aria-label="Behind the count">
      <thead>
        <tr>
          {!releases && <th>{table === "code_moves" ? "Day" : "As of"}</th>}
          {table === "code_moves" && <th>Move</th>}
          {releases && <th>Release</th>}
          <th>Rule</th>
          <th>Where</th>
          <th>Component</th>
          <th>Tier</th>
          {!releases && <th>Series</th>}
          {releases && <th>Stands</th>}
          <th>Product · branch or tag · variant</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((row, i) => (
          <tr key={`${offset + i}`}>
            {!releases && <td className="whole">{row.day}</td>}
            {table === "code_moves" && <td>{said(row.move)}</td>}
            {releases && <td className="whole">{row.release}</td>}
            <td className="whole">
              <Rule row={row} />
            </td>
            <td>
              {row.path ?? "—"}
              {row.line !== undefined ? `:${row.line}` : ""}
            </td>
            <td>
              {row.component}
              {row.version ? ` ${row.version}` : ""}
            </td>
            <td>{TIERS[row.tier ?? ""] ?? row.tier}</td>
            {!releases && <td>{row.series}</td>}
            {releases && <td>{(row.states ?? []).map(said).join(", ")}</td>}
            <td>
              <Where row={row} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Counted() {
  const [params, setParams] = useSearchParams();
  const asked = askedOf(params);
  const offset = Math.max(0, Number(params.get("offset")) || 0);
  const { go, top } = usePageMove(offset, (to) => {
    const next = new URLSearchParams(params);
    if (to > 0) next.set("offset", String(to));
    else next.delete("offset");
    setParams(next);
  });
  const read = useQuery({
    queryKey: ["query", "counted", asked, offset],
    queryFn: () => countedOf(asked, PAGE, offset),
    enabled: asked.text !== "",
    retry: false,
  });
  const counted = read.data;
  const rows = counted?.rows ?? [];
  const table = counted?.table;

  return (
    <>
      <div className="screen-head" ref={top}>
        <h2>Behind the count</h2>
        {asked.text !== "" && (
          <span className="noprint" style={{ marginLeft: "auto" }}>
            <Downloads href={(format) => countedFile(asked, format)} />
          </span>
        )}
      </div>
      <p className="hint">
        <code>{asked.text}</code>
        {covers(asked) && <> · {covers(asked)}</>}
      </p>
      {asked.text === "" ? (
        <Empty title="No count named." detail="Click a chart's bar, point or band." />
      ) : read.isPending ? (
        <Loading />
      ) : read.isError ? (
        <Failed error={read.error} what="The count could not be opened." />
      ) : rows.length === 0 && offset === 0 ? (
        <Empty title="Nothing counted." detail="The chart counts nothing here you can read." />
      ) : (
        <section className="panel">
          <div className="kpis">
            <div className="kpi">
              <span className="l">
                {table === "moves" || table === "code_moves" ? "Moves" : "Counted"}
              </span>
              <span className="n">{(counted?.count ?? 0).toLocaleString()}</span>
            </div>
          </div>
          <Wide>
            {CODE.has(table ?? "") ? (
              <CodeRows table={table} rows={rows} offset={offset} />
            ) : (
              <table className="counted" aria-label="Behind the count">
                <thead>
                  <tr>
                    {table !== "open_findings" && <th>{table === "moves" ? "Day" : "As of"}</th>}
                    {table === "moves" && <th>Move</th>}
                    <th>Issue</th>
                    <th>Component</th>
                    <th>Severity</th>
                    <th>Product · branch or tag · variant</th>
                    {table === "backlog" && <th>Fix released</th>}
                    {table === "backlog" && <th>Dismissed</th>}
                    {table === "open_findings" && <th className="num">Findings</th>}
                    <th>Opened by</th>
                    {table === "moves" && <th>Closed by</th>}
                    {table === "moves" && <th>Why</th>}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row, i) => (
                    <tr key={`${offset + i}`}>
                      {table !== "open_findings" && <td className="whole">{row.day}</td>}
                      {table === "moves" && <td>{said(row.move)}</td>}
                      <td className="whole">
                        <Issue row={row} />
                      </td>
                      <td title={row.purl}>
                        {row.component}
                        {row.version ? ` ${row.version}` : ""}
                      </td>
                      <td>
                        <Severity word={row.severity} />
                      </td>
                      <td>
                        <Where row={row} />
                      </td>
                      {table === "backlog" && <td>{row.fix_released ? "Yes" : "No"}</td>}
                      {table === "backlog" && <td>{row.dismissed ? "Yes" : "No"}</td>}
                      {table === "open_findings" && (
                        <td className="num">{(row.occurrences ?? 0).toLocaleString()}</td>
                      )}
                      <td>
                        <Moved row={row} closed={false} />
                      </td>
                      {table === "moves" && (
                        <td>
                          <Moved row={row} closed />
                        </td>
                      )}
                      {table === "moves" && (
                        <td>
                          <Why row={row} />
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Wide>
          <Paged
            shown={rows.length}
            total={counted?.total}
            offset={offset}
            limit={PAGE}
            onGo={go}
            what="listed"
          />
        </section>
      )}
    </>
  );
}
