// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { Link } from "react-router-dom";
import type {
  Counted,
  CountedGroup,
  CountedMoved,
  CountedRow,
  CountedSummary,
} from "../../api/chartQuery";
import {
  type Build,
  codeFindingAt,
  decisionAt,
  findingOf,
  inventoryChangesAt,
  runAt,
} from "../../app/routes";
import { Severity } from "../../ui/Severity";
import { Wide } from "../../ui/Wide";
import { TIERS } from "../codeTrend";
import { OUT, said } from "./countedWords";

// The parts of the list behind a count: what moved, how the rows spread, and
// the rows.

// Narrows a list to a summary's key, or with no key widens it again.
export type Narrowing = (field: string, key?: string) => void;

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
export const CODE = new Set(["code_findings", "code_moves", "code_releases"]);

// The rule a code finding row names, opening its evidence on the build.
function Rule({ row }: { row: CountedRow }) {
  const build = buildOf(row);
  if (!build || !row.occurrence) return <>{row.issue}</>;
  return <Link to={codeFindingAt(build, row.occurrence)}>{row.issue}</Link>;
}

// The code findings behind a count of a code finding table.
export function CodeRows({
  table,
  rows,
  offset,
}: {
  table?: string;
  rows: CountedRow[];
  offset: number;
}) {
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

// The fields whose value every row of a list shares, by the summaries: a
// column of one value is said once above the rows instead.
export function sharedOf(counted: Counted | undefined): Map<string, string> {
  const out = new Map<string, string>();
  for (const summary of counted?.summaries ?? []) {
    const only = summary.entries?.[0];
    if (summary.values === 1 && only) out.set(summary.field, only.label);
  }
  return out;
}

// The issues at components behind a count of moves or a backlog, with a
// column for each field whose value differs between rows. Inside a
// component's group, the component is the group's heading, so a row says
// its version alone.
export function IssueRows({
  table,
  rows,
  offset,
  shared,
  label,
  inGroup = false,
}: {
  table?: string;
  rows: CountedRow[];
  offset: number;
  shared: Map<string, string>;
  label: string;
  inGroup?: boolean;
}) {
  const moves = table === "moves" || rows.some((row) => row.move);
  const left = rows.some((row) => OUT.has(row.move ?? ""));
  const shown = (field: string) => !shared.has(field);
  const open = table === "open_findings";
  return (
    <table className="counted" aria-label={label}>
      <thead>
        <tr>
          {!open && shown("day") && <th>{table === "moves" ? "Day" : "As of"}</th>}
          {moves && shown("move") && <th>Move</th>}
          <th>Issue</th>
          <th>{inGroup ? "Version" : "Component"}</th>
          {shown("severity") && <th>Severity</th>}
          {shown("build") && <th>Product · branch or tag · variant</th>}
          {table === "backlog" && !moves && <th>Fix released</th>}
          {table === "backlog" && !moves && <th>Dismissed</th>}
          {open && <th className="num">Findings</th>}
          {shown("run") && <th>Upload</th>}
          {left && <th>Why</th>}
        </tr>
      </thead>
      <tbody>
        {rows.map((row, i) => (
          <tr key={`${offset + i}`}>
            {!open && shown("day") && <td className="whole">{row.day}</td>}
            {moves && shown("move") && <td>{said(row.move)}</td>}
            <td className="whole">
              <Issue row={row} />
            </td>
            <td title={row.purl}>
              {inGroup ? (row.version ?? "—") : row.component}
              {!inGroup && row.version ? ` ${row.version}` : ""}
            </td>
            {shown("severity") && (
              <td>
                <Severity word={row.severity} />
              </td>
            )}
            {shown("build") && (
              <td>
                <Where row={row} />
              </td>
            )}
            {table === "backlog" && !moves && <td>{row.fix_released ? "Yes" : "No"}</td>}
            {table === "backlog" && !moves && <td>{row.dismissed ? "Yes" : "No"}</td>}
            {open && <td className="num">{(row.occurrences ?? 0).toLocaleString()}</td>}
            {shown("run") && (
              <td>
                <Moved row={row} closed={OUT.has(row.move ?? "")} />
              </td>
            )}
            {left && <td>{OUT.has(row.move ?? "") ? <Why row={row} /> : null}</td>}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// One side of a change: the moves taking issues off the line, or putting them
// on, each a count narrowing the list to it.
function Side({
  title,
  moved,
  narrowed,
  onNarrow,
}: {
  title: string;
  moved: CountedMoved[];
  narrowed?: string;
  onNarrow: Narrowing;
}) {
  const total = moved.reduce((sum, m) => sum + m.count, 0);
  return (
    <div className="summary side">
      <h3>
        {title} <span className="n">{total.toLocaleString()}</span>
      </h3>
      {moved.length === 0 ? (
        <p className="reading">None.</p>
      ) : (
        <ul>
          {moved.map((m) => (
            <li key={m.move}>
              <button
                type="button"
                aria-pressed={narrowed === m.move}
                title={m.mark ? "Marked on the chart rather than counted as work" : undefined}
                onClick={() => onNarrow("move", narrowed === m.move ? undefined : m.move)}
              >
                <span className="l">
                  {said(m.move)}
                  {m.mark && <small> · mark</small>}
                </span>
                <span className="n">{m.count.toLocaleString()}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// What a change moved, both ways: what left the line and what joined it.
export function Sides({
  moved,
  narrowed,
  onNarrow,
}: {
  moved: CountedMoved[];
  narrowed?: string;
  onNarrow: Narrowing;
}) {
  return (
    <div className="summaries">
      <Side
        title="Left"
        moved={moved.filter((m) => m.out)}
        narrowed={narrowed}
        onNarrow={onNarrow}
      />
      <Side
        title="Joined"
        moved={moved.filter((m) => !m.out)}
        narrowed={narrowed}
        onNarrow={onNarrow}
      />
    </div>
  );
}

// The summaries' titles, in the order they are drawn.
const SUMMARY_TITLES: [string, string][] = [
  ["component", "By component"],
  ["build", "By build"],
  ["run", "By upload or rescan"],
  ["severity", "By severity"],
  ["day", "By day"],
  ["move", "By move"],
];

// The entries a summary shows before it is opened out.
const FIRST_ENTRIES = 6;

// How a list's rows spread over one field, most first, each value a bar
// narrowing the list to it.
function Summary({
  summary,
  title,
  narrowed,
  onNarrow,
}: {
  summary: CountedSummary;
  title: string;
  narrowed?: string;
  onNarrow: Narrowing;
}) {
  const [all, setAll] = useState(false);
  const entries = summary.entries ?? [];
  const most = Math.max(1, ...entries.map((e) => e.rows));
  const shown = all ? entries : entries.slice(0, FIRST_ENTRIES);
  return (
    <div className="summary">
      <h3>
        {title} <small>{summary.values.toLocaleString()}</small>
      </h3>
      <ul>
        {shown.map((e) => (
          <li key={e.key}>
            <button
              type="button"
              aria-pressed={narrowed === e.key}
              title={narrowed === e.key ? "Show every row" : `Only ${e.label}`}
              onClick={() => onNarrow(summary.field, narrowed === e.key ? undefined : e.key)}
            >
              <span className="l">
                {summary.field === "severity" ? <Severity word={e.key} /> : said(e.label)}
              </span>
              <span className="n">{e.rows.toLocaleString()}</span>
              <span className="share" style={{ width: `${(100 * e.rows) / most}%` }} />
            </button>
          </li>
        ))}
      </ul>
      {entries.length > FIRST_ENTRIES && (
        <button type="button" className="linkish" onClick={() => setAll(!all)}>
          {all ? "Fewer" : `${(entries.length - FIRST_ENTRIES).toLocaleString()} more`}
        </button>
      )}
      {all && summary.values > entries.length && (
        <p className="hint">
          {summary.values - entries.length === 1
            ? "1 smaller one not listed."
            : `${(summary.values - entries.length).toLocaleString()} smaller ones not listed.`}
        </p>
      )}
    </div>
  );
}

// How a list's rows spread, over every field holding more than one value.
// A change's moves are its sides, so a change draws no summary by move.
export function Summaries({
  counted,
  narrowed,
  onNarrow,
}: {
  counted: Counted;
  narrowed: Map<string, string>;
  onNarrow: Narrowing;
}) {
  const by = new Map((counted.summaries ?? []).map((s) => [s.field, s]));
  const drawn = SUMMARY_TITLES.flatMap(([field, title]) => {
    const summary = by.get(field);
    if (!summary || (summary.values < 2 && !narrowed.has(field))) return [];
    if (field === "move" && counted.moved) return [];
    return [{ summary, title }];
  });
  if (drawn.length === 0) return null;
  return (
    <div className="summaries">
      {drawn.map(({ summary, title }) => (
        <Summary
          key={summary.field}
          summary={summary}
          title={title}
          narrowed={narrowed.get(summary.field)}
          onNarrow={onNarrow}
        />
      ))}
    </div>
  );
}

// The rows grouped by component, the largest first and open, each with its
// first rows and a way to the rest.
export function Groups({
  groups,
  components,
  table,
  shared,
  onNarrow,
}: {
  groups: CountedGroup[];
  components: number;
  table?: string;
  shared: Map<string, string>;
  onNarrow: Narrowing;
}) {
  return (
    <>
      {groups.map((group, i) => (
        <details key={group.key} className="counted-group" open={i < 3}>
          <summary>
            <span className="l">{group.label}</span>
            <span className="n">{group.rows.toLocaleString()}</span>
          </summary>
          <Wide>
            <IssueRows
              table={table}
              rows={group.first ?? []}
              offset={0}
              shared={shared}
              label={group.label}
              inGroup
            />
          </Wide>
          {group.rows > (group.first ?? []).length && (
            <button
              type="button"
              className="linkish"
              onClick={() => onNarrow("component", group.key)}
            >
              All {group.rows.toLocaleString()} in {group.label}
            </button>
          )}
        </details>
      ))}
      {components > groups.length && (
        <p className="hint">
          {components - groups.length === 1
            ? "1 smaller component is in the flat list."
            : `${(components - groups.length).toLocaleString()} smaller components are in the flat list.`}
        </p>
      )}
    </>
  );
}
