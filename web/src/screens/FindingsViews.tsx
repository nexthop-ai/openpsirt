// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { rankedWhy, upgradeCount } from "../ui/ranked";
import { ROLLED } from "../ui/severities";
// The findings list's other ways of looking at the same rows.
//
// The list itself is one component with a great deal of state — a selection, a
// dozen filters, a page, what is picked across pages — and these are the parts
// that take rows and draw them: one row expanded in place, where a row sits,
// the by-component and by-bump views, the peek, and the pager. They read
// props and hold nothing, which is why they separate cleanly and why the
// component they hang off does not.

import { Loading } from "../ui/Loading";
import { useQuery } from "@tanstack/react-query";
import { Decide, type Recorded } from "../ui/Decide";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { own } from "../ui/own";
import { unwrap, whichOf } from "../api/queries";
import { Empty } from "../ui/Empty";
import { Failed } from "../ui/Failed";
import { Exploited, Incident, Severity } from "../ui/Severity";
import { Ecosystem } from "../ui/Ecosystem";

import { PAGE, type Row, type SortWord } from "./list";
import { useRowOpener } from "../ui/opens";
import { Wide } from "../ui/Wide";
import { cut } from "../ui/cut";
import { componentAt } from "../app/routes";
import { exportQuery, fileAt } from "../api/links";
import { Downloads } from "../ui/Downloads";
import type { PageMove } from "../ui/paging";
import { fixTaken } from "../ui/fixTaken";

// A component's place, as the two ends that differ between sibling rows —
// or, where the selection spans builds, which build the row is being read in.
//
// A chain belongs to one build's graph, so a row covering three builds is
// reached three ways and has no single way down. Naming the build is the
// honest thing to put in the column instead: it is what the row's link and
// its actions are about, and the count says it is one of several.
export function Sits({ row }: { row: Row }) {
  if (row.builds) {
    return (
      <span className="chain">
        {/* The way down is one thing and never breaks in the middle of
            itself; the note about the other builds is a second, and may
            take a line of its own where the column is narrow. */}
        <span className="ends">
          <span className="hop id">{row.branch_or_tag_name || row.branch_or_tag}</span>
          <span className="arrow">/</span>
          <span className="hop id">{row.variant_name || row.variant}</span>
        </span>
        {row.builds > 1 && <span className="hint">· one of {row.builds} builds</span>}
      </span>
    );
  }
  if (!row.owner && !row.parent) {
    return <span className="hint">nothing records what pulls this in</span>;
  }
  // With no route up to walk, the server sends what pulls this
  // in and no owner above it. Rendering it as one hop rather than as an empty
  // first hop and an arrow to nowhere: what is unknown is the way up to the
  // build, and drawing that as a blank claims something worse than not knowing.
  if (!row.owner && row.parent) {
    return (
      <span className="chain">
        <span className="hop id">{row.parent}</span>
        <span className="hint" title="The inventory does not place this under the build">
          · nothing places it under the build
        </span>
        {(row.chains ?? 0) > 1 && <span className="hint">· one of {row.chains}</span>}
      </span>
    );
  }
  const same = row.owner === row.parent;
  return (
    <span className="chain">
      <span className="ends">
        <span className="hop id">{row.owner}</span>
        {!same && (
          <>
            <span className="arrow">→</span>
            {row.middle ? (
              <>
                <span
                  className="gap"
                  title={`${row.middle} step${row.middle > 1 ? "s" : ""} collapsed — open the finding for the full chain`}
                >
                  +{row.middle}
                </span>
                <span className="arrow">→</span>
              </>
            ) : null}
            <span className="hop id">{row.parent}</span>
          </>
        )}
      </span>
      {(row.chains ?? 0) > 1 && <span className="hint">· one of {row.chains}</span>}
    </span>
  );
}

// The weight, rather than the faults. Somebody opening a list of
// several thousand rows needs to know that one package is most of it before
// they start reading.
export function ByComponent({
  at,
  query,
  offset,
  onHide,
  onOnly,
  onSort,
  onPage,
  size,
}: {
  at: { product: string; branch_or_tag?: string; variant?: string };
  query: Record<string, unknown>;
  offset: number;
  onHide: (component: string) => void;
  onOnly: (component: string) => void;
  // The order to page in. Weight by default, because where the volume is is
  // the question this view answers; "which of these is worst" is the other
  // one somebody reads it for, and refusing to answer it sends them back to a
  // list of six thousand rows to find out.
  onSort: (key: string) => void;
  // The rows a page holds, so the by-component view pages the same way.
  size: number;
  onPage: PageMove;
}) {
  const opener = useRowOpener();
  const grouped = useQuery({
    queryKey: ["findings-by-component", at, query],
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/products/{product}/findings/components", {
          params: {
            path: { product: at.product },
            query: {
              ...(query as Record<string, never>),
              ...(at.branch_or_tag ? { branch_or_tag: at.branch_or_tag } : {}),
              ...(at.variant ? { variant: at.variant } : {}),
            },
          },
        }),
      ),
  });

  if (grouped.isPending) return <Loading />;
  if (grouped.isError) {
    return (
      <Failed error={grouped.error} what="The open findings could not be read by component." />
    );
  }

  const rows = grouped.data?.items ?? [];
  const total = grouped.data?.total ?? 0;
  if (rows.length === 0) {
    return (
      <Empty
        title="Nothing matches what you are looking at."
        detail="Everything here is below the floor you set, or outside the filter."
      />
    );
  }

  // The heaviest row on the page, whatever order the page is in.
  const most = Math.max(0, ...rows.map((row) => row.issues ?? 0));
  const asked = (query as { sort?: string }).sort ?? "";
  const worstFirst = asked === "severity";
  // The order this list is in, which is not always its own default: the
  // findings list's controls carry across, and every key it offers is one
  // this view honors — read of the package rather than of one finding. Saying
  // "ordered by issue count" while the rows come back deadline-ordered is the
  // shape this whole view exists to report.
  const orderedBy: Record<"" | SortWord, string> = {
    "": "issue count",
    urgency: "how urgent the worst of each is",
    severity: "the worst rating in each",
    epss: "how likely the worst of each is to be exploited",
    age: "the oldest thing in each",
    deadline: "the soonest deadline in each",
    occurrences: "how far each reaches",
  };

  return (
    <>
      <p className="hint" style={{ margin: "0 0 8px" }}>
        Ordered by {own(orderedBy, asked) ?? asked}.{" "}
        {/* The same answer as a file, narrowed the same way. This is the
            shape a release meeting argues over, and a file spares copying the
            table out. */}
        <Downloads inline href={(format) => componentsFile(at, query, format)} />
      </p>

      <Wide>
        <table>
          <thead>
            <tr>
              <th>Component</th>
              <th>
                <button
                  type="button"
                  className="linkish"
                  aria-pressed={worstFirst}
                  title="Order by the worst thing open against each"
                  onClick={() => onSort(worstFirst ? "" : "severity")}
                >
                  Worst {worstFirst ? "▾" : ""}
                </button>
              </th>
              <th>Upgrade to</th>
              <th className="num">Issues</th>
              <th className="num">Occurrences</th>
              <th style={{ width: 170 }} />
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => {
              const name = row.component ?? "";
              const share = most > 0 ? Math.round(((row.issues ?? 0) / most) * 100) : 0;
              const to = componentAt(at.product, name, row.version, at);
              return (
                <tr
                  key={`${name} ${row.version} ${row.ecosystem ?? ""}`}
                  className="row opens"
                  onClick={opener(to)}
                >
                  <td>
                    {/* The name opens the component: the act sits on the
                        thing it acts on rather than in a column of its own. */}
                    <Link className="linkish id" title={`Open ${name}`} to={to}>
                      {name}
                    </Link>
                    {row.ecosystem && (
                      <>
                        {" "}
                        <Ecosystem type={row.ecosystem} />
                      </>
                    )}
                    {(row.exploited || row.incident) && (
                      <>
                        {" "}
                        <Incident when={row.incident} /> <Exploited when={row.exploited} />
                      </>
                    )}
                    <br />
                    <span className="id" style={{ color: "var(--faint)" }}>
                      {row.version}
                    </span>
                  </td>
                  {/* What the weight is made of. Ranking by count alone
                      answers this view's own question backwards: a package
                      with forty-four issues outranks one with three
                      criticals, and the count says nothing about which. */}
                  <td>
                    {row.worst ? <Severity word={row.worst} /> : <span className="hint">—</span>}
                    <br />
                    <span className="hint">
                      {ROLLED.filter((band) => (row.by_severity ?? {})[band]).map((band) => (
                        <span key={band} style={{ marginRight: 6 }}>
                          {band[0]?.toUpperCase()}
                          {(row.by_severity ?? {})[band]}
                        </span>
                      ))}
                    </span>
                  </td>
                  {/* Where it could go, on the package it is a bump of.
                      Listed rather than ordered: an ordering exists for some
                      ecosystems and not others, and a list ordered for some
                      packages and not the rest reads as one ordering somebody
                      can trust. So the one that closes the most is offered
                      first and "nearest" is not a question this answers. */}
                  <td>
                    {(row.upgrades ?? []).length === 0 ? (
                      <span className="hint">—</span>
                    ) : (
                      (row.upgrades ?? []).slice(0, 2).map((up, i) => (
                        <div key={`${up.package ?? ""} ${up.to}`}>
                          <span className="id">{fixTaken(up.to, up.package)}</span>{" "}
                          <span className="hint" title={rankedWhy(up.ordered ?? false)}>
                            {upgradeCount(up)}
                            {i === 0 && (row.upgrades ?? []).length > 2 && (
                              <> · {(row.upgrades ?? []).length - 2} more</>
                            )}
                          </span>
                        </div>
                      ))
                    )}
                  </td>
                  <td className="num">
                    {(row.issues ?? 0).toLocaleString()}
                    <span
                      aria-hidden
                      className="share"
                      style={{ width: `${Math.min(100, Math.max(share, 2))}%` }}
                    />
                  </td>
                  <td className="num">{(row.occurrences ?? 0).toLocaleString()}</td>
                  <td>
                    {/* The two secondary acts, narrowing among them: the
                        name is the way to the thing itself. */}
                    <button
                      type="button"
                      className="linkish onlyit"
                      title={`What is open against ${name}`}
                      onClick={() => onOnly(name)}
                    >
                      only this
                    </button>
                    <button
                      type="button"
                      className="linkish hideit"
                      title="Hide it from both views until you put it back"
                      onClick={() => onHide(name)}
                    >
                      hide
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </Wide>

      <div className="filters" style={{ margin: "10px 0 0" }}>
        <span className="hint">
          Showing {rows.length.toLocaleString()} of {total.toLocaleString()} components that carry
          anything open
        </span>
        <Pager offset={offset} total={total} onGo={onPage} size={size} />
      </div>
    </>
  );
}

// The list's filters a bump takes, by the key a chip carries, each with the
// parameter the server reads it as. The rest ask about an occurrence, a
// deadline or an assignee, none of which a bump has. A filter asked for twice
// is sent once, by its first value.
export const BUMP_FILTERS = {
  q: "q",
  floor: "severity",
  exploited: "exploited",
  component: "component",
  ecosystem: "ecosystem",
  state: "state",
} as const;

// The request this view makes of the server, apart from the view that draws it.
//
// Written once because the toggle above the list counts what switching to this
// view would show, and a count built from a second narrowing would be a
// number that disagrees with the list it opens.
export function bumpQuery(
  at: { product: string; branch_or_tag?: string; variant?: string },
  query: Record<string, unknown>,
  limit: number,
  offset: number,
): Record<string, unknown> {
  const taken: Record<string, unknown> = {};
  for (const key of Object.values(BUMP_FILTERS)) {
    const value: unknown = Array.isArray(query[key]) ? query[key][0] : query[key];
    if (value) taken[key] = value;
  }
  return {
    limit,
    offset,
    ...(at.branch_or_tag ? { branch_or_tag: at.branch_or_tag } : {}),
    ...(at.variant ? { variant: at.variant } : {}),
    ...taken,
    // The findings each upgrade closes, which is what the line above this table
    // says the order is and what somebody reads this view to decide. The
    // list's own default is worst-first, which is the findings list's
    // question asked again; the sort is not taken from the findings
    // controls, whose keys are about a finding and half of which an upgrade
    // has no answer for.
    sort: "issues",
  };
}

// One row per upstream bump, with what moving it would close.
//
// The other end of the same query a build's planned upgrades screen reads: a
// coordinator reads a build and the upgrades it is waiting on, and a triager
// reads a bump and the issues it closes. Keyed on the fold, so packages built
// from one source are one row — curl, libcurl4t64 and libcurl3t64 bump once.
//
// No action column: an act in the last column sits away from the thing it
// acts on. The package name opens the component, where planning the upgrade
// lives.
export function ByBump({
  at,
  query,
  offset,
  size,
  onPage,
  cannot,
}: {
  at: { product: string; branch_or_tag?: string; variant?: string };
  query: Record<string, unknown>;
  offset: number;
  size: number;
  onPage: PageMove;
  // Filters that are set and that this view cannot apply, by the name their
  // chip carries. Named on the screen rather than dropped: a view that
  // quietly ignored them would widen the list back out while the chips above
  // went on saying they were on.
  cannot: string[];
}) {
  const narrowed = bumpQuery(at, query, size, offset);

  const bundles = useQuery({
    queryKey: ["planned-upgrades", at, narrowed],
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/products/{product}/planned-upgrades", {
          params: {
            path: { product: at.product },
            query: narrowed as Record<string, never>,
          },
        }),
      ),
  });

  if (bundles.isPending) return <Loading />;
  if (bundles.isError) {
    return <Failed error={bundles.error} what="The open findings could not be read by upgrade." />;
  }
  const rows = bundles.data?.items ?? [];
  const total = bundles.data?.total ?? 0;
  if (rows.length === 0) {
    return (
      <Empty
        title="Nothing here has a version to move to."
        detail={"Everything matching is either already fixed or waiting on upstream."}
      />
    );
  }

  return (
    <>
      <p className="hint" style={{ margin: "0 0 8px" }}>
        {/* The same answer as a file, narrowed the same way. A bump list is
            what a release meeting works from, and taking it away meant
            copying the table out by hand. */}
        Download <Downloads inline href={(format) => bundlesFile(at, narrowed, format)} />.
      </p>
      <p className="hint" style={{ margin: "0 0 8px" }}>
        Ordered by what each upgrade would close.
        {cannot.length > 0 && (
          <>
            {" "}
            <span style={{ color: "var(--sev-medium)" }}>
              Not applied here: {cannot.join(", ")}.
            </span>
          </>
        )}
      </p>

      <Wide>
        <table>
          <thead>
            <tr>
              <th>Upgrade</th>
              <th>Moving to</th>
              <th>Packages</th>
              <th>Worst</th>
              <th className="num">Would close</th>
              <th>In</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr
                key={`${row.upstream} ${row.from} ${row.to} ${row.package ?? ""}`}
                className="row"
              >
                <td>
                  <span className="id">{row.upstream}</span> <Incident when={row.incident} />{" "}
                  <Exploited when={row.exploited} />
                  <br />
                  <span className="id" style={{ color: "var(--faint)" }}>
                    {row.from}
                  </span>
                </td>
                <td>
                  <span className="id">{fixTaken(row.to, row.package)}</span>
                </td>
                {/* The packages one bump moves, each opening its own screen —
                    which is where the upgrade is planned. A source package
                    that builds three binaries is one bump and three links. */}
                <td>
                  {(row.components ?? []).map((name) => (
                    <div key={name}>
                      <Link
                        to={componentAt(at.product, name, undefined, at)}
                        className="linkish id"
                      >
                        {name}
                      </Link>
                    </div>
                  ))}
                </td>
                <td>
                  {row.severity ? (
                    <Severity word={row.severity} />
                  ) : (
                    <span className="hint">—</span>
                  )}
                  {/* An unrated worst issue carries its score, as a finding's
                      row does. */}
                  {row.score ? (
                    <span className="hint" style={{ marginLeft: 6 }}>
                      {row.score.toFixed(1)}
                    </span>
                  ) : null}
                </td>
                <td className="num">{(row.issues ?? 0).toLocaleString()}</td>
                <td className="hint">
                  {(row.in ?? [])
                    .map((build) => `${build.branch_or_tag} \u00b7 ${build.variant}`)
                    .join(", ")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Wide>

      <div className="filters" style={{ margin: "10px 0 0" }}>
        <span className="hint">
          Showing {rows.length.toLocaleString()} of {total.toLocaleString()} upgrades that would
          close something
        </span>
        <Pager offset={offset} total={total} onGo={onPage} size={size} />
      </div>
    </>
  );
}

// Opening a row is where the decision is made, not only where it is read.
//
// The issue's own words, its occurrence, and the decision form — the same form
// the finding screen carries, in the same place a reader already is. Nothing
// about what a decision requires changes: only where it is typed. Answered from
// the finding's own screen, a page of findings is two journeys per row, with
// the list read again on each return.
export function Peek({
  at,
  vulnerability,
  component,
  version,
  ecosystem,
  namespace,
  to: link,
  onDecided,
}: {
  at: { product: string; branch_or_tag: string; variant: string };
  vulnerability: string;
  component: string;
  version: string;
  ecosystem?: string;
  namespace?: string;
  to: string;
  // The list's own act once something has been recorded here: say so where
  // the row sits and read itself again, because the row's state has moved.
  onDecided: (recorded: Recorded) => void;
}) {
  const detail = useQuery({
    queryKey: ["finding", at, vulnerability, component, version, ecosystem, namespace],
    queryFn: async () =>
      unwrap(
        await api.GET(
          "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/findings/{issue}/components/{component}",
          {
            params: {
              path: { ...at, issue: vulnerability, component },
              query: whichOf({ version, ecosystem, namespace }),
            },
          },
        ),
      ),
  });

  if (detail.isPending) return <Loading />;
  if (detail.isError) return <Failed error={detail.error} what="This could not be read." />;
  const it = detail.data;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
      {it?.description ? (
        <p style={{ margin: "8px 0 0", fontSize: "var(--step--1)", maxWidth: "78ch" }}>
          {cut(it.description, 420)}
        </p>
      ) : (
        <p className="hint" style={{ margin: 0 }}>
          The report says nothing beyond the identifier.
        </p>
      )}
      <ul className="occurrencelist">
        {(it?.occurrences ?? []).slice(0, 6).map((occurrence) => (
          <li key={occurrence.occurrence}>
            <span className="id">
              {occurrence.consumer
                ? `under ${occurrence.consumer}`
                : occurrence.chain?.[0]?.component
                  ? `under ${occurrence.chain[0].component}`
                  : "nothing records what pulls this in"}
            </span>
            {occurrence.decision_occurrence != null && <span className="note">decided</span>}
          </li>
        ))}
      </ul>
      {/* The same form the finding screen carries. What it requires and what
          it writes are unchanged — a second person still agrees to it — and
          the only difference is that the list is still on screen underneath.
          Everything the form cannot show here is one link away. */}
      <Decide
        at={{ ...at, vulnerability, component, version, ecosystem, namespace }}
        occurrences={it?.occurrences ?? []}
        undisclosed={!!it?.undisclosed}
        onDone={(recorded) => {
          void detail.refetch();
          onDecided(recorded);
        }}
      />
      <Link to={link} className="linkish">
        Open finding →
      </Link>
    </div>
  );
}

export function Pager({
  offset,
  total,
  onGo,
  size = PAGE,
}: {
  offset: number;
  total: number;
  onGo: PageMove;
  // The rows a page holds, where somebody has chosen. Fifty is 153 pages of
  // one product's findings.
  size?: number;
}) {
  if (total <= size) return null;
  const upto = Math.min(offset + size, total);
  return (
    <span style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
      <button
        type="button"
        className="chip"
        disabled={offset === 0}
        onClick={() => onGo(Math.max(0, offset - size))}
      >
        Previous
      </button>
      <button
        type="button"
        className="chip"
        disabled={upto >= total}
        onClick={() => onGo(offset + size)}
      >
        Next
      </button>
    </span>
  );
}
// The address the planned upgrades view comes from as a file.
//
// The same filters the table was read with, so the file and the table cannot
// disagree about what was asked for — and a link somebody follows rather than
// a request this page makes.
function bundlesFile(
  at: { product: string },
  query: Record<string, unknown>,
  format: "csv" | "json",
): string {
  return fileAt("/v1/products/{product}/planned-upgrades.{format}", format, {
    path: { product: at.product },
    query: exportQuery(query),
  });
}

// The address the by-component view comes from as a file.
//
// Built here rather than by the generated client because it is a link
// somebody follows, not a request this page makes: the browser fetches it with
// the session it already has. The filters are the ones on screen, so the file
// and the table cannot disagree about what was asked for.
function componentsFile(
  at: { product: string; branch_or_tag?: string; variant?: string },
  query: Record<string, unknown>,
  format: "csv" | "json",
): string {
  return fileAt("/v1/products/{product}/findings/components.{format}", format, {
    path: { product: at.product },
    query: exportQuery({
      ...query,
      ...(at.branch_or_tag ? { branch_or_tag: at.branch_or_tag } : {}),
      ...(at.variant ? { variant: at.variant } : {}),
    }),
  });
}
