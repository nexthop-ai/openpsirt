// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { Loading } from "../ui/Loading";
import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { own } from "../ui/own";
import { api } from "../api/client";
import type { Body } from "../api/client";
import { unwrap } from "../api/queries";
import { Empty } from "../ui/Empty";
import { Failed } from "../ui/Failed";
import { Unread } from "../ui/Reading";
import { Outcome } from "../ui/Outcome";
import { drawn, said } from "../ui/states";
import { Severity } from "../ui/Severity";
import { RELEASES_DRAWN, acrossChart } from "../ui/chart/builtins";
import { runQuery } from "../api/chartQuery";
import { releasesOf, releasesQuery } from "../ui/trendSteps";
import { Charted } from "../ui/chart/Chart";
import { OpenInBuilder } from "../ui/OpenInBuilder";
import { PickPair, useBuildPair } from "../ui/PickBuild";
import { inventoryComparisonAt, runAt, type Build } from "../app/routes";
import { fileAt } from "../api/links";
import { useWho } from "../app/session";
import { counted, heldLine, holding } from "../app/families";
import { HeldLine } from "../ui/HeldLine";
import { Downloads } from "../ui/Downloads";

// The rows of each column shown before it says how many more there are.
const SHOWN = 8;

// The changes between two builds of one product.
//
// Between any two, not only adjacent ones: what a release note has to answer
// is usually about the last release a customer has, which is rarely the
// previous one.
export function Compare() {
  const { product = "" } = useParams();
  const builds = useBuildPair(product);
  const { from, fromVariant, to, toVariant, ready, pair, set } = builds;
  // Every column, the chart and the notes are dependency findings, asked and
  // drawn only where the reader reads them in this product. The builds stay
  // pickable, because comparing their components is inventory.
  const dependencies = holding(useWho().data, "dependency", product);
  const figures = counted(dependencies);
  // A reader of undisclosed work alone here is asked for it without a chip,
  // since the disclosed findings the default asks for are ones they do not
  // read.
  const undisclosedOnly = dependencies.held === "partial" && dependencies.disclosed.length === 0;
  const undisclosed = undisclosedOnly || builds.params.get("undisclosed") === "yes";

  // The question, built once: the columns, the prose and the files are asked
  // it alike, so a comparison somebody exports or reads as notes is the one in
  // front of them rather than one assembled again from parts.
  const query = { ...pair, ...(undisclosed ? { include_undisclosed: true } : {}) };
  const asked = new URLSearchParams(
    Object.entries(query).map(([key, value]) => [key, String(value)]),
  ).toString();
  // The same comparison as prose, fetched rather than assembled here: what an
  // API caller gets and what this shows have to be the same words, and two
  // implementations of "how a release note reads" is one that drifts.
  //
  // Asked for rather than always shown: most visits are somebody reading the
  // columns, and a wall of markdown above them would be answering a question
  // nobody asked yet. So the query is disabled until the button is pressed.
  //
  // A query rather than a bare fetch, because the prose says "nothing changed
  // between those two" and a failed read that answered the empty string would
  // say it about a comparison nobody was told failed.
  const [wanted, setWanted] = useState(false);
  const [copied, setCopied] = useState<"" | "done" | "refused">("");
  const notes = useQuery({
    queryKey: ["release-notes", product, from, fromVariant, to, toVariant, undisclosed],
    enabled: figures && wanted && ready,
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/products/{product}/comparison/notes", {
          params: {
            path: { product },
            query,
          },
          parseAs: "text",
        }),
      ) as unknown as string,
  });

  const comparison = useQuery({
    queryKey: ["comparison", product, from, fromVariant, to, toVariant, undisclosed],
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/products/{product}/comparison", {
          params: {
            path: { product },
            query,
          },
        }),
      ),
    enabled: figures && ready,
  });

  // The latest releases with something open, by tag, as Home reads them: the
  // chart names them, so it answers whole however many tags the product has.
  const where = [{ field: "product", values: [product] }];
  const releases = useQuery({
    queryKey: ["query", "compare-releases", product],
    enabled: figures,
    queryFn: async () => releasesOf(await runQuery(releasesQuery(where)), RELEASES_DRAWN),
  });
  const tags = (releases.data ?? []).map((release) => release.branch_or_tag);
  const across = acrossChart(where, tags);

  return (
    <>
      <div className="screen-head">
        <h2>Release comparison</h2>
        <p>
          {product} — what was fixed, what closed without being fixed, what was introduced, and what
          is unchanged between any two builds
        </p>
      </div>

      {figures && <HeldLine at={dependencies} />}
      <Unread of={releases} what="The releases could not be read." />
      {figures && tags.length > 0 && (
        <div className="panel">
          <header>
            <h3>Open findings by release</h3>
            <span style={{ marginLeft: "auto" }}>
              <OpenInBuilder definition={across} />
            </span>
          </header>
          <Charted definition={across} what="The releases could not be read." />
          <p className="hint">
            Every open finding on the {RELEASES_DRAWN} latest releases with something open, before
            any minimum severity.
          </p>
        </div>
      )}

      <div className="card">
        <header
          style={{
            display: "flex",
            alignItems: "center",
            gap: 10,
            flexWrap: "wrap",
            marginBottom: 12,
          }}
        >
          <h3 style={{ margin: 0 }}>Compare</h3>
          <PickPair builds={builds} />
          <span style={{ marginLeft: "auto", display: "flex", gap: 8, alignItems: "center" }}>
            {/* The same two builds, compared by what they contain rather
                than by what is open against them. */}
            {ready && (
              <Link className="btn quiet" to={inventoryComparisonAt(product, pair)}>
                Compare components
              </Link>
            )}
            {figures && !undisclosedOnly && (
              <button
                type="button"
                className="chip"
                aria-pressed={undisclosed}
                onClick={() => set("undisclosed", undisclosed ? "" : "yes")}
              >
                Include undisclosed
              </button>
            )}
          </span>
        </header>

        {/* Its destination is usually a public document, so including
            something embargoed should be a deliberate act rather than a paste
            nobody checked. */}
        {figures && !undisclosedOnly && (
          <p className="reading" style={{ marginBottom: 12 }}>
            Public findings only, unless you say otherwise.
          </p>
        )}

        {!figures ? (
          <Empty title="Nothing to list." detail={heldLine(dependencies)} />
        ) : !ready ? (
          <Empty title="Pick two builds." detail="Any two compare, not only adjacent ones." />
        ) : comparison.isPending ? (
          <Loading />
        ) : comparison.isError ? (
          <Failed error={comparison.error} what="Those two could not be compared." />
        ) : (
          <>
            <Columns
              fixed={comparison.data?.fixed ?? []}
              closed={comparison.data?.closed_not_fixed ?? []}
              newly={comparison.data?.newly_present ?? []}
              still={comparison.data?.still_present ?? []}
              runsIn={{ product, branch_or_tag: to, variant: toVariant }}
            />

            {/* The same comparison in the form it is actually wanted in.
                Asked for rather than always shown: most visits are
                somebody reading the columns, and a wall of markdown above them
                would be answering a question nobody asked yet. */}
            <div className="actions" style={{ marginTop: 14 }}>
              <button
                type="button"
                className="btn"
                disabled={notes.isFetching}
                onClick={() => {
                  setCopied("");
                  if (wanted) void notes.refetch();
                  else setWanted(true);
                }}
              >
                {wanted ? "Write them again" : "Write release notes"}
              </button>
              {/* One file rather than three, with a column saying which of the
                  three parts a row belongs to: it is one comparison, and
                  three of anything that has to be kept together is three
                  chances to send somebody two of them. */}
              <Downloads
                href={(format) =>
                  fileAt("/v1/products/{product}/comparison.{format}", format, {
                    path: { product },
                    query: asked,
                  })
                }
              />
              {/* Offered only where the browser has a clipboard to write to,
                  which it keeps from a page served without TLS. "Copied" is
                  said once the write is done, and a refusal says so. */}
              {notes.data !== undefined && navigator.clipboard && (
                <button
                  type="button"
                  className="btn quiet"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(notes.data ?? "");
                      setCopied("done");
                    } catch {
                      setCopied("refused");
                    }
                  }}
                >
                  {copied === "done"
                    ? "Copied"
                    : copied === "refused"
                      ? "Copy refused — select the text below"
                      : "Copy"}
                </button>
              )}
            </div>
            {wanted && notes.isPending && <Loading />}
            {notes.isError && (
              <Failed error={notes.error} what="The release notes could not be written." />
            )}
            {notes.data !== undefined && <pre className="notes">{notes.data}</pre>}
          </>
        )}
      </div>
    </>
  );
}

// The server's own shape rather than a copy of it, so a field the server
// grows arrives here instead of being silently absent.
type Changed = Body<"ChangedBody">;

// Marks read as sentences rather than as field values, because a reader of a
// release note is being told what happened rather than shown a column.
const WENT: Record<NonNullable<Changed["because"]>, string> = {
  upgraded: "Upgraded",
  revised: "Revised",
  patched: "Patched",
  removed: "Removed",
  superseded: "Superseded",
  unexplained: "Unexplained",
  unaffected: "Not affected",
  disclaimed: "Not affected, per supplier",
  invalid: "Taken back",
  fixed: "Fixed",
};

function Columns({
  fixed,
  closed,
  newly,
  still,
  runsIn,
}: {
  fixed: Changed[];
  closed: Changed[];
  newly: Changed[];
  still: Changed[];
  runsIn: Build;
}) {
  return (
    <div className="cmp">
      {/* Two columns, because they are two different things and the count of
          the first is what a release coordinator quotes. The server decides
          which row goes where, through the one function the release note and
          the remediation rate also read, so a scanner fault never lands under
          "Fixed" by a rule of this screen's own. */}
      <Column
        kind="was-fixed"
        title="Fixed"
        rows={fixed}
        note="Upgraded, revised, patched, removed, or a recorded flaw declared fixed."
      />
      <Column
        kind="not-fixed"
        title="Closed, not fixed"
        rows={closed}
        runsIn={runsIn}
        note="Superseded means the version moved and took the issue with it. Unexplained means the component is unchanged and the scanner stopped reporting it, which is a fault to look into."
      />
      <Column kind="newly" title="Introduced" rows={newly} />
      {/* What is shipping anyway, and why. The list of what is still there
          is what a release is signed off against, and without what stands
          about each row an approved not-applicable and something nobody has
          looked at read identically — which are opposite answers to the
          question being asked. */}
      <Column
        kind="still"
        title="Unchanged"
        rows={still}
        signOff
        note="A version it arrived from means the upgrade did not reach the fix. What stands about each is beside it: shipping with a known issue is a decision somebody made."
      />
    </div>
  );
}

function Column({
  kind,
  title,
  rows,
  note,
  runsIn,
  signOff,
}: {
  kind: string;
  title: string;
  rows: Changed[];
  note?: string;
  runsIn?: Build;
  // signOff draws what stands about each row, and offers the one narrowing a
  // release coordinator actually works from: what nobody has decided.
  signOff?: boolean;
}) {
  const [all, setAll] = useState(false);
  const [blockers, setBlockers] = useState(false);
  const kept = blockers ? rows.filter((row) => row.state !== "agreed") : rows;
  const shown = all ? kept : kept.slice(0, SHOWN);

  return (
    <div className={`col ${kind}`}>
      <header>
        <h4>{title}</h4>
        <span className="n">{kept.length.toLocaleString()}</span>
      </header>
      {signOff && rows.length > 0 && (
        <label className="hint">
          <input
            type="checkbox"
            checked={blockers}
            onChange={(e) => {
              setBlockers(e.target.checked);
              setAll(false);
            }}
          />{" "}
          Only what nobody has agreed to
        </label>
      )}
      {kept.length === 0 ? (
        <p className="hint" style={{ margin: 0 }}>
          {blockers ? "Everything here has been agreed to." : "Nothing."}
        </p>
      ) : (
        <ul>
          {shown.map((row) => (
            <li key={`${row.vulnerability} ${row.component}`}>
              <span className="top">
                <span className="id">{row.vulnerability}</span>
                {row.severity && <Severity word={row.severity} />}
              </span>
              <span className="why">
                {row.because && (
                  <span className={row.because === "patched" ? "because patched" : "because"}>
                    {own(WENT, row.because) ?? row.because}
                  </span>
                )}
                <span className="id">{row.component}</span>
                {row.arrived_from && (
                  <>
                    {" — upgraded from "}
                    <span className="id">{row.arrived_from}</span>
                    {", and the issue came with it"}
                  </>
                )}
                {/* The run that stopped reporting it. Being told a closure is
                    unexplained and given nowhere to look leaves the reader
                    with the fault and no way to start on it. */}
                {runsIn && row.because === "unexplained" && row.closed_by_run && (
                  <>
                    {" — "}
                    <Link to={runAt(runsIn, row.closed_by_run)}>
                      the known vulnerability scan that stopped
                    </Link>
                  </>
                )}
              </span>
              {/* What stands about it: the outcome where every occurrence of it
                  was answered the same way, the state otherwise, and the
                  date it is due. The row nobody has said anything about is
                  the one a coordinator is looking for. */}
              {signOff && (
                <span className="why">
                  {row.outcome ? (
                    <Outcome outcome={row.outcome} />
                  ) : (
                    <span className={`state ${drawn(row.state)}`}>{said(row.state)}</span>
                  )}
                  {row.justification && <span className="hint"> {row.justification}</span>}
                  {row.due && <span className="hint"> · due {row.due}</span>}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
      {kept.length > SHOWN && (
        <p className="more">
          <button type="button" className="linkish" onClick={() => setAll(!all)}>
            {all ? "Show fewer" : `Show all ${kept.length.toLocaleString()}`}
          </button>
        </p>
      )}
      {note && (
        <p className="reading" style={{ marginTop: 8 }}>
          {note}
        </p>
      )}
    </div>
  );
}
