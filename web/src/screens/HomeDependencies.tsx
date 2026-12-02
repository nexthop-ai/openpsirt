// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { runQuery, type Answer } from "../api/chartQuery";
import { OpenInBuilder } from "../ui/OpenInBuilder";
import { useBranchesAndTagsResolving } from "../api/catalog";
import { unwrap } from "../api/queries";
import { counted, type Holding } from "../app/families";
import { comparisonAt } from "../app/routes";
import { findingsPath, scopeQuery, useScope, type Scoped } from "../app/scope";
import {
  Mix,
  Pace,
  Releases,
  Ring,
  AxisSwitch,
  StepSwitch,
  type StepUnits,
  stepReady,
  useStepUnits,
  type TrendAxis,
  type TrendStep,
  stepLast,
  stepSaid,
  stepUnit,
} from "../ui/Charts";
import { Count, known } from "../ui/Count";
import { Failed } from "../ui/Failed";
import { HeldLine } from "../ui/HeldLine";
import { Loading } from "../ui/Loading";
import { Reading } from "../ui/Reading";
import { Severity } from "../ui/Severity";
import { BANDS } from "../ui/severities";
import { mixReading, paceReading, settled } from "../ui/trend";
import {
  openNowQuery,
  releasesOf,
  releasesQuery,
  stepsOf,
  trendQueries,
  whereOf,
} from "../ui/trendSteps";
import { Wide } from "../ui/Wide";
import { SOON_DAYS } from "./FindingsFilters";

// Home's Dependencies figures: the estate's open, known exploited, overdue and
// due soon, the trends and release readiness, all counting dependency findings
// at the picked scope. Drawn only where the reader counts them there; elsewhere
// the family's one line stands in their place.

// The most of the deadline list the tiles read. The response carries the
// whole-answer count beside it, so the figures say when they are a floor
// rather than leaving a page to pass for the answer.
const OVERDUE_LIMIT = 200;

// The most releases release over release draws.
const RELEASES_DRAWN = 12;

// The weeks the trend by build date reads: a period each week reads every
// build, so the cost of a longer window grows with the history.
const BUILT_WEEKS = 12;

// An answer holding no moves, for a read of what is open alone.
const noMoves: Answer = { columns: [], rows: [], notes: {} } as unknown as Answer;

// The findings list, narrowed to what a deadline tile counts: undecided, and
// running out inside the window. Built here so the figure and the screen it
// opens ask the same question.
function runningOut(at: Parameters<typeof findingsPath>[0], within: string): string {
  return findingsPath(at, true, { running: within, state: "undecided" });
}

// The findings list, narrowed to what the readiness panel counts as blocking:
// everything nobody has agreed to, above the product's line as the list is by
// default. The count takes none of the list's other defaults, so neither does
// the link.
export function blockingPath(at: Parameters<typeof findingsPath>[0]): string {
  const asked = new URLSearchParams([
    ["state", "undecided"],
    ["state", "waiting"],
    ["state", "lapsed"],
  ]);
  return findingsPath(at, true, asked);
}

// The Dependencies figures, under the scope the head names.
export function DependencyFigures({
  dependencies,
  counting,
}: {
  dependencies: Holding;
  counting: string;
}) {
  const at = useScope();
  const scope = scopeQuery(at);
  const navigate = useNavigate();
  const figures = counted(dependencies);

  // By build date unless scan date is picked: each build's exposure at the
  // date its inventory states, so two images months apart sit months apart
  // even when both were sent today. Scan date stays a click away for the
  // workload a deadline is measured against.
  const [axis, setAxis] = useState<TrendAxis>("built");
  // Daily by default: a team fixing dozens a day sees it day by day.
  const [step, setStep] = useState<TrendStep>("day");
  const units = useStepUnits();
  const where = whereOf(scope);
  // What is open now, split by severity, for the open figure and the ring:
  // the backlog's last day.
  const trend = useQuery({
    queryKey: ["home", "open-now", scope],
    enabled: figures,
    queryFn: async () => stepsOf(await runQuery(openNowQuery(where)), noMoves),
  });
  const points = trend.data ?? [];
  // The backlog and its moves at the axis picked: by build date in weeks, each
  // period the newest build's exposure in it, or by scan date in the step
  // picked.
  const asked =
    axis === "built"
      ? trendQueries(where, "built_at", "week", BUILT_WEEKS)
      : trendQueries(where, "as_of", step, stepLast(step, units));
  const plotted = useQuery({
    queryKey: ["home", "trend", scope, axis, step, asked],
    enabled: figures && (axis === "built" || stepReady(units)),
    queryFn: async () => {
      const [backlog, moves] = await Promise.all([runQuery(asked.backlog), runQuery(asked.moves)]);
      return stepsOf(backlog, moves);
    },
  });
  const shown = plotted.data ?? [];
  // The other axis. Asked for whenever a product is picked, and drawn instead
  // of the calendar where the product has releases to plot: a tag never moves
  // again, and releases months apart read on a calendar as slow drift rather
  // than the step change they were.
  const releases = useQuery({
    queryKey: ["home", "release-trend", scope],
    enabled: figures && !!at.product,
    queryFn: async () => releasesOf(await runQuery(releasesQuery(where)), RELEASES_DRAWN),
  });
  // The releases the chart draws, as the builder opens them: those tags by
  // name, so the builder draws each whole and the text stays under the groups
  // bound however many tags a product has. A limit would count rows, and a
  // release missing a band would let an older one in, cut partway.
  const releasesOpened = releasesQuery([
    ...(where ?? []),
    { field: "release", values: (releases.data ?? []).map((release) => release.branch_or_tag) },
  ]);
  // Two releases is the fewest that is a shape. One bar reads as broken
  // rather than as sparse, so the calendar stays until there are two.
  const byRelease = (releases.data ?? []).length >= 2;
  // The query answers each tag by name; a tag is labeled as shown, retired
  // ones included, because an old release stays on the axis.
  const tags = useBranchesAndTagsResolving(byRelease ? (at.product ?? "") : "");
  const shownAs = new Map(
    // silent-read: an unread list labels each tag by its name, which is a true label.
    (tags.data?.items ?? []).map((each) => [each.name, each.display_name || each.name]),
  );
  // The releases as points of the severity split, each named by its tag and
  // evenly spaced, because the axis is the sequence.
  const releaseMix = (releases.data ?? []).map((r) => ({
    label: shownAs.get(r.branch_or_tag) ?? r.branch_or_tag,
    open: r.open,
    by_severity: r.by_severity,
  }));

  // One definition at every scope: the trend's latest point, which counts an
  // issue at each component, at any version, once however many builds hold
  // it. A tile that switched unit as the picker moved would quote two figures
  // for one word.
  const exploited = useQuery({
    queryKey: ["home", "exploited", scope],
    // Answered for whatever is selected, like every figure here. Drawn only
    // where a product is picked, because the cross-product list counts a row
    // per product as well — a tile that changed unit as the picker moved
    // would quote two figures for one word.
    enabled: figures && !!at.product,
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/products/{product}/findings", {
          params: {
            path: { product: at.product ?? "" },
            query: {
              limit: 1,
              exploited: true,
              ...(at.branch_or_tag ? { branch_or_tag: at.branch_or_tag } : {}),
              ...(at.variant ? { variant: at.variant } : {}),
            },
          },
        }),
      ),
  });
  // The same figures with the scope taken off, so a tile can show what the
  // selection costs rather than leaving somebody to guess at it. Asked only
  // where a scope narrows something: unscoped they would be the same number
  // twice.
  const widely = !!at.product;
  // One day is the least window whose last step is open now.
  const allOpen = useQuery({
    queryKey: ["home", "open-now", "all"],
    enabled: figures && widely,
    queryFn: async () => stepsOf(await runQuery(openNowQuery([])), noMoves),
  });
  const allLate = useQuery({
    queryKey: ["home", "running-out", "all"],
    enabled: figures && widely,
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/running-out", {
          params: { query: { days: SOON_DAYS, limit: OVERDUE_LIMIT } },
        }),
      ),
  });
  // Everything running out inside the window, read once: what is overdue is
  // the part of it that has already run out, so two tiles from one read
  // rather than two reads that can disagree about the same list.
  const late = useQuery({
    queryKey: ["home", "running-out", scope],
    enabled: figures,
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/running-out", {
          params: { query: { days: SOON_DAYS, limit: OVERDUE_LIMIT, ...scope } },
        }),
      ),
  });

  const latest = points[points.length - 1];
  const openCount = latest?.open;
  const running = late.data?.items ?? [];
  const overdue = running.filter((row) => (row.days_left ?? 0) < 0);
  const overdueExploited = overdue.filter((row) => row.exploited).length;
  // Not yet late and about to be, which is the one somebody can still do
  // something about: overdue is a report and this is a working list.
  const soon = running.filter((row) => (row.days_left ?? 0) >= 0);
  const soonExploited = soon.filter((row) => row.exploited).length;
  const allRunning = allLate.data?.items ?? [];
  const allOverdue = allRunning.filter((row) => (row.days_left ?? 0) < 0).length;
  const allSoon = allRunning.length - allOverdue;
  const allPoints = allOpen.data ?? [];
  // Whether the page in hand is the whole list. The two tiles below split one
  // read into overdue and due-soon, so neither half can be compared against
  // the cap on its own. The server says how many rows the question has; that
  // is the test.
  const cut = (late.data?.total ?? running.length) > running.length;
  const cutEverywhere = (allLate.data?.total ?? allRunning.length) > allRunning.length;
  // The list is ordered by deadline, soonest first, so every overdue row comes
  // before any row still due. A cut page holding one row still due holds every
  // overdue row, and the overdue count is a floor only where the whole page is
  // overdue. Due soon is a floor wherever the page is cut.
  const overdueCut = cut && soon.length === 0;
  const overdueCutEverywhere = cutEverywhere && allSoon === 0;

  const everywhere = (n: number | undefined) => <AllProducts n={n} scoped={widely} />;
  const everywhereAtLeast = (n: number, capped: boolean) => (
    <AllProducts n={n} capped={capped} scoped={widely} />
  );

  if (!figures) return <HeldLine at={dependencies} />;

  return (
    <>
      <div className="kpis">
        {/* Unnarrowed, because the figure is. The list writes three narrowings
          into its own address when the address says nothing, and none of them
          applies to the count, so the list opens with the number's rows. */}
        <button type="button" className="kpi" onClick={() => navigate(findingsPath(at, true))}>
          <span className="l">Open issues · {counting}</span>
          <span className="n">
            <Count of={trend}>
              {() => (openCount === undefined ? "—" : openCount.toLocaleString())}
            </Count>
          </span>
          {everywhere(known(allOpen) ? allPoints[allPoints.length - 1]?.open : undefined) ?? (
            <span className="d">an issue once per package</span>
          )}
        </button>
        {!!at.product && (
          <button
            type="button"
            className={`kpi${known(exploited) && (exploited.data?.total ?? 0) > 0 ? " urgent" : ""}`}
            onClick={() => navigate(findingsPath(at, true, { exploited: "1" }))}
          >
            <span className="l">
              <i style={{ background: "var(--sev-exploited)" }} /> Known exploited
            </span>
            {/* A dash rather than a zero. "No exploited findings here" and "the
              count could not be read" are opposite answers, and the tile that
              says the first is the one somebody stops looking at. */}
            <span className="n">
              <Count of={exploited}>{() => (exploited.data?.total ?? 0).toLocaleString()}</Count>
            </span>
            {/* No twin. The all-products figure off this endpoint counts a row
              per product, issue and component, so one library's flaw in five
              products reads as five against a scoped figure that reads one —
              two units under one label. */}
            <span className="d">sorted above everything else</span>
          </button>
        )}
        {/* Into the list it counts, narrowed the same way: what is undecided
          and past its deadline. The assignments screen answers a different
          question — what is *mine* — and would disagree with the number for
          everybody but the one person holding all of it. */}
        <button type="button" className="kpi" onClick={() => navigate(runningOut(at, "overdue"))}>
          <span className="l">
            <i style={{ background: "var(--sev-critical)" }} /> Overdue
          </span>
          {/* The list behind this is capped, so a page cut before it reached
            anything still due is said to be a floor rather than passed off as
            the count. */}
          <span className="n">
            <Count of={late}>
              {() => `${overdue.length.toLocaleString()}${overdueCut ? "+" : ""}`}
            </Count>
          </span>
          {(known(allLate) && everywhereAtLeast(allOverdue, overdueCutEverywhere)) || (
            <span className="d">
              {overdueExploited > 0 ? `${overdueExploited} known exploited · ` : ""}undecided, past
              the deadline
              {overdueCut ? " · at least" : ""}
            </span>
          )}
        </button>
        {/* The tile that is actually actionable. Overdue is a report about
          something that has already happened; this is the week somebody can
          still finish. */}
        <button
          type="button"
          className={`kpi${soonExploited > 0 ? " urgent" : ""}`}
          onClick={() => navigate(runningOut(at, String(SOON_DAYS)))}
        >
          <span className="l">
            <i style={{ background: "var(--wait)" }} /> Due soon
          </span>
          <span className="n">
            <Count of={late}>{() => `${soon.length.toLocaleString()}${cut ? "+" : ""}`}</Count>
          </span>
          {(known(allLate) && everywhereAtLeast(allSoon, cutEverywhere)) || (
            <span className="d">
              {soonExploited > 0 ? `${soonExploited} known exploited · ` : ""}undecided, due within{" "}
              {SOON_DAYS} days
              {cut ? " · at least" : ""}
            </span>
          )}
        </button>
      </div>
      <HeldLine at={dependencies} />

      <div className="panels">
        <div className="panel wide">
          <header>
            <h3>
              {byRelease ? "Open issues in each release" : "Trend: open, new and corrected issues"}
            </h3>
            <span className="eyebrow" style={{ marginLeft: "auto" }}>
              {byRelease ? "release over release" : axisSaid(axis, step, units)} · {counting}
            </span>
            {!byRelease && <AxisSwitch axis={axis} onAxis={setAxis} />}
            {!byRelease && axis === "scanned" && <StepSwitch step={step} onStep={setStep} />}
            <OpenInBuilder
              layers={
                byRelease
                  ? [{ tree: releasesOpened, show: "stacked" }]
                  : [
                      { tree: asked.backlog, show: "lines" },
                      { tree: asked.moves, show: "bars" },
                    ]
              }
            />
          </header>
          {releases.isError ? (
            <Failed error={releases.error} what="The release trend could not be read." />
          ) : !!at.product && releases.isPending ? (
            <Loading />
          ) : byRelease ? (
            <>
              <Releases points={releases.data ?? []} />
              <p className="hint">Each release against today&rsquo;s vulnerability data.</p>
            </>
          ) : plotted.isError ? (
            <Failed error={plotted.error} what="The trend could not be read." />
          ) : plotted.isPending ? (
            <Loading />
          ) : settled(shown).length === 0 ? (
            <p className="hint">
              {axis === "built"
                ? "No scanned uploads to plot."
                : `Nothing open or moving in ${stepSaid(step, units)}.`}
            </p>
          ) : (
            <>
              <Pace points={shown} unit={axisUnit(axis, step)} timed={axis === "built"} />
              <p className="reading">{paceReading(shown, axisUnit(axis, step), axisLeast(axis))}</p>
              {axis === "built" && (
                <p
                  className="hint"
                  title="Each week counts what the newest build by build date in it holds; a replaced upload as of its last scan."
                >
                  Each week at its newest build.
                </p>
              )}
            </>
          )}
        </div>

        <div className="panel wide">
          <header>
            <h3>Severity over time</h3>
            <span className="eyebrow" style={{ marginLeft: "auto" }}>
              Open, by severity{byRelease ? " · release over release" : ""}
            </span>
            <OpenInBuilder
              layers={[
                byRelease
                  ? { tree: releasesOpened, show: "stacked" }
                  : { tree: asked.backlog, show: "area" },
              ]}
            />
          </header>
          {byRelease ? (
            <Reading query={releases} what="The release trend could not be read.">
              {() => (
                <>
                  <Mix points={releaseMix} />
                  <p className="reading">{mixReading(releaseMix, 2)}</p>
                </>
              )}
            </Reading>
          ) : (
            <Reading query={plotted} what="The trend could not be read.">
              {() => (
                <>
                  <Mix points={shown} timed={axis === "built"} />
                  <p className="reading">{mixReading(shown, axisLeast(axis))}</p>
                </>
              )}
            </Reading>
          )}
        </div>

        <div className="panel">
          <header>
            <h3>Open issues by severity</h3>
            <span className="eyebrow" style={{ marginLeft: "auto" }}>
              Open now
            </span>
            <OpenInBuilder layers={[{ tree: openNowQuery(where), show: "ring" }]} />
          </header>
          <Reading query={trend} what="The trend could not be read.">
            {() => (
              <>
                <Ring point={points[points.length - 1]} />
                <p className="reading">Known exploited is counted with what it is rated.</p>
              </>
            )}
          </Reading>
        </div>

        <Readiness at={at} />
      </div>
    </>
  );
}

// The window a trend heading names: the calendar's, or twelve weeks by build
// date.
function axisSaid(axis: TrendAxis, step: TrendStep, units: StepUnits): string {
  return axis === "scanned" ? stepSaid(step, units) : `${BUILT_WEEKS} weeks by build date`;
}

// The fewest points a reading speaks over: two weeks by build date compare two
// builds, while a calendar's first days are a backlog arriving.
function axisLeast(axis: TrendAxis): number | undefined {
  return axis === "built" ? 2 : undefined;
}

// The periods' plural, as a reading counts them.
function axisUnit(axis: TrendAxis, step: TrendStep): string {
  return axis === "scanned" ? stepUnit(step) : "weeks";
}

// A branch beside the last release cut from it: is what we are about to ship
// better or worse than what we last shipped.
//
// Drawn only where the question has an answer. It needs a whole build picked,
// because a count across products is not a release; and it needs a branch,
// because a tag is one frozen point and is not cut into anything. Where a
// branch has released nothing that has been scanned, the panel says so rather
// than drawing zeroes — a release that shipped clean and a release nobody
// scanned are not the same answer.
function Readiness({ at }: { at: Scoped }) {
  const whole = !!at.product && !!at.branch_or_tag && !!at.variant;
  const ready = useQuery({
    queryKey: ["readiness", at],
    enabled: whole,
    queryFn: async () =>
      unwrap(
        await api.GET(
          "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/readiness",
          {
            params: {
              path: {
                product: at.product ?? "",
                branch_or_tag: at.branch_or_tag ?? "",
                variant: at.variant ?? "",
              },
            },
          },
        ),
      ),
  });

  if (!whole) {
    return (
      <div className="panel">
        <header>
          <h3>Release readiness</h3>
        </header>
        <p className="reading">Pick a branch and a variant to compare.</p>
      </div>
    );
  }
  if (ready.isPending) return null;
  if (ready.isError) {
    return (
      <div className="panel">
        <header>
          <h3>Release readiness</h3>
        </header>
        <Failed error={ready.error} what="The comparison could not be read." />
      </div>
    );
  }
  // A tag is not compared against itself, and the panel is absent rather than
  // present and explaining itself on every visit.
  if (ready.data?.now?.kind === "tag") return null;

  const now = ready.data?.now;
  const shipped = ready.data?.shipped;
  const minimum = ready.data?.minimum_severity;
  const blocking = ready.data?.blocking ?? [];

  return (
    <div className="panel">
      <header>
        <h3>Release readiness</h3>
        <span className="eyebrow" style={{ marginLeft: "auto" }}>
          {at.branch_or_tag} · {at.variant}
        </span>
      </header>
      {shipped ? (
        <>
          {/* Wrapped like every other table on the page: on a narrow screen a
              wide table scrolls sideways and says so. */}
          <Wide>
            <table className="plain">
              <thead>
                <tr>
                  <th />
                  <th className="num">Now</th>
                  <th className="num">{shipped.branch_or_tag_name || shipped.branch_or_tag}</th>
                  <th className="num">Change</th>
                </tr>
              </thead>
              <tbody>
                {BANDS.map((band) => (
                  <tr key={band}>
                    <td style={{ textTransform: "capitalize" }}>{band}</td>
                    <td className="num">{now?.[band] ?? 0}</td>
                    <td className="num hint">{shipped[band] ?? 0}</td>
                    <td className="num">
                      <Change from={shipped[band] ?? 0} to={now?.[band] ?? 0} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Wide>
          <p className="reading">
            {reading(
              now?.critical ?? 0,
              shipped.critical ?? 0,
              shipped.branch_or_tag_name || shipped.branch_or_tag || "",
            )}
            {minimum ? ` Counted at ${minimum} and above.` : ""}
          </p>
        </>
      ) : (
        <p className="reading">{ready.data?.why || "Nothing to compare against yet."}</p>
      )}
      {/* What the count is made of. A number read at the moment there is no
          time to go and assemble the list is a number nobody can act on, and
          this is the screen a release conversation happens in. Anything
          agreed to is absent: agreeing is the decision to ship with it. */}
      {blocking.length > 0 && (
        <>
          <p className="reading" style={{ marginBottom: 4 }}>
            <b>{(ready.data?.blockers ?? 0).toLocaleString()} nobody has agreed to ship with</b>
            {(ready.data?.blockers ?? 0) > blocking.length && (
              <span className="hint"> · the worst {blocking.length} shown</span>
            )}
          </p>
          <ul className="plain">
            {blocking.map((row) => (
              /* Keyed on the version too, because that is what the group is
                 keyed on: one issue at three versions of one component is
                 three rows. */
              <li key={`${row.vulnerability} ${row.component} ${row.version ?? ""}`}>
                <Severity word={row.severity} /> <span className="id">{row.vulnerability}</span>{" "}
                {/* The component is the part that varies, and a Debian kernel
                    package is forty-four characters of it. It shrinks and
                    ellipsizes like the varying part of every other panel list;
                    given `.id` alone it could do neither and ran out of the
                    panel. The whole of it is on the title. */}
                <span className="what id" title={`${row.component} ${row.version ?? ""}`.trim()}>
                  {row.component}
                  {row.version && <span className="hint"> {row.version}</span>}
                </span>
                {row.state && <span className="hint"> · {row.state}</span>}
                {row.due && <span className="hint"> · due {row.due}</span>}
              </li>
            ))}
          </ul>
        </>
      )}
      {at.product && (
        <footer>
          <Link
            to={blockingPath({
              product: at.product,
              branch_or_tag: at.branch_or_tag,
              variant: at.variant,
            })}
            className="linkish"
          >
            Work what is blocking →
          </Link>
          <Link to={comparisonAt(at.product)} className="linkish">
            Release comparison →
          </Link>
        </footer>
      )}
    </div>
  );
}

// The move, said as a direction rather than as a signed number. Fewer is
// better here, so the color follows the meaning and not the arithmetic.
function Change({ from, to }: { from: number; to: number }) {
  const by = to - from;
  if (by === 0) return <span className="hint">same</span>;
  return (
    <span style={{ color: by > 0 ? "var(--sev-high)" : "var(--ok)", fontWeight: 600 }}>
      {by > 0 ? "+" : "−"}
      {Math.abs(by)}
    </span>
  );
}

// One sentence somebody can repeat in a meeting.
function reading(now: number, shipped: number, release: string): string {
  if (now === shipped) return `${now} critical now, the same as ${release} shipped with.`;
  if (now > shipped) {
    return `${now} critical now against ${shipped} in ${release} — ${now - shipped} more than last shipped.`;
  }
  return `${now} critical now against ${shipped} in ${release} — ${shipped - now} fewer than last shipped.`;
}

// A tile's figure without the scope. Nothing where no scope is selected,
// because the two would be one number said twice. Capped is a figure read out
// of a list the server caps: printed exact, a capped list says there are fewer
// than there are, and a filtered part of it can read zero while the unfiltered
// whole is at the cap.
export function AllProducts({
  n,
  capped = false,
  scoped,
}: {
  n: number | undefined;
  capped?: boolean;
  scoped: boolean;
}) {
  if (!scoped || n === undefined) return null;
  return (
    <span className="d">
      {n.toLocaleString()}
      {capped ? "+" : ""} all products
    </span>
  );
}
