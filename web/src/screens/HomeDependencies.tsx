// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { runQuery } from "../api/chartQuery";
import { OpenInBuilder } from "../ui/OpenInBuilder";
import { unwrap } from "../api/queries";
import { counted, type Holding } from "../app/families";
import { findingsPath, scopeQuery, useScope } from "../app/scope";
import {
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
import { mixReading, paceReading, settled } from "../ui/trend";
import { releasesOf, releasesQuery, stepsRead, whereOf } from "../ui/trendSteps";
import {
  RELEASES_DRAWN,
  openNowChart,
  releasesChart,
  severityChart,
  trendChart,
} from "../ui/chart/builtins";
import { Charted, DefinedChart, useAnswers } from "../ui/chart/Chart";
import { SOON_DAYS } from "./FindingsFilters";

// Home's Dependencies figures: the estate's open, known exploited, overdue and
// due soon, and the trends, all counting dependency findings at the picked
// scope. Drawn only where the reader counts them there; elsewhere
// the family's one line stands in their place.

// The most of the deadline list the tiles read. The response carries the
// whole-answer count beside it, so the figures say when they are a floor
// rather than leaving a page to pass for the answer.
const OVERDUE_LIMIT = 200;

// The most releases release over release draws.

// The weeks the trend by build date reads: a period each week reads every
// build, so the cost of a longer window grows with the history.
const BUILT_WEEKS = 12;

// The findings list, narrowed to what a deadline tile counts: undecided, and
// running out inside the window. Built here so the figure and the screen it
// opens ask the same question.
function runningOut(at: Parameters<typeof findingsPath>[0], within: string): string {
  return findingsPath(at, true, { running: within, state: "undecided" });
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
  const ring = openNowChart(where);
  const trend = useAnswers(ring, figures);
  const points = stepsRead(trend.answers ?? []);
  // The backlog and its moves at the axis picked: by build date in weeks, each
  // period the newest build's exposure in it, or by scan date in the step
  // picked.
  const column = axis === "built" ? "built_at" : "as_of";
  const periods =
    axis === "built"
      ? { unit: "week", last: BUILT_WEEKS }
      : { unit: step, last: stepLast(step, units) };
  const paced = trendChart(where, column, periods);
  const severity = severityChart(where, column, periods);
  const drawing = figures && (axis === "built" || stepReady(units));
  const plotted = useAnswers(paced, drawing);
  const shown = stepsRead(plotted.answers ?? []);
  // The releases, asked for whenever a product is picked and drawn in a panel
  // of their own beside the calendar's: a tag never moves again, and releases
  // months apart read on a calendar as slow drift rather than the step change
  // they were.
  const releases = useQuery({
    queryKey: ["home", "release-trend", scope],
    enabled: figures && !!at.product,
    queryFn: async () => releasesOf(await runQuery(releasesQuery(where)), RELEASES_DRAWN),
  });
  // The releases the charts draw: those tags by name, so each is drawn whole
  // and the text stays under the groups bound however many tags a product
  // has. A limit would count rows, and a release missing a band would let an
  // older one in, cut partway.
  const tagsDrawn = (releases.data ?? []).map((release) => release.branch_or_tag);
  const released = releasesChart(where, tagsDrawn);
  // Two releases is the fewest that is a shape. One bar reads as broken
  // rather than as sparse, so the panel waits until there are two.
  const byRelease = (releases.data ?? []).length >= 2;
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
  const allOpen = useAnswers(openNowChart([]), figures && widely);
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
  const allPoints = stepsRead(allOpen.answers ?? []);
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

      <div className="panels trends">
        <div className="panel wide">
          <header>
            <h3>Trend: open, new and corrected issues</h3>
            <span className="eyebrow" style={{ marginLeft: "auto" }}>
              {axisSaid(axis, step, units)} · {counting}
            </span>
            <AxisSwitch axis={axis} onAxis={setAxis} />
            {axis === "scanned" && <StepSwitch step={step} onStep={setStep} />}
            <OpenInBuilder definition={paced} />
          </header>
          {plotted.error ? (
            <Failed error={plotted.error} what="The trend could not be read." />
          ) : !plotted.answers ? (
            <Loading />
          ) : settled(shown).length === 0 ? (
            <p className="hint">
              {axis === "built"
                ? "No scanned uploads to plot."
                : `Nothing open or moving in ${stepSaid(step, units)}.`}
            </p>
          ) : (
            <>
              <DefinedChart definition={paced} answers={plotted.answers} />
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

        <div className="panel">
          <header>
            <h3>Severity over time</h3>
            <span className="eyebrow" style={{ marginLeft: "auto" }}>
              Open, by severity
            </span>
            <OpenInBuilder definition={severity} />
          </header>
          <Charted definition={severity} enabled={drawing} what="The trend could not be read.">
            {(answers) => (
              <p className="reading">{mixReading(stepsRead(answers), axisLeast(axis))}</p>
            )}
          </Charted>
        </div>

        <div className="panel">
          <header>
            <h3>Open issues by severity</h3>
            <span className="eyebrow" style={{ marginLeft: "auto" }}>
              Open now
            </span>
            <OpenInBuilder definition={ring} />
          </header>
          <Charted definition={ring} enabled={figures} what="The trend could not be read.">
            {() => <p className="reading">Known exploited is counted with what it is rated.</p>}
          </Charted>
        </div>

        {/* Release over release, at a product with two releases: each
          release's open issues by band, the bar's height its total. */}
        {releases.isError ? (
          <div className="panel wide">
            <Failed error={releases.error} what="The releases could not be read." />
          </div>
        ) : (
          byRelease && (
            <div className="panel wide">
              <header>
                <h3>Open issues in each release</h3>
                <span className="eyebrow" style={{ marginLeft: "auto" }}>
                  release over release · {counting}
                </span>
                <OpenInBuilder definition={released} />
              </header>
              <Charted definition={released} what="The releases could not be read.">
                {(answers) => (
                  <>
                    <p className="reading">{mixReading(stepsRead(answers), 2)}</p>
                    <p className="hint">Each release against today&rsquo;s vulnerability data.</p>
                  </>
                )}
              </Charted>
            </div>
          )
        )}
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
