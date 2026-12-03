// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useQueries, useQuery, type UseQueryResult } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  analysisCoverageAcrossRead,
  analysisCoverageRead,
  codeFindingCountsRead,
  codeFindingJudgingAcrossRead,
  codeFindingJudgingRead,
  type AnalysisCoverage,
  type CodeFindingMethod,
  type CodeFindingState,
} from "../api/codeFindings";
import { statusOf } from "../api/queries";
import { counted, holding, refusedAt, type Holding } from "../app/families";
import { analyticsReportAt, codeFindingsAcrossAt, codeFindingsAt } from "../app/routes";
import { useScope, type Scoped } from "../app/scope";
import type { Who } from "../app/session";
import {
  StepSwitch,
  stepReady,
  useStepUnits,
  type TrendStep,
  stepLast,
  stepSaid,
} from "../ui/Charts";
import { Count, type Readable } from "../ui/Count";
import { Empty } from "../ui/Empty";
import { HeldLine } from "../ui/HeldLine";
import { OpenInBuilder } from "../ui/OpenInBuilder";
import { daysSince } from "../ui/when";
import { CODE_FINDING_METHODS } from "./codeFindings";
import { codeTrendAt, codeWindow } from "./codeTrend";
import { codeSplitChart, codeTrendChart } from "../ui/chart/builtins";
import { Charted, useAnswers } from "../ui/chart/Chart";
import { lastCount } from "../ui/chart/draw";
import { whereOf } from "../ui/trendSteps";

// Home's Security testing figures: the code findings to judge and waiting for
// a judgment, the last step's new and fixed, what is no longer detected, the
// analyzers gone quiet, and thirty days, or twelve weeks once switched, of what
// is not fixed. Counted per
// testing method and never beside a dependency figure.
//
// Every figure is one read: of the product picked, or with none picked one
// read across every product in use where the reader reads security testing
// material, the products the session lists them as reading it in, and the
// head says how many. The server adds the products together.

// The weeks the analyzer run counts cover. Home reads only whether a series
// is quiet and when it last ran, which no window changes.
const COVERAGE_WEEKS = 1;

// The products whose code findings the figures count: the one picked, where
// the reader reads them there, or every product they read them in.
export function codeProducts(who: Who, product: string | undefined): string[] {
  if (product) return counted(holding(who, "code", product)) ? [product] : [];
  return (who.reach ?? []).filter((can) => can.reads_security_testing).map((can) => can.product);
}

// The narrowing a figure of one product takes from the picker.
function narrowing(at: Scoped) {
  return {
    branch_or_tag: at.branch_or_tag || undefined,
    variant: at.variant || undefined,
  };
}

// The product a figure is asked of, the one picked; none is the read across
// products.
function pickedOf(products: string[], at: Scoped): string | undefined {
  return at.product && products.length > 0 ? at.product : undefined;
}

// The analysis coverage, for the quiet series and the newest run: one read of
// the product picked, or one across products. Shared with the status panel,
// which asks the same read. Nothing is asked where no product is counted.
export function useCoverages(products: string[], at: Scoped): UseQueryResult<AnalysisCoverage>[] {
  const one = pickedOf(products, at);
  const read = one
    ? analysisCoverageRead(one, { ...narrowing(at), weeks: COVERAGE_WEEKS })
    : analysisCoverageAcrossRead({ weeks: COVERAGE_WEEKS });
  const queries: (typeof read)[] = products.length === 0 ? [] : [read];
  return useQueries({ queries });
}

// The holding a product's refused read says: a product the session does not
// list is held here until the server refuses a read of it.
export function heldAfter(code: Holding, reads: Readable[], product: string | undefined): Holding {
  if (!product) return code;
  const refusal = reads.find((each) => statusOf(each.error) === 403);
  return refusal ? refusedAt(code, refusal.error, product) : code;
}

// The queue's counts, narrowed to the picker and to one method where one is
// named.
function queueRead(one: string | undefined, at: Scoped, method?: CodeFindingMethod) {
  return codeFindingCountsRead(one, { ...narrowing(at), method });
}

// The figures, at the picked scope.
export function SecurityTestingFigures({ who, code }: { who: Who; code: Holding }) {
  const at = useScope();
  const navigate = useNavigate();
  const products = codeProducts(who, at.product);
  const reads = products.length > 0;
  const one = pickedOf(products, at);
  const asked = narrowing(at);

  const queue = useQuery({ ...queueRead(one, at), enabled: reads });
  const methods = Object.keys(CODE_FINDING_METHODS) as CodeFindingMethod[];
  // Split by method once there is more than one: each method's open count
  // from its own read, never one total over methods.
  const split = methods.length > 1 && reads;
  const byMethod = useQueries({
    queries: (split ? methods : []).map((method) => queueRead(one, at, method)),
  });
  // Daily by default, as the dependency trend is.
  const [step, setStep] = useState<TrendStep>("day");
  const units = useStepUnits();
  // With no product picked, every product the reader reads security testing
  // material in, which the server adds together.
  const where = whereOf(one ? { product: one, ...asked } : {});
  const periods = codeWindow(step, stepLast(step, units));
  const chart = codeTrendChart(where, periods);
  const tierChart = codeSplitChart(where, periods, "tier");
  const drawing = reads && stepReady(units);
  const trends = useAnswers(chart, drawing);
  // The queue's oldest code finding, which the time to judge answers beside
  // its ages. Its window is the shortest, since only the queue is read here.
  const judging = useQuery({
    ...(one
      ? codeFindingJudgingRead(one, { ...asked, weeks: 1 })
      : codeFindingJudgingAcrossRead({ weeks: 1 })),
    enabled: reads,
  });
  const coverages = useCoverages(products, at);

  const held = heldAfter(code, [queue, trends, judging, ...coverages], one);
  if (!reads || !counted(held)) return <HeldLine at={held} />;

  const counting = one
    ? [one, at.branch_or_tag, at.variant].filter(Boolean).join(" · ")
    : `${products.length.toLocaleString()} ${products.length === 1 ? "product" : "products"}`;
  const series = coverages.flatMap((each) => each.data?.items ?? []);
  const quiet = series.filter((item) => item.quiet);
  const oldest = judging.data?.oldest;
  const opened = lastCount(trends.answers?.[1], "new_code_findings");
  const fixed = lastCount(trends.answers?.[1], "fixed");
  const open = queue.data?.states?.open ?? 0;
  const absent = queue.data?.states?.["no-longer-detected"] ?? 0;
  const waiting = queue.data?.total ?? 0;
  const queueAt = (state?: CodeFindingState) =>
    one
      ? codeFindingsAt(one, { state, ...asked })
      : codeFindingsAcrossAt(state ? { state } : undefined);

  // No series and nothing in the queue: a code finding outlives its series in
  // the coverage, which leaves out a retired branch or variant.
  const coverageRead = coverages.every((each) => each.isSuccess);
  const queueAnswered = queue.isSuccess;
  const queued =
    (queue.data?.total ?? 0) > 0 ||
    Object.values(queue.data?.states ?? {}).some((n) => (n ?? 0) > 0);
  if (coverageRead && queueAnswered && series.length === 0 && !queued) {
    return (
      <>
        <p className="eyebrow">Counting {counting}</p>
        <Empty
          title="No analyzer has run here."
          detail="Code findings arrive from analyzer runs uploaded against a build."
        />
      </>
    );
  }

  return (
    <>
      <div className="kpis">
        <button type="button" className="kpi" onClick={() => navigate(queueAt("open"))}>
          <span className="l">Open · {counting}</span>
          <span className="n">
            <Count of={queue}>{() => open.toLocaleString()}</Count>
          </span>
          <span className="d">
            {split
              ? methods.map((method, i) => (
                  <span key={method}>
                    {i > 0 && " · "}
                    <Count of={byMethod[i] ?? []}>
                      {() => (byMethod[i]?.data?.states?.open ?? 0).toLocaleString()}
                    </Count>{" "}
                    {CODE_FINDING_METHODS[method].label}
                  </span>
                ))
              : `to be judged, ${CODE_FINDING_METHODS[methods[0] ?? "sast"].hint.toLowerCase()}`}
          </span>
        </button>
        <button type="button" className="kpi" onClick={() => navigate(queueAt())}>
          <span className="l">
            <i style={{ background: "var(--wait)" }} /> Waiting for a judgment
          </span>
          <span className="n">
            <Count of={queue}>{() => waiting.toLocaleString()}</Count>
          </span>
          <span className="d">
            nobody has proposed a decision
            <Count of={judging}>{() => (oldest ? ` · oldest ${ageOf(oldest)}` : "")}</Count>
          </span>
        </button>
        {/* Worked out from the trend, with nothing to open: the queue holds
            what is open, never what opened or was fixed in a step. One
            product's opens its page of code findings over time. */}
        <button
          type="button"
          className="kpi"
          disabled={!one}
          onClick={() => one && navigate(codeTrendAt())}
        >
          <span className="l">
            {step === "day" ? "Today" : step === "week" ? "This week" : "This month"}
          </span>
          <span className="n">
            <Count of={trends}>
              {() =>
                opened !== null && fixed !== null
                  ? `+${opened.toLocaleString()} −${fixed.toLocaleString()}`
                  : "—"
              }
            </Count>
          </span>
          <span className="d">new, and fixed</span>
        </button>
        <button
          type="button"
          className="kpi"
          onClick={() => navigate(queueAt("no-longer-detected"))}
        >
          <span className="l">No longer detected</span>
          <span className="n">
            <Count of={queue}>{() => absent.toLocaleString()}</Count>
          </span>
          <span className="d">today, still counted until fixed</span>
        </button>
        <button
          type="button"
          className={`kpi${quiet.length > 0 ? " urgent" : ""}`}
          disabled={!one}
          onClick={() => one && navigate(analyticsReportAt("analysis-coverage"))}
        >
          <span className="l">Analyzers gone quiet</span>
          <span className="n">
            <Count of={coverages}>{() => quiet.length.toLocaleString()}</Count>
          </span>
          <span className="d">
            {quiet.length === 0
              ? "each within its own interval"
              : quiet
                  .slice(0, 2)
                  .map(
                    (item) =>
                      `${one ? "" : `${item.product} `}${item.series} on ${item.branch_or_tag_name || item.branch_or_tag} · ${item.variant_name || item.variant}`,
                  )
                  .join(", ") + (quiet.length > 2 ? ` and ${quiet.length - 2} more` : "")}
          </span>
        </button>
      </div>

      <div className="panels">
        <div className="panel wide">
          <header>
            <h3>Code findings over {stepSaid(step, units)}</h3>
            <span className="eyebrow" style={{ marginLeft: "auto" }}>
              not fixed, new and fixed · {counting}
            </span>
            <StepSwitch step={step} onStep={setStep} />
            <OpenInBuilder definition={chart} />
          </header>
          <Charted
            definition={chart}
            enabled={drawing}
            what="The code findings over time could not be read."
          >
            {() => <p className="hint">Only fixing takes a code finding off the line.</p>}
          </Charted>
        </div>
        <div className="panel wide">
          <header>
            <h3>Not fixed by tier</h3>
            <span className="eyebrow" style={{ marginLeft: "auto" }}>
              rated now · {counting}
            </span>
            <OpenInBuilder definition={tierChart} />
          </header>
          <Charted
            definition={tierChart}
            enabled={drawing}
            what="The code findings over time could not be read."
          />
        </div>
      </div>
    </>
  );
}

// How long ago a day was, in days.
function ageOf(day: string): string {
  const days = Math.max(0, daysSince(day));
  return days === 1 ? "1 day" : `${days.toLocaleString()} days`;
}
