// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useQuery } from "@tanstack/react-query";
import { useCallback, useMemo } from "react";
import { type QueryCatalog, queryCatalog } from "../api/chartQuery";
import { type BarResult, BARS, acrossResult, barsLabel, barsOption, releasesResult } from "./bars";
import type { Paint } from "./chartbase";
import { EChart } from "./EChart";
import {
  type PaceMark,
  type PacePoint,
  type PaceWords,
  ISSUE_WORDS,
  PACE,
  paceLabel,
  paceOption,
  paceResult,
} from "./pace";
import { RING_HEIGHT, ringLabel, ringOption, ringResult } from "./ring";
import { type Step } from "./trend";
import {
  type StackPart,
  type StackResult,
  STACKED,
  mixResult,
  stackLabel,
  stackOption,
  stackResult,
} from "./stack";

// The step a trend by scan date is drawn in, the windows each is asked over, and
// the words a heading carries. Daily shows a team fixing dozens a day; weekly
// smooths a quarter; monthly reads as a monthly review does.
export type TrendStep = "day" | "week" | "month";
const STEPS: readonly TrendStep[] = ["day", "week", "month"];

// The window each step starts on where the catalog has not answered: the
// catalog's own windows.
const FIRST_LAST: Readonly<Record<TrendStep, number>> = { day: 30, week: 12, month: 12 };
const STEP_WORDS: Readonly<
  Record<TrendStep, { label: string; plural: string; column: string; table: string }>
> = {
  day: { label: "Daily", plural: "days", column: "Day", table: "Day by day" },
  week: { label: "Weekly", plural: "weeks", column: "Week ending", table: "Week by week" },
  month: { label: "Monthly", plural: "months", column: "Month ending", table: "Month by month" },
};

// The units the query catalog divides by, each with the window a chart over
// it starts on.
export type StepUnits = QueryCatalog["units"] | undefined;

// The catalog's units, read once and kept: the window each step is asked over.
// Nothing while the catalog is being read, and none where it could not be.
export function useStepUnits(): StepUnits {
  const catalog = useQuery({
    queryKey: ["query", "catalog"],
    queryFn: queryCatalog,
    staleTime: Infinity,
  });
  return catalog.data?.units ?? (catalog.isPending ? undefined : []);
}

// Whether a step's window is known. A month's waits for the catalog, so a
// monthly chart is asked once on its window; a day's and a week's start on
// the windows the catalog states.
export function stepReady(step: TrendStep, units: StepUnits): boolean {
  return step !== "month" || units !== undefined;
}

// The periods a step asks a chart query for: the catalog's window for its unit.
export function stepLast(step: TrendStep, units?: StepUnits): number {
  return (units ?? []).find((unit) => unit.name === step)?.window ?? FIRST_LAST[step];
}

// The window as a heading names it.
export function stepSaid(step: TrendStep, units?: StepUnits): string {
  return `${stepLast(step, units)} ${STEP_WORDS[step].plural}`;
}

// The step's plural, as a reading counts steps.
export function stepUnit(step: TrendStep): string {
  return STEP_WORDS[step].plural;
}

// The heading of a table's column of periods, and of the table itself.
export function stepColumn(step: TrendStep): string {
  return STEP_WORDS[step].column;
}
export function stepTable(step: TrendStep): string {
  return STEP_WORDS[step].table;
}

// The switch between daily, weekly and monthly steps on a trend panel.
export function StepSwitch({
  step,
  onStep,
}: {
  step: TrendStep;
  onStep: (step: TrendStep) => void;
}) {
  return (
    <div className="seg noprint" role="group" aria-label="Step">
      {STEPS.map((each) => (
        <button key={each} type="button" aria-pressed={step === each} onClick={() => onStep(each)}>
          {STEP_WORDS[each].label}
        </button>
      ))}
    </div>
  );
}

// What a trend's points sit at: the date each build's inventory states, or
// the day its scans ran.
export type TrendAxis = "built" | "scanned";

// The switch between the two axes on a trend panel.
export function AxisSwitch({
  axis,
  onAxis,
}: {
  axis: TrendAxis;
  onAxis: (axis: TrendAxis) => void;
}) {
  const offered: [TrendAxis, string, string][] = [
    [
      "built",
      "Build date",
      "Each point is what the builds held at the date their inventories state",
    ],
    ["scanned", "Scan date", "Each point is what was open at the end of the day scans ran"],
  ];
  return (
    <div className="seg noprint" role="group" aria-label="Axis">
      {offered.map(([each, label, said]) => (
        <button
          key={each}
          type="button"
          title={said}
          aria-pressed={axis === each}
          onClick={() => onAxis(each)}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

// The charts the panels and sheets draw, each from a result through its option
// builder. A panel says what a chart is, and a reading underneath says what it
// means, which is the part a number cannot say for itself.

// A result built from what a screen hands over, rebuilt only when that changes
// in content. A screen maps its rows afresh on every render, and a new result
// redraws the chart, dropping its zoom and the series switched off.
// The builder is one declared once, outside any component.
function useResult<In, Out>(given: In, build: (given: In) => Out): Out {
  const said = JSON.stringify(given);
  return useMemo(() => build(JSON.parse(said) as In), [said, build]);
}

const paceOf = (given: { points: PacePoint[]; marks: PaceMark[] }) =>
  paceResult(given.points, given.marks);
const stackOf = (given: { rows: Parameters<typeof stackResult>[0]; parts: StackPart[] }) =>
  stackResult(given.rows, given.parts);
const releasesOf = (given: { points: Parameters<typeof releasesResult>[0]; what: string }) =>
  releasesResult(given.points, given.what);

const NO_MARKS: PaceMark[] = [];

// The trend of what is open, with the flows that moved it beneath, from the
// first step holding anything. Nothing where no step holds anything.
export function Pace({
  points,
  words = ISSUE_WORDS,
  marks = NO_MARKS,
  unit = "steps",
  timed = false,
}: {
  points: PacePoint[];
  words?: PaceWords;
  marks?: PaceMark[];
  unit?: string;
  timed?: boolean;
}) {
  const pace = useResult({ points, marks }, paceOf);
  const build = useCallback(
    (paint: Paint, paper: boolean) =>
      paceOption(pace, words, timed, paint, paper, unit === stepUnit("month")),
    [pace, words, timed, unit],
  );
  if (pace.rows.length === 0) return null;
  return <EChart build={build} label={paceLabel(pace, words, unit)} height={PACE.height} />;
}

// A stacked chart from its result. Nothing where there are no steps.
function Stacked({ stack, what, timed }: { stack: StackResult; what: string; timed: boolean }) {
  const build = useCallback(
    (paint: Paint, paper: boolean) => stackOption(stack, timed, paint, paper),
    [stack, timed],
  );
  if (stack.rows.length === 0 || stack.notes.parts.length === 0) return null;
  return <EChart build={build} label={stackLabel(stack, what)} height={STACKED.height} />;
}

// Open by severity over the trend's steps, or over releases where each step
// carries a label.
export function Mix({
  points,
  timed = false,
}: {
  points: (Step & { at?: string; label?: string })[];
  timed?: boolean;
}) {
  const stack = useResult(points, mixResult);
  return <Stacked stack={stack} what="Open issues by severity" timed={timed} />;
}

// A total split into parts over time.
export function Stack({
  rows,
  parts,
  what = "Not fixed",
}: {
  rows: ({ at?: string } & Record<string, number | string | undefined>)[];
  parts: StackPart[];
  what?: string;
}) {
  const stack = useResult({ rows, parts }, stackOf);
  return <Stacked stack={stack} what={what} timed={false} />;
}

// The open count right now, by severity band.
export function Ring({ point }: { point?: Step }) {
  const ring = useResult(point?.by_severity ?? {}, ringResult);
  const build = useCallback(
    (paint: Paint, paper: boolean) => ringOption(ring, paint, paper),
    [ring],
  );
  if (ring.rows.length === 0) {
    return <p className="reading">Nothing is open.</p>;
  }
  return <EChart build={build} label={ringLabel(ring)} height={RING_HEIGHT} />;
}

// Bars from their result. Nothing where there are none.
function Bars({ bars, what }: { bars: BarResult; what: string }) {
  const build = useCallback(
    (paint: Paint, paper: boolean) => barsOption(bars, paint, paper),
    [bars],
  );
  if (bars.rows.length === 0) return null;
  return <EChart build={build} label={barsLabel(bars, what)} height={BARS.height} />;
}

// The open count at each build, by severity, side by side.
export function Across({ releases }: { releases: Parameters<typeof acrossResult>[0] }) {
  const bars = useResult(releases, acrossResult);
  return <Bars bars={bars} what="Open findings" />;
}

// The count each release shipped with.
export function Releases({
  points,
  counts = "open issues",
}: {
  points: Parameters<typeof releasesResult>[0];
  // What the bars count, for the legend, hover and the chart's label.
  counts?: string;
}) {
  const what = counts.charAt(0).toUpperCase() + counts.slice(1);
  const bars = useResult({ points, what }, releasesOf);
  return <Bars bars={bars} what={what} />;
}
