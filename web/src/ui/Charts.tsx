// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useQuery } from "@tanstack/react-query";
import { type QueryCatalog, queryCatalog } from "../api/chartQuery";

// The step a trend by scan date is drawn in, the windows each is asked over, and
// the words a heading carries. Daily shows a team fixing dozens a day; weekly
// smooths a quarter; monthly reads as a monthly review does.
export type TrendStep = "day" | "week" | "month";
const STEPS: readonly TrendStep[] = ["day", "week", "month"];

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

// Whether the windows are known: a trend waits for the catalog, so it is
// asked once, on the catalog's window.
export function stepReady(units: StepUnits): boolean {
  return units !== undefined;
}

// The periods a step asks a chart query for: the catalog's window for its
// unit. None where the catalog could not be read, which asks every period.
export function stepLast(step: TrendStep, units: StepUnits): number | undefined {
  return (units ?? []).find((unit) => unit.name === step)?.window;
}

// The window as a heading names it.
export function stepSaid(step: TrendStep, units: StepUnits): string {
  const last = stepLast(step, units);
  return last === undefined ? `every ${step}` : `${last} ${STEP_WORDS[step].plural}`;
}

// The step's plural, as a reading counts steps.
export function stepUnit(step: TrendStep): string {
  return STEP_WORDS[step].plural;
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
