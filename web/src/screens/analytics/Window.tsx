// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useSearchParams } from "react-router-dom";
import { type TrendStep, stepLast, stepReady, useStepUnits } from "../../ui/Charts";
import { DAY_MS } from "../../ui/when";

// The window a report sheet covers, and the words for it.
//
// One control and one naming rule, so a window is called the same thing on
// every sheet: a reader comparing two sheets cannot otherwise tell whether they
// asked the same question.
//
// The memberships stay per sheet, because which windows a question is worth
// asking over genuinely differs: a triage-latency figure over ten years says
// nothing, and an advisory count over a week says nothing either.

// The longest window any sheet offers. Ten years reads as "everything" and is
// also the bound on what the address may ask for: a date arithmetic that runs
// on a number from a query string is one edited address away from a throw.
export const LONGEST = 3650;

// boundedAsked is a whole number the address asks for, checked rather than
// trusted.
//
// A window goes into date arithmetic on the render path, so `Number("x")` is
// not a wrong figure — it is `new Date(NaN).toISOString()`, which throws and
// takes the sheet down with it. It also goes to the server, which refuses a
// window it cannot answer for. So anything that is not a number from one to
// the most the sheet offers falls back to what the sheet asked for, and a
// fraction is cut to its whole number.
//
// Handed the parameter's value rather than its name, so each screen's read of
// the address is written where the route table's check can see it.
export function boundedAsked(asked: string | null, most: number, fallback: number): number {
  if (asked === null) return fallback;
  const n = Number(asked);
  if (!Number.isFinite(n) || n < 1 || n > most) return fallback;
  return Math.floor(n);
}

// daysAsked is the window in days the address asks for.
export function daysAsked(params: URLSearchParams, fallback: number): number {
  return boundedAsked(params.get("days"), LONGEST, fallback);
}

// windowStart is when a window began, as the date the lists and the audit log
// take. Beside the reader of the number rather than in each sheet, so a figure
// and the list it opens ask the same question.
export function windowStart(days: number): string {
  return new Date(Date.now() - days * DAY_MS).toISOString().slice(0, 10);
}

// wordsFor is what one window is called, wherever it is named.
export function wordsFor(days: number): string {
  if (days >= LONGEST) return "everything";
  if (days === 730) return "two years";
  if (days === 365) return "a year";
  return `${days} days`;
}

// coveringWords is the same window as the phrase a sheet's heading takes.
export function coveringWords(days: number): string {
  if (days >= LONGEST) return "everything";
  if (days === 730) return "the last two years";
  if (days === 365) return "the last year";
  return `the last ${days} days`;
}

// weeksWords is what a window counted in weeks is called, by the same rule.
export function weeksWords(weeks: number): string {
  if (weeks === 104) return "two years";
  if (weeks === 52) return "a year";
  return `${weeks} weeks`;
}

// monthsWords is what a window counted in calendar months is called, by the
// same rule.
function monthsWords(months: number): string {
  if (months === 24) return "two years";
  if (months === 12) return "a year";
  return `${months} months`;
}

// The windows a trend is asked over, by step, with each step's default. Two
// years is the longest the server answers for in any; a month's default is
// the catalog's window.
const TREND_DAYS = [14, 30, 90, 365, 730] as const;
export const TREND_WEEKS = [4, 13, 26, 52, 104] as const;
const TREND_MONTHS = [3, 6, 12, 24] as const;
export const MOST_DAYS = 730;
export const MOST_WEEKS = 104;
export const MOST_MONTHS = 24;
const FIRST_DAYS = 30;
export const FIRST_WEEKS = 13;

// A period is two dates rather than a rolling window, because a window ending
// today cannot say "last financial year" — which is the question an auditor
// asks and the one a quarterly review is written from.

// The shape a date has in the address. Checked rather than trusted, for the
// reason the window is: it reaches date arithmetic on the render path and the
// server, and an edited address is the ordinary way a wrong one arrives.
const DAY = /^\d{4}-\d{2}-\d{2}$/;

// Asked is a period somebody asked for. Either side may be missing: a start
// with no end runs to now, and an end with no start runs from the beginning.
//
// Both days are in it, the way a person reads "2026-01-01 to 2026-03-31". The
// server takes an end that is not itself in the period, so what is sent is
// the day after the last one picked.
export type Asked = { from: string; to: string };

// endExclusive is the day after a period's last day, which is the end the
// server and every list take. Nothing where the period has no end.
export function endExclusive(day: string): string {
  if (day === "") return "";
  const next = new Date(`${day}T00:00:00Z`);
  next.setUTCDate(next.getUTCDate() + 1);
  return next.toISOString().slice(0, 10);
}

// calendarDay is a day as the address names it, or nothing where it names no
// day on the calendar. A parser rolls a day past the end of its month into the
// next month rather than refusing it, and the day after that is what reaches
// the server.
export function calendarDay(value: string): string {
  if (!DAY.test(value)) return "";
  const named = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(named.getTime()) || named.toISOString().slice(0, 10) !== value) return "";
  return value;
}

// periodAsked is the period the address asks for, or neither date.
export function periodAsked(params: URLSearchParams): Asked {
  const kept = (name: string) => calendarDay(params.get(name) ?? "");
  const from = kept("from");
  const to = kept("to");
  // A period that ends before it starts holds nothing, and the server refuses
  // it. Dropped here so the sheet asks a question that can be answered rather
  // than drawing an error somebody has to read to understand. One that starts
  // and ends on the same day is that day.
  if (from !== "" && to !== "" && from > to) return { from: "", to: "" };
  return { from, to };
}

// stated says whether a period was asked for at all.
export function stated(period: Asked): boolean {
  return period.from !== "" || period.to !== "";
}

// asked is what a report is sent: the period where there is one, and the
// rolling window otherwise. The two are ways of saying the same thing and the
// server refuses both together.
export function asked(period: Asked, days: number): { from?: string; to?: string; days?: number } {
  // A sheet with no default window asks for none. Zero is not a window the
  // server can answer for — it carries a minimum of one — so it is left out
  // rather than sent and refused.
  if (!stated(period)) return days > 0 ? { days } : {};
  return {
    ...(period.from ? { from: period.from } : {}),
    ...(period.to ? { to: endExclusive(period.to) } : {}),
  };
}

// coveringPeriod is what a sheet's heading calls the stretch it covers.
export function coveringPeriod(period: Asked, days: number): string {
  if (!stated(period)) return coveringWords(days);
  if (period.from === "") return `everything up to ${period.to}`;
  if (period.to === "") return `${period.from} onwards`;
  return `${period.from} to ${period.to}`;
}

// PeriodPicker writes two dates into the address beside the window picker, so
// a sheet somebody sends carries the stretch they were reading.
export function PeriodPicker({ period }: { period: Asked }) {
  const [params, setParams] = useSearchParams();
  const set = (name: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value === "") next.delete(name);
    else next.set(name, value);
    // The two ways of saying when cannot travel together, so naming dates
    // drops the window rather than sending a request the server refuses.
    if (value !== "") next.delete("days");
    setParams(next);
  };
  return (
    <div className="controls">
      <label>
        From <input type="date" value={period.from} onChange={(e) => set("from", e.target.value)} />
      </label>
      <label>
        To <input type="date" value={period.to} onChange={(e) => set("to", e.target.value)} />
      </label>
      {stated(period) && (
        <button
          type="button"
          onClick={() => {
            const next = new URLSearchParams(params);
            next.delete("from");
            next.delete("to");
            setParams(next);
          }}
        >
          Clear
        </button>
      )}
    </div>
  );
}

// Segments offers a few whole numbers as one control and writes the one picked
// into the address, so a sheet somebody sends carries what they were looking
// at. Zero is the sheet's own default and leaves the parameter off. What
// `clears` names goes when a number is picked.
export function Segments({
  label,
  param,
  offered,
  chosen,
  words,
  clears = [],
}: {
  label: string;
  param: string;
  offered: readonly number[];
  chosen: number;
  words: (n: number) => string;
  clears?: readonly string[];
}) {
  const [params, setParams] = useSearchParams();
  return (
    <div className="seg" role="group" aria-label={label}>
      {offered.map((n) => (
        <button
          key={n}
          type="button"
          aria-pressed={chosen === n}
          onClick={() => {
            const next = new URLSearchParams(params);
            if (n === 0) next.delete(param);
            else next.set(param, String(n));
            for (const name of clears) next.delete(name);
            setParams(next);
          }}
        >
          {words(n)}
        </button>
      ))}
    </div>
  );
}

// WindowPicker is the window in days a sheet covers. The two ways of saying
// when cannot travel together, so naming a window drops the period as naming
// dates drops the window.
export function WindowPicker({ offered, days }: { offered: readonly number[]; days: number }) {
  return (
    <div className="controls">
      <Segments
        label="Window"
        param="days"
        offered={offered}
        chosen={days}
        words={wordsFor}
        clears={["from", "to"]}
      />
    </div>
  );
}

// The window a report sheet covers, read once from its address: the rolling
// days with the sheet's own default, the period named instead, and what the
// sheet is sent for whichever was asked.
export function useSheetWindow(fallback: number) {
  const [params, setParams] = useSearchParams();
  const days = daysAsked(params, fallback);
  const period = periodAsked(params);
  return { params, setParams, days, period, when: asked(period, days) };
}

// The step a trend sheet is drawn in, as the address names it: daily unless
// it says weekly or monthly.
function stepAsked(params: URLSearchParams): TrendStep {
  const asked = params.get("step");
  return asked === "week" || asked === "month" ? asked : "day";
}

// A trend sheet's step and window read from its address: each step's window
// bounded by its most, a month's starting on the catalog's window, with the
// periods asked, the words the window is called by, and whether it is known.
export function useTrendWindow(params: URLSearchParams) {
  const units = useStepUnits();
  const step = stepAsked(params);
  const days = boundedAsked(params.get("days"), MOST_DAYS, FIRST_DAYS);
  const weeks = boundedAsked(params.get("weeks"), MOST_WEEKS, FIRST_WEEKS);
  const months = boundedAsked(
    params.get("months"),
    MOST_MONTHS,
    stepLast("month", units) ?? MOST_MONTHS,
  );
  const last = step === "day" ? days : step === "week" ? weeks : months;
  const said =
    step === "day" ? wordsFor(days) : step === "week" ? weeksWords(weeks) : monthsWords(months);
  return { step, days, weeks, months, last, said, ready: step !== "month" || stepReady(units) };
}

// The step the sheet is drawn in, carried in the address.
function StepSegments({ step }: { step: TrendStep }) {
  const [params, setParams] = useSearchParams();
  const pick = (picked: TrendStep) => {
    const next = new URLSearchParams(params);
    if (picked === "day") next.delete("step");
    else next.set("step", picked);
    next.delete("days");
    next.delete("weeks");
    next.delete("months");
    setParams(next);
  };
  const offered: [TrendStep, string][] = [
    ["day", "Daily"],
    ["week", "Weekly"],
    ["month", "Monthly"],
  ];
  return (
    <div className="seg" role="group" aria-label="Step">
      {offered.map(([each, label]) => (
        <button key={each} type="button" aria-pressed={step === each} onClick={() => pick(each)}>
          {label}
        </button>
      ))}
    </div>
  );
}

// TrendWindow is a trend sheet's step and window, daily unless weekly or
// monthly is picked, with the words the window is called by.
export function TrendWindow({
  step,
  days,
  weeks,
  months,
}: {
  step: TrendStep;
  days: number;
  weeks: number;
  months: number;
}) {
  return (
    <>
      <StepSegments step={step} />
      {step === "day" ? (
        <Segments label="Window" param="days" offered={TREND_DAYS} chosen={days} words={wordsFor} />
      ) : step === "week" ? (
        <Segments
          label="Window"
          param="weeks"
          offered={TREND_WEEKS}
          chosen={weeks}
          words={weeksWords}
        />
      ) : (
        <Segments
          label="Window"
          param="months"
          offered={TREND_MONTHS}
          chosen={months}
          words={monthsWords}
        />
      )}
    </>
  );
}
