// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Answer } from "../../api/chartQuery";
import { type BarResult, barsOption } from "../bars";
import { type ChartType, MOST_PANELS } from "../builder";
import {
  type ChartOption,
  type Paint,
  type Series,
  AS_DATED,
  EDGES,
  barSpan,
  countAxis,
  datesClear,
  datesWritten,
  dayAxis,
  dayOf,
  flowAxis,
  frame,
  markRules,
  monthsPlaced,
  roundTicks,
  tickWords,
  zoom,
  encoded,
} from "../chartbase";
import { CHANGED, CHANGED_SAID, changesAt } from "./changes";
import { result } from "../result";
import { type RingResult, ringOption } from "../ring";
import { COLORS as BAND_COLORS } from "../severities";
import type { StackPart } from "../stack";
import {
  type Definition,
  type Display,
  type SeriesDisplay,
  labelOf,
  styleOf,
  token,
} from "./definition";
import {
  heatOption,
  heatHeight,
  heatOf,
  multiplesHeight,
  multiplesOption,
  panelCount,
} from "./multiples";

// Every chart a screen or the builder draws, from its definition and the
// answers to its queries. One function, so a chart opened in the builder is
// the chart the screen drew. Pure: each drawing is tested without a screen.

// The colors a series takes where the display names none: the severity
// bands and the moves by their own, anything else the series tokens in turn.
// eslint-disable-next-line no-restricted-syntax -- keyed on query values, which have no generated union
const VALUE_COLORS: Record<string, string> = {
  ...BAND_COLORS,
  new: "var(--sev-high)",
  returned: "var(--sev-critical)",
  fixed: "var(--ok)",
  dismissed: "var(--wait)",
  opened: "var(--sev-high)",
};

const PALETTE = [
  "var(--series-1)",
  "var(--series-2)",
  "var(--series-3)",
  "var(--series-4)",
  "var(--series-5)",
  "var(--series-6)",
  "var(--series-7)",
  "var(--series-8)",
];

// One series a chart draws or tabulates: its key, the words it is named by,
// the layer it came from, and a value a period, null where the answer could
// not say.
export type Drawn = {
  key: string;
  label: string;
  layer: number;
  // The column it is read from, and the value of the breakdown it is, where
  // it is one.
  column: string;
  value: string | null;
  periods: string[];
  values: (number | null)[];
};

// The id a drawn series is given on the chart, which a click names it by.
export function seriesIdOf(drawn: Pick<Drawn, "layer" | "key">): string {
  return `${drawn.layer}:${drawn.key}`;
}

type Column = NonNullable<Answer["columns"]>[number];

// A cell as the words a legend and an axis name it by.
function words(cell: unknown): string {
  return cell === null || cell === undefined ? "" : String(cell);
}

// Whether an answer runs over periods: its first column is the period.
export function overTime(answer: Answer): boolean {
  return !!answer.query?.every && answer.query.every.last !== 1;
}

// The words a breakdown's value is shown by.
function valueLabel(column: Column | undefined, value: string): string {
  return labelOf(column, value);
}

// A count in an answer's last row, by its column's name; nothing where the
// answer holds no such count or no row.
export function lastCount(answer: Answer | undefined, name: string): number | null {
  const at = (answer?.columns ?? []).findIndex((column) => column.name === name);
  const cell = answer?.rows?.at(-1)?.[at];
  return at >= 0 && typeof cell === "number" ? cell : null;
}

// Whether any answer counts anything above zero.
export function countsAnything(answers: Answer[]): boolean {
  return answers.some((answer) => {
    const columns = answer.columns ?? [];
    return (answer.rows ?? []).some((row) =>
      (row ?? []).some(
        (cell, i) => columns[i]?.kind === "count" && typeof cell === "number" && cell > 0,
      ),
    );
  });
}

// An answer's series: one a count where nothing breaks it down, and one a
// value of the first breakdown and count otherwise, named by its labels. A
// period's value is null where the answer says null, and zero where it holds
// no row for that series.
export function seriesOf(answer: Answer, layer: number): Drawn[] {
  const columns = answer.columns ?? [];
  const timed = !!answer.query?.every;
  const measures = columns.flatMap((column, i) => (column.kind === "count" ? [i] : []));
  const breakdowns = columns.flatMap((column, i) =>
    column.kind !== "count" && !(timed && i === 0) ? [i] : [],
  );
  const rows = answer.rows ?? [];
  const periods = timed ? [...new Set(rows.map((row) => words(row?.[0])))].sort() : [""];
  const step = new Map(periods.map((period, i) => [period, i]));
  const first = breakdowns[0];
  const several = measures.length > 1;
  const out = new Map<string, Drawn>();
  for (const row of rows) {
    const value = first === undefined ? null : words(row?.[first]);
    for (const m of measures) {
      const column = columns[m];
      const name = column?.name ?? "";
      const label = column?.label || name;
      const key = value === null ? name : several ? `${value}:${name}` : value;
      const drawn = out.get(key) ?? {
        key,
        label:
          value === null
            ? label
            : several
              ? `${valueLabel(columns[first ?? -1], value)} · ${label}`
              : valueLabel(columns[first ?? -1], value),
        layer,
        column: name,
        value,
        periods,
        values: periods.map(() => 0),
      };
      out.set(key, drawn);
      const at = step.get(timed ? words(row?.[0]) : "") ?? 0;
      const cell = row?.[m];
      const held = drawn.values[at];
      drawn.values[at] =
        cell === null || cell === undefined
          ? null
          : typeof cell === "number"
            ? (held ?? 0) + cell
            : (held ?? 0);
    }
  }
  return [...out.values()];
}

// The color a series is drawn in: the display's, its value's or column's
// own, or the next series token.
function colorOf(drawn: Drawn, style: SeriesDisplay, at: number): string {
  if (style.color) return token(style.color);
  return (
    VALUE_COLORS[drawn.value ?? drawn.column] ??
    VALUE_COLORS[drawn.key] ??
    PALETTE[at % PALETTE.length] ??
    "var(--accent)"
  );
}

// A series' values as a running total from the first period. A null adds
// nothing and is drawn as a gap.
function runningOf(values: (number | null)[]): (number | null)[] {
  let sum = 0;
  return values.map((value) => {
    if (value === null) return null;
    sum += value;
    return sum;
  });
}

// What a mark says on a period: each marked series counting anything there,
// with its count.
function markWords(marked: Drawn[], at: number): string[] {
  return marked.flatMap((each) => {
    const n = each.values[at];
    return typeof n === "number" && n > 0 ? [`${each.label}: ${n.toLocaleString()}`] : [];
  });
}

// A mark's legend entry: the labels of the series it marks, the first as
// written and the rest in lower case.
function markName(marked: Drawn[]): string {
  return marked.map((each, i) => (i === 0 ? each.label : each.label.toLowerCase())).join(" or ");
}

// The geometry of a chart of panels over time: room above the first panel for
// its legend, room above each later one for its own, each panel's height and
// the gap between them, a titled panel's room for its title, and where the
// slider sits beneath the last.
const ROOM = {
  top: 36,
  legend: 28,
  alone: 220,
  first: 180,
  flows: 70,
  panel: 130,
  gap: 16,
  title: 34,
} as const;

type Placed = { top: number; height: number; legend: number };

// Where each panel and its legend sit, and where the slider sits beneath
// them. A panel's title sits above its legend, its legend above the panel.
function placed(
  kinds: ("flows" | "plain")[],
  titled: boolean[],
): {
  panels: Placed[];
  slider: number;
  height: number;
} {
  let top = 0;
  const panels = kinds.map((kind, i) => {
    if (i > 0) top += ROOM.gap;
    if (titled[i]) top += ROOM.title;
    const legend = top;
    top += i === 0 ? ROOM.top : ROOM.legend;
    const height =
      kind === "flows"
        ? ROOM.flows
        : kinds.length === 1
          ? ROOM.alone
          : i === 0
            ? ROOM.first
            : ROOM.panel;
    const at = { top, height, legend };
    top += height;
    return at;
  });
  return { panels, slider: top + 24, height: top + 58 };
}

// The day 0 an answer notes, where it is before its first period: the chart
// starts there.
function dayZero(answers: Answer[]): number | null {
  const noted = answers.map((answer) => answer.notes?.day_0).find((day) => !!day);
  return noted ? dayOf(noted) : null;
}

// The days each series' periods end on, each period as its day.
function daysOf(drawn: Drawn): number[] {
  return drawn.periods.map((period) => dayOf(period));
}

// Series with those the display orders first, in its order, then the rest
// as the answers give them.
function ordered(all: Drawn[], order: string[] | undefined): Drawn[] {
  if (!order || order.length === 0) return all;
  const at = (drawn: Drawn) => {
    const i = order.indexOf(drawn.key);
    return i < 0 ? order.length : i;
  };
  return all
    .map((drawn, i) => ({ drawn, i }))
    .sort((a, b) => a.drawn.layer - b.drawn.layer || at(a.drawn) - at(b.drawn) || a.i - b.i)
    .map((each) => each.drawn);
}

// The series a definition draws over time: every answer's, from the first
// period counting anything where the display starts there.
export function timeSeries(definition: Definition, answers: Answer[]): Drawn[] {
  const all = ordered(
    answers.flatMap((answer, i) => seriesOf(answer, i)),
    definition.display.order,
  );
  if (!definition.display.fromFirst) return all;
  const counting = all.flatMap((drawn) =>
    drawn.periods.filter((_, i) => (drawn.values[i] ?? 0) !== 0),
  );
  const first = counting.sort()[0];
  if (first === undefined) return all.map((drawn) => ({ ...drawn, periods: [], values: [] }));
  return all.map((drawn) => {
    const from = drawn.periods.findIndex((period) => period >= first);
    const at = from < 0 ? drawn.periods.length : from;
    return { ...drawn, periods: drawn.periods.slice(at), values: drawn.values.slice(at) };
  });
}

// The y axis of a panel fitted to what it spans, so a flat count reads as
// flat rather than as a line pinned to the floor: round ticks inside it.
function fitted(values: number[], paint: Paint): object {
  const hiAt = Math.max(1, ...values);
  const loAt = Math.min(hiAt, ...values);
  const pad = Math.max(1, (hiAt - loAt) * 0.15);
  const lo = Math.max(0, loAt - pad);
  const hi = hiAt + pad;
  const ticks = roundTicks(lo, hi, 3);
  const said = tickWords(ticks);
  return {
    min: lo,
    max: hi,
    axisTick: { show: false, customValues: ticks },
    axisLabel: {
      customValues: ticks,
      color: paint("var(--faint)"),
      fontFamily: paint("var(--mono)"),
      fontSize: 9.5,
      formatter: (value: number | string) =>
        said[ticks.indexOf(Number(value))] ?? Number(value).toLocaleString(),
    },
  };
}

// A chart over time: each layer's series in the panel the layer or the
// series' display names, the marked series as rules, the projection dotted
// from today, each panel on its own y axis and every panel on one time axis.
function timeOption(
  definition: Definition,
  answers: Answer[],
  paint: Paint,
  paper = false,
): ChartOption {
  const { display } = definition;
  const layers = definition.layers;
  const all = timeSeries(definition, answers);
  const marks = new Set(display.marks ?? []);
  const marked = all.filter((drawn) => marks.has(drawn.key));
  const shown = all.filter((drawn) => !marks.has(drawn.key) && !styleOf(display, drawn.key).hidden);
  const panelOf = (drawn: Drawn) =>
    styleOf(display, drawn.key).panel ?? layers[drawn.layer]?.panel ?? 0;
  const count = Math.max(1, ...shown.map((drawn) => panelOf(drawn) + 1));
  const periods = [...new Set(all.flatMap((drawn) => drawn.periods))].sort();
  const changed = display.changes ? changesAt(answers, periods) : new Map<string, string[]>();
  const months = answers.some((answer) => answer.query?.every?.unit === "month");
  const allDays = [...new Set(all.flatMap(daysOf))].sort((a, b) => a - b);
  const { at, placing } = months
    ? monthsPlaced(allDays)
    : { at: (day: number) => day, placing: AS_DATED };
  const days = allDays.map(at);
  const kinds = Array.from({ length: count }, (_, i) =>
    shown.some((drawn) => panelOf(drawn) === i && styleOf(display, drawn.key).below)
      ? ("flows" as const)
      : ("plain" as const),
  );
  const titled = kinds.map((_, i) => !!display.panels?.[i]?.title);
  const room = placed(kinds, titled);

  // The projection: from the answer of the layer projecting, its points from
  // today, drawn in its count's color in that count's panel.
  const projecting = answers.findIndex((answer) => !!answer.projection);
  const projection = projecting < 0 ? undefined : answers[projecting]?.projection;
  const projectedKey = projection?.measure ?? "";
  const projectedDrawn = shown.find(
    (drawn) => drawn.layer === projecting && drawn.key === projectedKey,
  );
  const points = (projection?.points ?? []).map((point): [number, number] => [
    at(dayOf(point.at)),
    point.count,
  ]);
  const reached = projection?.targets?.[0]?.reached_on;
  const end = points.at(-1)?.[0] ?? null;
  const besides = end !== null && reached && dayOf(reached) === end ? [end] : [];

  // The span: from day 0 or the first period, to the last or the line's end,
  // with room for a bar on each side where anything is drawn as one.
  const zero = dayZero(answers);
  const spanDays = [
    ...(zero !== null ? [at(zero)] : []),
    ...days.filter((day) => zero === null || day > at(zero)),
  ];
  const anyBars = layers.some((layer) => barred(layer.show));
  const span =
    anyBars || days.length === 1
      ? barSpan(spanDays)
      : { min: spanDays[0] ?? 0, max: spanDays.at(-1) ?? 0 };
  const max = Math.max(span.max, end ?? span.max);

  // One y axis a panel and layer: a panel's first layer on the left, any
  // further one on the right.
  const axes: { panel: number; layer: number }[] = [];
  for (let panel = 0; panel < count; panel++) {
    const held = [...new Set(shown.filter((d) => panelOf(d) === panel).map((d) => d.layer))];
    for (const layer of held.length > 0 ? held : [0]) axes.push({ panel, layer });
  }
  const axisOf = (panel: number, layer: number) =>
    Math.max(
      0,
      axes.findIndex((axis) => axis.panel === panel && axis.layer === layer),
    );

  const series: Series[] = [];
  let colored = 0;
  // A later layer's breakdown values take the series tokens nothing drew
  // before them, never their own colors: a move "new" shares high's.
  const used = new Set<string>();
  const colorFor = (drawn: Drawn, style: SeriesDisplay) => {
    const at = colored++;
    const own =
      drawn.layer > 0 && drawn.value !== null && !style.color
        ? (PALETTE.find((each) => !used.has(each)) ?? colorOf(drawn, style, at))
        : colorOf(drawn, style, at);
    used.add(own);
    return own;
  };
  for (let panel = 0; panel < count; panel++) {
    // A line with nothing in any period is left out, but a panel's first:
    // a band nothing is rated is no line at zero.
    const here = shown.filter(
      (drawn, i, all) =>
        panelOf(drawn) === panel &&
        (all.findIndex((each) => panelOf(each) === panel) === i ||
          barred(layers[drawn.layer]?.show) ||
          drawn.values.some((value) => (value ?? 0) !== 0)),
    );
    const labelled = here.some((drawn) => styleOf(display, drawn.key).end);
    let ends = 0;
    for (const drawn of here) {
      const style = styleOf(display, drawn.key);
      // A running total is a level, so it is a line whatever its query is
      // drawn as.
      const show = style.running ? "lines" : layers[drawn.layer]?.show || "lines";
      const color = paint(colorFor(drawn, style));
      const values = style.running ? runningOf(drawn.values) : drawn.values;
      const side = style.below ? -1 : 1;
      const data = values.map((value, i) => [
        at(dayOf(drawn.periods[i] ?? "")),
        value === null ? null : side * value,
      ]);
      const placedOn = { xAxisIndex: panel, yAxisIndex: axisOf(panel, drawn.layer) };
      if (barred(show)) {
        series.push(
          kinds[panel] === "flows"
            ? {
                type: "bar",
                id: seriesIdOf(drawn),
                name: drawn.label,
                ...placedOn,
                stack: style.below ? "out" : "in",
                barGap: "-100%",
                barMaxWidth: 10,
                color,
                data,
              }
            : {
                type: "bar",
                id: seriesIdOf(drawn),
                name: drawn.label,
                ...placedOn,
                ...(show === "stacked" ? { stack: `layer${drawn.layer}` } : {}),
                barMaxWidth: 12,
                color,
                data,
              },
        );
        continue;
      }
      const stacked = show === "area";
      const width = stacked
        ? 1
        : style.line === "dashed" || style.line === "dotted"
          ? 1.5
          : style.end
            ? 2
            : labelled
              ? 1.25
              : 1.5;
      const tip = {
        show: true,
        color,
        fontWeight: 600 as const,
        fontSize: 11,
        formatter: (point: { value?: unknown }) =>
          `${(Array.isArray(point.value) ? Number(point.value[1]) : 0).toLocaleString()} ${drawn.label.toLowerCase()}`,
      };
      const endLabel = !style.end
        ? {}
        : style.running
          ? { endLabel: tip, labelLayout: { moveOverlap: "shiftY" as const } }
          : {
              endLabel: {
                ...tip,
                align: "right" as const,
                offset: ends++ === 0 ? [-6, -14] : [-6, 12],
              },
            };
      series.push({
        type: "line",
        id: seriesIdOf(drawn),
        // A click on the line or its area opens what it counts, as one on a
        // point does.
        triggerEvent: true,
        showSymbol: drawn.periods.length === 1,
        symbolSize: 5,
        color,
        lineStyle: {
          width,
          ...(style.line ? { type: style.line } : {}),
          color,
        },
        name: drawn.label,
        ...placedOn,
        ...(panel === 0 && style.end && !style.line ? { z: 3 } : {}),
        // The accent fills with its own soft tint, as a lone total reads.
        ...(stacked
          ? {
              stack: `layer${drawn.layer}`,
              areaStyle:
                style.color === "accent"
                  ? { color: paint("var(--accent-soft)"), opacity: 1 }
                  : { color, opacity: 0.5 },
            }
          : {}),
        data,
        ...endLabel,
      } as Series);
    }
    if (projection && panel === (projectedDrawn ? panelOf(projectedDrawn) : 0)) {
      const color = projectedDrawn
        ? paint(colorOf(projectedDrawn, styleOf(display, projectedDrawn.key), 0))
        : paint("var(--ink)");
      series.push({
        type: "line",
        showSymbol: false,
        symbolSize: 5,
        color,
        lineStyle: { width: 1.5, type: "dotted", color },
        name: projection.label,
        xAxisIndex: panel,
        yAxisIndex: axisOf(panel, projecting),
        data: points,
      });
    }
    if (panel === 0 && marked.length > 0) {
      series.push(markRules(markName(marked), 0, markedDays(marked).map(at), paint));
    }
    if (panel === 0 && changed.size > 0) {
      series.push(
        markRules(
          CHANGED,
          0,
          [...changed.keys()].map((period) => at(dayOf(period))),
          paint,
        ),
      );
    }
  }

  // What hover adds on a period: what its marks and changes say.
  const said = new Map<number, string[]>();
  for (const [period, lines] of changed) {
    const day = at(dayOf(period));
    said.set(day, [...(said.get(day) ?? []), ...lines]);
  }
  for (const each of marked) {
    each.periods.forEach((period, i) => {
      const lines = markWords([each], i);
      if (lines.length === 0) return;
      const day = at(dayOf(period));
      said.set(day, [...(said.get(day) ?? []), ...lines]);
    });
  }

  // One scale for both sides of a flows panel's zero line, so a period's in
  // and out compare.
  const flowMost = (panel: number) => {
    const up = new Map<string, number>();
    const down = new Map<string, number>();
    for (const drawn of shown.filter((each) => panelOf(each) === panel)) {
      const side = styleOf(display, drawn.key).below ? down : up;
      drawn.periods.forEach((period, i) =>
        side.set(period, (side.get(period) ?? 0) + (drawn.values[i] ?? 0)),
      );
    }
    return Math.max(1, ...up.values(), ...down.values());
  };

  const titles = display.panels
    ?.map((each, i) =>
      each.title && room.panels[i]
        ? {
            text: each.title,
            top: room.panels[i].legend - 26,
            left: 0,
            textStyle: { fontSize: 12, fontWeight: 600 as const, color: paint("var(--ink)") },
          }
        : null,
    )
    .filter((each) => each !== null);
  // Days placed to scale in time, as build dates are, write the dates clear
  // of each other; calendar periods write every few.
  const dates = answers.some((answer) => answer.query?.every?.column === "built_at")
    ? datesClear(days, span.min, max)
    : datesWritten(days, besides);
  const right = EDGES.right + 48 * Math.max(0, axes.length - count);
  const base = frame(
    paint,
    room.panels[0]?.top ?? ROOM.top,
    paper,
    (day) => said.get(Number(day)) ?? [],
    placing,
  );
  // The changes' entry says on hover what a change is.
  const told =
    changed.size > 0
      ? {
          tooltip: {
            show: true,
            formatter: (entry: { name?: string }) =>
              encoded(entry.name === CHANGED ? CHANGED_SAID : (entry.name ?? "")),
          },
        }
      : {};
  // Each panel of several has its own legend, one line just above it holding
  // that panel's series and marks; toggling an entry hides its series in
  // whichever legend it sits.
  const legend =
    count > 1
      ? room.panels.map((panel, i) => ({
          ...(base.legend as object),
          orient: "horizontal" as const,
          top: panel.legend,
          data: [
            ...new Set(
              series.filter((each) => each.xAxisIndex === i).map((each) => String(each.name ?? "")),
            ),
          ],
          ...told,
        }))
      : { ...(base.legend as object), top: room.panels[0]?.legend ?? 0, ...told };
  return {
    ...base,
    legend,
    ...(titles && titles.length > 0 ? { title: titles.length === 1 ? titles[0] : titles } : {}),
    grid: room.panels.map((panel) => ({
      top: panel.top,
      height: panel.height,
      ...EDGES,
      ...(right !== EDGES.right ? { right } : {}),
      outerBoundsMode: "none" as const,
    })),
    xAxis: room.panels.map((_, i) =>
      dayAxis(i, span.min, max, i === 0 && count > 1 ? [] : dates, paint, placing),
    ),
    yAxis: axes.map((axis, i) => {
      const base =
        kinds[axis.panel] === "flows"
          ? flowAxis(axis.panel, flowMost(axis.panel), paint)
          : countAxis(axis.panel, paint);
      const first = axes.findIndex((each) => each.panel === axis.panel) === i;
      const name = display.panels?.[axis.panel]?.axis;
      const fit =
        first && kinds[axis.panel] === "plain" && display.panels?.[axis.panel]?.fit
          ? fitted(
              series
                .filter((each) => each.xAxisIndex === axis.panel && each.yAxisIndex === i)
                .flatMap((each) =>
                  (each.data as [number, number | null][]).map((point) => point[1]),
                )
                .filter((value): value is number => typeof value === "number"),
              paint,
            )
          : {};
      return {
        ...base,
        ...fit,
        ...(first
          ? {}
          : {
              position: "right" as const,
              offset: (i - axes.findIndex((each) => each.panel === axis.panel) - 1) * 48,
              splitLine: { show: false },
            }),
        ...(name && first
          ? { name, nameTextStyle: { color: paint("var(--faint)"), fontSize: 9.5 } }
          : {}),
      };
    }),
    ...(count > 1 ? { axisPointer: { link: [{ xAxisIndex: "all" }] } } : {}),
    dataZoom: zoom(
      room.panels.map((_, i) => i),
      room.slider,
      paint,
      paper,
    ),
    series,
  };
}

// Whether a type draws bars.
function barred(show: ChartType | "" | undefined): boolean {
  return show === "bars" || show === "stacked";
}

// The days a marked series counts anything on, in order, each once.
function markedDays(marked: Drawn[]): number[] {
  const days = new Set<number>();
  for (const each of marked) {
    each.periods.forEach((period, i) => {
      if ((each.values[i] ?? 0) > 0) days.add(dayOf(period));
    });
  }
  return [...days].sort((a, b) => a - b);
}

// The height of a chart over time of a definition and its answers.
function timeHeight(definition: Definition, answers: Answer[]): number {
  const { display, layers } = definition;
  const all = answers.flatMap((answer, i) => seriesOf(answer, i));
  const marks = new Set(display.marks ?? []);
  const shown = all.filter((d) => !marks.has(d.key) && !styleOf(display, d.key).hidden);
  const panelOf = (d: Drawn) => styleOf(display, d.key).panel ?? layers[d.layer]?.panel ?? 0;
  const count = Math.max(1, ...shown.map((d) => panelOf(d) + 1));
  const kinds = Array.from({ length: count }, (_, i) =>
    shown.some((d) => panelOf(d) === i && styleOf(display, d.key).below)
      ? ("flows" as const)
      : ("plain" as const),
  );
  return placed(
    kinds,
    kinds.map((_, i) => !!display.panels?.[i]?.title),
  ).height;
}

// An answer without periods as bars: a bar a value of the first breakdown, a
// part a value of the second or a count, in the colors the display names.
function barsOf(answer: Answer, display: Display): BarResult {
  return barsLaid(answer, display).bars;
}

// What a bar of a step and part counts: the values of the breakdowns naming
// its step, and the count and value of the breakdown naming its part.
type BarCells = {
  steps: Record<string, string>[];
  parts: { column: string; field?: string; value: string | null }[];
};

// Bars over an answer, with what each step and part counts, in the order
// they are drawn.
export function barsLaid(answer: Answer, display: Display): { bars: BarResult } & BarCells {
  const columns = answer.columns ?? [];
  const measures = columns.flatMap((column, i) => (column.kind === "count" ? [i] : []));
  const breakdowns = columns.flatMap((column, i) =>
    column.kind === "count" || (i === 0 && answer.query?.every) ? [] : [i],
  );
  // Every breakdown but the last names a step, joined; the last, where there
  // are two or more, names its parts.
  const stepBy = breakdowns.length > 1 ? breakdowns.slice(0, -1) : breakdowns;
  const first = stepBy[0];
  const second = breakdowns.length > 1 ? breakdowns.at(-1) : undefined;
  const steps: string[] = [];
  const stepValues: Record<string, string>[] = [];
  const parts: (StackPart & { name: string; column: string; value: string | null })[] = [];
  const cells = new Map<string, number>();
  for (const row of answer.rows ?? []) {
    const step = stepBy.map((at) => valueLabel(columns[at], words(row?.[at]))).join(" · ");
    if (!steps.includes(step)) {
      steps.push(step);
      stepValues.push(
        Object.fromEntries(stepBy.map((at) => [columns[at]?.name ?? "", words(row?.[at])])),
      );
    }
    for (const m of measures) {
      const column = columns[m];
      // A count the display keeps to the table is no part of the bars.
      if (second === undefined && styleOf(display, column?.name ?? "").hidden) continue;
      const value = second === undefined ? null : words(row?.[second]);
      const key = value === null ? (column?.name ?? "") : value;
      const label =
        value === null
          ? column?.label || column?.name || ""
          : measures.length > 1
            ? `${valueLabel(columns[second ?? -1], value)} · ${column?.label ?? ""}`
            : valueLabel(columns[second ?? -1], value);
      if (!parts.some((part) => part.name === label)) {
        const drawn: Drawn = {
          key,
          label,
          layer: 0,
          column: column?.name ?? "",
          value,
          periods: [],
          values: [],
        };
        parts.push({
          key: `p${parts.length}`,
          name: label,
          label,
          color: colorOf(drawn, styleOf(display, key), parts.length),
          column: column?.name ?? "",
          value,
        });
      }
      const cell = `${step}\u0000${label}`;
      const n = row?.[m];
      cells.set(cell, (cells.get(cell) ?? 0) + (typeof n === "number" ? n : 0));
    }
  }
  return {
    bars: result(
      [{ name: columns[first ?? -1]?.name ?? "step", type: "text" }],
      parts.map((part) => ({ name: part.key, type: "count" as const })),
      steps.map((step) => [
        step,
        ...parts.map((part) => cells.get(`${step}\u0000${part.name}`) ?? 0),
      ]),
      { parts: parts.map(({ key, label, color }) => ({ key, label, color })) },
    ),
    steps: stepValues,
    parts: parts.map((part) => ({
      column: part.column,
      field: second === undefined ? undefined : columns[second]?.name,
      value: part.value,
    })),
  };
}

// An answer with one breakdown as a ring: a slice a value holding anything,
// of the first count, labeled as the answer labels it.
export function ringOf(answer: Answer, display: Display): { ring: RingResult; parts: StackPart[] } {
  const columns = answer.columns ?? [];
  // One period is read as what is open now: its date is no breakdown.
  const by = columns.findIndex(
    (column, i) => column.kind !== "count" && !(i === 0 && answer.query?.every),
  );
  const measure = columns.findIndex((column) => column.kind === "count");
  const rows = (answer.rows ?? [])
    .map(
      (row) =>
        [
          words(row?.[by]),
          typeof row?.[measure] === "number" ? (row[measure] as number) : 0,
        ] as const,
    )
    .filter(([, n]) => n > 0);
  const parts = rows.map(([value], i) => {
    const drawn: Drawn = {
      key: value,
      label: valueLabel(columns[by], value),
      layer: 0,
      column: columns[measure]?.name ?? "",
      value,
      periods: [],
      values: [],
    };
    return { key: value, label: drawn.label, color: colorOf(drawn, styleOf(display, value), i) };
  });
  return {
    ring: result(
      [{ name: "band", type: "text" }],
      [{ name: "open", type: "count" }],
      rows.map(([value, n]) => [valueLabel(columns[by], value), n]),
      {},
    ),
    parts,
  };
}

// The totals an answer without breakdowns holds, by count.
export function numbersOf(
  answer: Answer,
): { label: string; column: string; value: number | null }[] {
  const columns = answer.columns ?? [];
  const row = answer.rows?.at(-1) ?? [];
  return columns.flatMap((column, i) =>
    column.kind === "count"
      ? [
          {
            label: column.label || column.name,
            column: column.name,
            value: typeof row[i] === "number" ? (row[i] as number) : null,
          },
        ]
      : [],
  );
}

// How a chart is drawn: over time in panels, as small multiples, over a
// breakdown as bars, a ring or a heatmap, as numbers, or as a table alone.
export type Kind = "time" | "multiples" | "bars" | "ring" | "heatmap" | "number" | "table";

// How the first query's answer is drawn, given the type picked.
export function kindOf(show: ChartType | "", answer: Answer): Kind {
  if (show === "table") return "table";
  const columns = answer.columns ?? [];
  const breakdowns =
    columns.filter((column) => column.kind !== "count").length - (answer.query?.every ? 1 : 0);
  if (overTime(answer)) return breakdowns >= 2 ? "multiples" : "time";
  if (show === "ring") return "ring";
  if (show === "heatmap") return "heatmap";
  if (show === "number") return "number";
  return "bars";
}

// The option a definition draws over its answers at a width, nothing for
// numbers and a table alone. Only the ring is laid out from the width.
export function optionOf(
  definition: Definition,
  answers: Answer[],
  paint: Paint,
  paper = false,
  width?: number,
): ChartOption | null {
  const first = answers[0];
  if (!first) return null;
  const show = definition.layers[0]?.show ?? "";
  switch (kindOf(show, first)) {
    case "time":
      return timeOption(definition, answers, paint, paper);
    case "multiples":
      return multiplesOption(first, show || "lines", definition.display, paint, paper);
    case "bars":
      return barsOption(barsOf(first, definition.display), paint, paper, show === "bars");
    case "ring": {
      const { ring, parts } = ringOf(first, definition.display);
      return ringOption(ring, paint, paper, parts, width);
    }
    case "heatmap":
      return heatOption(first, paint, paper);
    default:
      return null;
  }
}

// The height a definition draws at over its answers.
export function heightOf(definition: Definition, answers: Answer[]): number {
  const first = answers[0];
  if (!first) return 0;
  const show = definition.layers[0]?.show ?? "";
  switch (kindOf(show, first)) {
    case "time":
      return timeHeight(definition, answers);
    case "multiples":
      return multiplesHeight(Math.min(MOST_PANELS, panelCount(first)));
    case "ring":
      return RING_HEIGHT;
    case "heatmap":
      return heatHeight(heatOf(first).down.length);
    default:
      return BARS_HEIGHT;
  }
}

const RING_HEIGHT = 150;
const BARS_HEIGHT = 226;
