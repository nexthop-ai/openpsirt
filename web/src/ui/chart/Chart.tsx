// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useQueries } from "@tanstack/react-query";
import type { TooltipComponentOption } from "echarts/components";
import { type ReactNode, useCallback } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { countedAt } from "../../app/routes";
import { type Answer, runText } from "../../api/chartQuery";
import type { ChartOption, Paint } from "../chartbase";
import { EChart } from "../EChart";
import { Failed } from "../Failed";
import { Loading } from "../Loading";
import { Wide } from "../Wide";
import type { Definition } from "./definition";
import { MOST_PANELS } from "../builder";
import {
  chartListable,
  countedOfHit,
  countedOfNumber,
  countedOfRange,
  drawnAt,
  type Hit,
  openedOf,
  rangeListable,
} from "./counted";
import { heightOf, kindOf, numbersOf, optionOf, seriesIdOf, seriesOf, timeSeries } from "./draw";
import { panelCount } from "./multiples";
import { countWords, tableOf } from "./table";

// The one way a chart is drawn, on a screen and in the builder alike: a
// definition's queries asked, and their answers drawn as it says.

// The answers to a definition's queries, each asked as its text.
export function useAnswers(
  definition: Definition,
  enabled = true,
): {
  answers: Answer[] | undefined;
  pending: boolean;
  error: unknown;
  isPending: boolean;
  isError: boolean;
} {
  const asked = useQueries({
    queries: definition.layers.map((layer) => ({
      queryKey: ["query", "text", layer.q],
      queryFn: () => runText(layer.q),
      enabled,
      retry: false,
    })),
  });
  const failed = asked.find((each) => each.isError);
  const answers = asked.every((each) => each.isSuccess)
    ? asked.map((each) => each.data as Answer)
    : undefined;
  return {
    answers,
    pending: asked.some((each) => each.isPending),
    error: failed?.error,
    isPending: asked.some((each) => each.isPending),
    isError: !!failed,
  };
}

// What a chart shows, for a screen reader: each series and its last count.
function chartLabel(definition: Definition, answers: Answer[]): string {
  const named = answers
    .flatMap((answer, i) => seriesOf(answer, i))
    .map((each) => `${each.label} ${countWords(each.values.at(-1))}`);
  return `${definition.display.title ?? "Chart"}: ${named.join(", ")}`;
}

// An option whose readout ends saying a click lists what a mark counts, and
// where a range can be dragged, that too.
function hinted(option: ChartOption, ranges: boolean): ChartOption {
  const tooltip = option.tooltip as TooltipComponentOption | undefined;
  const said = tooltip?.formatter;
  if (typeof said !== "function") return option;
  const hint = `<div class="tip-hint">${ranges ? "Click or drag to list" : "Click to list"}</div>`;
  // Called as ECharts calls the readout, whatever it passes.
  const own = said as (...args: unknown[]) => unknown;
  const formatter = ((...args: unknown[]) => {
    const out = own(...args);
    return typeof out === "string" && out !== "" ? out + hint : out;
  }) as typeof said;
  return { ...option, tooltip: { ...tooltip, formatter } };
}

// A definition drawn over its answers: a chart, or numbers, or nothing where
// its type is a table alone.
export function DefinedChart({
  definition,
  answers,
}: {
  definition: Definition;
  answers: Answer[];
}) {
  const navigate = useNavigate();
  const picks = chartListable(definition, answers);
  const ranges = picks && rangeListable(definition, answers);
  const build = useCallback(
    (paint: Paint, paper: boolean, width: number) => {
      const option = optionOf(definition, answers, paint, paper, width) ?? {};
      return picks && !paper ? hinted(option, ranges) : option;
    },
    [definition, answers, picks, ranges],
  );
  // The list opened links back to this screen as it stands.
  const location = useLocation();
  const back = location.pathname + location.search;
  const pick = useCallback(
    (hit: Hit) => {
      const counted = countedOfHit(definition, answers, hit);
      if (counted) {
        navigate(countedAt(counted, back), {
          state: openedOf(definition, answers, counted, drawnAt(definition, answers, hit)),
        });
      }
    },
    [definition, answers, navigate, back],
  );
  // A range is the first and last period any series inside it draws.
  const range = useCallback(
    (hits: Hit[]) => {
      const all = timeSeries(definition, answers);
      const periods = hits
        .flatMap(
          (hit) =>
            all.find((each) => seriesIdOf(each) === hit.seriesId)?.periods[hit.dataIndex] ?? [],
        )
        .sort();
      const counted = countedOfRange(definition, answers, periods[0] ?? "", periods.at(-1) ?? "");
      if (counted) {
        navigate(countedAt(counted, back), { state: openedOf(definition, answers, counted) });
      }
    },
    [definition, answers, navigate, back],
  );
  const first = answers[0];
  if (!first || (first.rows ?? []).length === 0) {
    return <p className="reading">Nothing to count.</p>;
  }
  const kind = kindOf(definition.layers[0]?.show ?? "", first);
  if (kind === "table") return null;
  if (kind === "number") {
    return (
      <div className="kpis builder-numbers">
        {numbersOf(first).map((each) => {
          const counted = countedOfNumber(definition, first, each.column);
          return (
            <div key={each.label} className="kpi">
              <span className="l">{each.label}</span>
              <span className="n">
                {counted ? (
                  <Link
                    to={countedAt(counted, back)}
                    state={openedOf(
                      definition,
                      answers,
                      counted,
                      each.value === null ? undefined : { label: each.label, count: each.value },
                    )}
                    title="List them"
                  >
                    {countWords(each.value)}
                  </Link>
                ) : (
                  countWords(each.value)
                )}
              </span>
            </div>
          );
        })}
      </div>
    );
  }
  return (
    <>
      <EChart
        build={build}
        label={chartLabel(definition, answers)}
        height={heightOf(definition, answers)}
        {...(picks ? { onPick: pick } : {})}
        {...(ranges ? { onRange: range } : {})}
      />
      {picks && (
        <p className="hint chart-hint noprint">
          {ranges
            ? "Click a point or bar to see what's behind it; drag across days to explain a change."
            : "Click a point or bar to see what's behind it."}
        </p>
      )}
      {kind === "multiples" && panelCount(first) > MOST_PANELS && (
        <p className="hint">
          Showing the first {MOST_PANELS} panels. The table and downloads have the rest.
        </p>
      )}
    </>
  );
}

// The most rows a table draws; the files hold every one.
const ROWS_SHOWN = 500;

// A definition's answers as one table, every heading from its queries.
export function DefinedTable({
  definition,
  answers,
  name,
}: {
  definition: Definition;
  answers: Answer[];
  name: string;
}) {
  const location = useLocation();
  const table = tableOf(definition, answers, location.pathname + location.search);
  return (
    <>
      <Wide>
        <table aria-label={name}>
          <thead>
            <tr>
              {table.headings.map((heading, i) => (
                <th key={i} className={heading.count ? "num" : undefined}>
                  {heading.said}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {table.rows.slice(0, ROWS_SHOWN).map((row, i) => (
              <tr key={i}>
                {row.map((cell, at) => (
                  <td key={at} className={cell.count ? "num" : undefined}>
                    {cell.to ? (
                      <Link to={cell.to} state={cell.state}>
                        {cell.said}
                      </Link>
                    ) : (
                      cell.said
                    )}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </Wide>
      {answers.map(
        (answer, i) =>
          answer.truncated && (
            <p key={i} className="hint">
              Only the first {answer.notes.limit?.toLocaleString()} groups.
            </p>
          ),
      )}
      {table.rows.length > ROWS_SHOWN && (
        <p className="hint">
          Showing {ROWS_SHOWN} of {table.rows.length.toLocaleString()} rows. Downloads have them
          all.
        </p>
      )}
    </>
  );
}

// A definition asked and drawn where it is enabled: its chart or table, or
// what failed, with what a screen says beneath it from the same answers.
export function Charted({
  definition,
  enabled = true,
  what,
  table,
  children,
}: {
  definition: Definition;
  enabled?: boolean;
  // What failed, said where a query could not be read.
  what: string;
  // The table's name, where the definition is shown as a table.
  table?: string;
  children?: (answers: Answer[]) => ReactNode;
}) {
  const { answers, error } = useAnswers(definition, enabled);
  if (error) return <Failed error={error} what={what} />;
  if (!answers) return <Loading />;
  return (
    <>
      {table ? (
        <DefinedTable definition={definition} answers={answers} name={table} />
      ) : (
        <DefinedChart definition={definition} answers={answers} />
      )}
      {children?.(answers)}
    </>
  );
}
