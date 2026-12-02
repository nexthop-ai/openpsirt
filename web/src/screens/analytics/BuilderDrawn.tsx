// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useMemo } from "react";
import type { Answer } from "../../api/chartQuery";
import { type ChartType, MOST_PANELS, multiples, type Shape } from "../../ui/builder";
import {
  type TimeLayer,
  OVER_TIME,
  barsOf,
  categoryOption,
  chartLabel,
  heatHeight,
  heatOf,
  heatOption,
  multiplesHeight,
  multiplesOption,
  numbersOf,
  panelsDrawn,
  plotted,
  ringOptionOf,
  timeOption,
} from "../../ui/builderChart";
import { BARS } from "../../ui/bars";
import type { Paint } from "../../ui/chartbase";
import { EChart } from "../../ui/EChart";
import { RING_HEIGHT } from "../../ui/ring";
import { Wide } from "../../ui/Wide";

// The first query's answer drawn as the type picked, with the layers that
// share its periods.
export function Drawn({
  first,
  show,
  shape,
  layers,
  labels,
}: {
  first: Answer;
  show: ChartType;
  shape: Shape;
  layers: TimeLayer[];
  labels: Record<string, string>;
}) {
  const label = chartLabel(show, first);
  const panels = useMemo(
    () => (multiples(shape) ? panelsDrawn(plotted(first, labels)) : null),
    [first, shape, labels],
  );
  const build = useCallback(
    (paint: Paint, paper: boolean) => {
      if (panels) {
        const months = first.query?.every?.unit === "month";
        return multiplesOption(plotted(first, labels), show, paint, paper, months);
      }
      if (shape.overTime) {
        return timeOption([{ answer: first, show, labels }, ...layers], paint, paper);
      }
      if (show === "ring") return ringOptionOf(first, paint, paper);
      if (show === "heatmap") return heatOption(first, paint, paper);
      return categoryOption(barsOf(first, labels), show === "bars", paint, paper);
    },
    [first, show, shape, layers, labels, panels],
  );
  if ((first.rows ?? []).length === 0) return <p className="reading">Nothing to count.</p>;
  if (show === "table") return null;
  if (show === "number") {
    return (
      <div className="kpis builder-numbers">
        {numbersOf(first, labels).map((each) => (
          <div key={each.label} className="kpi">
            <span className="l">{each.label}</span>
            <span className="n">{each.value.toLocaleString()}</span>
          </div>
        ))}
      </div>
    );
  }
  const height = panels
    ? multiplesHeight(panels.panels.length)
    : shape.overTime
      ? OVER_TIME.height
      : show === "ring"
        ? RING_HEIGHT
        : show === "heatmap"
          ? heatHeight(heatOf(first).down.length)
          : BARS.height;
  return (
    <>
      <EChart build={build} label={label} height={height} />
      {panels?.more && (
        <p className="hint">
          Showing the first {MOST_PANELS} panels. The table and downloads have the rest.
        </p>
      )}
    </>
  );
}

// The most rows the answer's table draws; the files hold every one.
const ROWS_SHOWN = 500;

// An answer as a table: its columns and rows as the server sent them.
export function AnswerTable({ answer, name }: { answer: Answer; name: string }) {
  const columns = answer.columns ?? [];
  const rows = answer.rows ?? [];
  return (
    <>
      <Wide>
        <table aria-label={name}>
          <thead>
            <tr>
              {columns.map((column) => (
                <th key={column.name} className={column.kind === "count" ? "num" : undefined}>
                  {column.name}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, ROWS_SHOWN).map((row, i) => (
              <tr key={i}>
                {columns.map((column, at) => (
                  <td key={column.name} className={column.kind === "count" ? "num" : undefined}>
                    {cellWords(row?.[at])}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </Wide>
      {rows.length > ROWS_SHOWN && (
        <p className="hint">
          Showing {ROWS_SHOWN} of {rows.length.toLocaleString()} rows. Downloads have them all.
        </p>
      )}
      {answer.truncated && (
        <p className="hint">Only the first {answer.notes.limit?.toLocaleString()} groups.</p>
      )}
    </>
  );
}

// A cell as written: a count with its separators, anything else as it is.
function cellWords(cell: unknown): string {
  if (typeof cell === "number") return cell.toLocaleString();
  if (cell === null || cell === undefined) return "";
  return String(cell);
}
