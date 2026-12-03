// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Answer } from "../../api/chartQuery";
import {
  COLORS,
  type Color,
  type Definition,
  type Display,
  MOST_PANELS,
  type SeriesDisplay,
  styleOf,
} from "../../ui/chart/definition";
import { seriesOf } from "../../ui/chart/draw";

// The chart builder's Display section: everything a chart shows besides its
// data, each an edit of the definition its link carries.

const COLOR_WORDS: Record<Color, string> = {
  accent: "Accent",
  ink: "Ink",
  muted: "Muted",
  faint: "Faint",
  ok: "Green",
  wait: "Amber",
  "sev-critical": "Critical",
  "sev-high": "High",
  "sev-medium": "Medium",
  "sev-low": "Low",
  "series-1": "Series 1",
  "series-2": "Series 2",
  "series-3": "Series 3",
  "series-4": "Series 4",
  "series-5": "Series 5",
  "series-6": "Series 6",
  "series-7": "Series 7",
  "series-8": "Series 8",
};

// A display with one series' style changed, nothing kept where it holds
// nothing.
function withSeries(display: Display, key: string, style: SeriesDisplay): Display {
  const kept = Object.fromEntries(
    Object.entries(style).filter(([, value]) => value !== undefined && value !== false),
  ) as SeriesDisplay;
  // Built as entries, because assigning a key such as __proto__ sets the
  // object's prototype rather than storing the style.
  const others = Object.entries(display.series ?? {}).filter(([name]) => name !== key);
  const series: Record<string, SeriesDisplay> = Object.fromEntries(
    Object.keys(kept).length > 0 ? [...others, [key, kept]] : others,
  );
  const next: Display = { ...display, series };
  if (Object.keys(series).length === 0) delete next.series;
  return next;
}

// A display with a series marked as a rule, or no longer.
function withMark(display: Display, key: string, marked: boolean): Display {
  const marks = (display.marks ?? []).filter((each) => each !== key);
  const next: Display = { ...display, marks: marked ? [...marks, key] : marks };
  if (next.marks?.length === 0) delete next.marks;
  return next;
}

// A display with one series moved a place earlier in the order series are
// drawn, stacked and listed in.
function withEarlier(display: Display, keys: string[], key: string): Display {
  const order = [
    ...(display.order ?? []).filter((each) => keys.includes(each)),
    ...keys.filter((each) => !(display.order ?? []).includes(each)),
  ];
  const at = order.indexOf(key);
  if (at > 0) [order[at - 1], order[at]] = [order[at] ?? key, order[at - 1] ?? key];
  return { ...display, order };
}

// A display with one panel's title, axis name or fit changed.
function withPanel(
  display: Display,
  at: number,
  change: { title?: string; axis?: string; fit?: boolean },
): Display {
  const panels = Array.from({ length: Math.max(at + 1, display.panels?.length ?? 0) }, (_, i) => ({
    ...(display.panels?.[i] ?? {}),
    ...(i === at ? change : {}),
  })).map((panel) =>
    Object.fromEntries(
      Object.entries(panel).filter(
        ([, value]) => value !== "" && value !== undefined && value !== false,
      ),
    ),
  );
  const next: Display = { ...display, panels };
  if (panels.every((panel) => Object.keys(panel).length === 0)) delete next.panels;
  return next;
}

export function DisplayForm({
  definition,
  answers,
  overTime,
  onDisplay,
  onPanel,
}: {
  definition: Definition;
  answers: Answer[];
  overTime: boolean;
  onDisplay: (display: Display) => void;
  onPanel: (layer: number, panel: number) => void;
}) {
  const { display } = definition;
  const series = answers.flatMap((answer, i) => seriesOf(answer, i));
  const panels = Math.max(
    1,
    ...definition.layers.map((layer) => (layer.panel ?? 0) + 1),
    ...Object.values(display.series ?? {}).map((style) => (style.panel ?? 0) + 1),
  );
  const flag = (
    key: string,
    style: SeriesDisplay,
    name: keyof SeriesDisplay,
    label: string,
    said: string,
  ) => (
    <label title={said}>
      <input
        type="checkbox"
        checked={!!style[name]}
        onChange={(event) =>
          onDisplay(
            withSeries(display, key, { ...style, [name]: event.target.checked || undefined }),
          )
        }
      />{" "}
      {label}
    </label>
  );
  return (
    <section className="panel builder-display">
      <header>
        <h3>Display</h3>
      </header>
      <div className="controls">
        <label>
          <span>Title</span>
          <input
            type="text"
            value={display.title ?? ""}
            placeholder="No title"
            onChange={(event) => onDisplay({ ...display, title: event.target.value || undefined })}
          />
        </label>
        {overTime && (
          <label title="A column saying what each period's marks are">
            <input
              type="checkbox"
              checked={!!display.marksColumn}
              onChange={(event) =>
                onDisplay({ ...display, marksColumn: event.target.checked || undefined })
              }
            />{" "}
            Marks column
          </label>
        )}
        {overTime && (
          <label title="Start at the first period anything is counted in">
            <input
              type="checkbox"
              checked={!!display.fromFirst}
              onChange={(event) =>
                onDisplay({ ...display, fromFirst: event.target.checked || undefined })
              }
            />{" "}
            From the first count
          </label>
        )}
        {overTime && (
          <label title="A rule where an analyzer changed, from code findings answers">
            <input
              type="checkbox"
              checked={!!display.changes}
              onChange={(event) =>
                onDisplay({ ...display, changes: event.target.checked || undefined })
              }
            />{" "}
            Analyzer changes
          </label>
        )}
        <label title="Each count in the table links to the list of what it counts, where there is one">
          <input
            type="checkbox"
            checked={!!display.links}
            onChange={(event) =>
              onDisplay({ ...display, links: event.target.checked || undefined })
            }
          />{" "}
          Link counts to the list
        </label>
      </div>
      {overTime && (
        <div className="controls">
          {definition.layers.map((layer, i) => (
            <label key={i} title="The panel this query is drawn in, from the top">
              <span>{i === 0 ? "Query" : `Layer ${i + 1}`} panel</span>
              <select
                value={layer.panel ?? 0}
                onChange={(event) => onPanel(i, Number(event.target.value))}
              >
                {Array.from({ length: MOST_PANELS }, (_, at) => (
                  <option key={at} value={at}>
                    {at + 1}
                  </option>
                ))}
              </select>
            </label>
          ))}
          {Array.from({ length: panels }, (_, at) => (
            <span key={at} className="builder-panel">
              <label>
                <span>Panel {at + 1} title</span>
                <input
                  type="text"
                  value={display.panels?.[at]?.title ?? ""}
                  onChange={(event) =>
                    onDisplay(withPanel(display, at, { title: event.target.value }))
                  }
                />
              </label>
              <label>
                <span>Axis</span>
                <input
                  type="text"
                  value={display.panels?.[at]?.axis ?? ""}
                  onChange={(event) =>
                    onDisplay(withPanel(display, at, { axis: event.target.value }))
                  }
                />
              </label>
              <label title="The axis spans the panel's counts, not zero up">
                <input
                  type="checkbox"
                  checked={!!display.panels?.[at]?.fit}
                  onChange={(event) =>
                    onDisplay(withPanel(display, at, { fit: event.target.checked }))
                  }
                />{" "}
                Fit
              </label>
            </span>
          ))}
        </div>
      )}
      {series.length > 0 && (
        <table className="builder-series" aria-label="Series">
          <thead>
            <tr>
              <th>Series</th>
              <th>Color</th>
              {overTime && <th>Drawn</th>}
            </tr>
          </thead>
          <tbody>
            {series.map((each) => {
              const style = styleOf(display, each.key);
              const marked = (display.marks ?? []).includes(each.key);
              return (
                <tr key={`${each.layer}:${each.key}`}>
                  <td>
                    {each.label}{" "}
                    <button
                      type="button"
                      className="ghost"
                      title="Draw and list this series a place earlier"
                      aria-label={`${each.label} earlier`}
                      onClick={() =>
                        onDisplay(
                          withEarlier(
                            display,
                            series.map((one) => one.key),
                            each.key,
                          ),
                        )
                      }
                    >
                      ↑
                    </button>
                  </td>
                  <td>
                    <select
                      aria-label={`${each.label} color`}
                      value={style.color ?? ""}
                      onChange={(event) =>
                        onDisplay(
                          withSeries(display, each.key, {
                            ...style,
                            color: COLORS.find((color) => color === event.target.value),
                          }),
                        )
                      }
                    >
                      <option value="">By value</option>
                      {COLORS.map((color) => (
                        <option key={color} value={color}>
                          {COLOR_WORDS[color]}
                        </option>
                      ))}
                    </select>
                  </td>
                  {overTime && (
                    <td className="controls">
                      {flag(
                        each.key,
                        style,
                        "below",
                        "Below zero",
                        "Drawn downward, beneath the zero line",
                      )}
                      {flag(
                        each.key,
                        style,
                        "running",
                        "Running total",
                        "Each period adds to the ones before it",
                      )}
                      {flag(
                        each.key,
                        style,
                        "end",
                        "End label",
                        "Its last count written at its end",
                      )}
                      {flag(
                        each.key,
                        style,
                        "hidden",
                        "Table only",
                        "Listed in the table, not drawn",
                      )}
                      <label title="A dashed rule on each period it counts anything, with its count on hover">
                        <input
                          type="checkbox"
                          checked={marked}
                          onChange={(event) =>
                            onDisplay(withMark(display, each.key, event.target.checked))
                          }
                        />{" "}
                        Mark
                      </label>
                      <select
                        aria-label={`${each.label} line`}
                        value={style.line ?? ""}
                        onChange={(event) =>
                          onDisplay(
                            withSeries(display, each.key, {
                              ...style,
                              line:
                                event.target.value === "dashed" || event.target.value === "dotted"
                                  ? event.target.value
                                  : undefined,
                            }),
                          )
                        }
                      >
                        <option value="">Solid</option>
                        <option value="dashed">Dashed</option>
                        <option value="dotted">Dotted</option>
                      </select>
                      <select
                        aria-label={`${each.label} panel`}
                        value={style.panel ?? ""}
                        onChange={(event) =>
                          onDisplay(
                            withSeries(display, each.key, {
                              ...style,
                              panel:
                                event.target.value === "" ? undefined : Number(event.target.value),
                            }),
                          )
                        }
                      >
                        <option value="">Its query&rsquo;s panel</option>
                        {Array.from({ length: MOST_PANELS }, (_, at) => (
                          <option key={at} value={at}>
                            Panel {at + 1}
                          </option>
                        ))}
                      </select>
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}
