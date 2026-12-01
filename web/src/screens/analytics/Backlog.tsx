// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { queryFile, runQuery } from "../../api/chartQuery";
import { scopeQuery, useScope } from "../../app/scope";
import { Failed } from "../../ui/Failed";
import { Loading } from "../../ui/Loading";
import { Mix, Pace } from "../../ui/Charts";
import { settled } from "../../ui/trend";
import { stepsOf, trendQueries, whereOf } from "../../ui/trendSteps";
import { Empty } from "../../ui/Empty";
import { Sheet } from "./Sheet";
import {
  FIRST_DAYS,
  FIRST_WEEKS,
  MOST_DAYS,
  MOST_WEEKS,
  TrendWindow,
  boundedAsked,
  weeksWords,
  wordsFor,
} from "./Window";
import { Wide } from "../../ui/Wide";
import { useWho } from "../../app/session";
import { counted, heldLine, holding } from "../../app/families";
import { HeldLine } from "../../ui/HeldLine";
// The ladder, written down once. The columns are fixed rather than read off
// the data: ones that appear and vanish with the rows are columns nobody can
// build a spreadsheet against.
import { BANDS, folded } from "../../ui/severities";
import { Downloads } from "../../ui/Downloads";
import { OpenInBuilder } from "../../ui/OpenInBuilder";

// The direction of the backlog, and the kind of thing making it move.
//
// The first question a manager asks, with a name, a window, a file, and the
// scope it is asked of.
//
// The flows are what a backlog is read for. Ten arriving and ten corrected is
// a team keeping pace where both are low, and a team losing ground where what
// arrives is critical and what leaves is not, which a line of totals draws as
// flat.

export function Backlog() {
  const at = useScope();
  const scope = scopeQuery(at);
  const [params] = useSearchParams();
  // Daily unless the address says weekly. A value outside the range falls
  // back to the step's default, and a fraction is cut to a whole number.
  const daily = params.get("step") !== "week";
  const weeks = boundedAsked(params.get("weeks"), MOST_WEEKS, FIRST_WEEKS);
  const days = boundedAsked(params.get("days"), MOST_DAYS, FIRST_DAYS);

  // The backlog is dependency findings, asked and drawn only where the reader
  // reads them at the scope.
  const dependencies = holding(useWho().data, "dependency", at.product);
  const figures = counted(dependencies);
  // The backlog by severity, dismissed issues included, and its moves by
  // severity, over one selection.
  const asked = trendQueries(
    whereOf(scope),
    "as_of",
    daily ? "day" : "week",
    daily ? days : weeks,
    true,
  );
  const trend = useQuery({
    queryKey: ["backlog", asked],
    enabled: figures,
    queryFn: async () => {
      const [backlog, moves] = await Promise.all([runQuery(asked.backlog), runQuery(asked.moves)]);
      return stepsOf(backlog, moves);
    },
  });

  const points = trend.data ?? [];
  // From where scanning began: a leading empty step is the absence of us.
  const flows = settled(points);
  const file = (format: "csv" | "json") => queryFile(asked.backlog, format);
  const movesFile = (format: "csv" | "json") => queryFile(asked.moves, format);

  return (
    <Sheet
      settled={!figures || trend.isSuccess}
      name="Backlog over time"
      answers="whether the backlog is growing, and what kind of thing is making it grow."
      asked={daily ? wordsFor(days) : weeksWords(weeks)}
    >
      <div className="controls">
        <TrendWindow daily={daily} days={days} weeks={weeks} />
        {figures && (
          <span style={{ marginLeft: "auto" }} className="noprint">
            <Downloads href={file} />
          </span>
        )}
        {figures && (
          <span className="hint noprint">
            Moves: <Downloads href={movesFile} inline />
          </span>
        )}
      </div>

      {figures && <HeldLine at={dependencies} />}
      {!figures ? (
        <Empty title="Nothing to list." detail={heldLine(dependencies)} />
      ) : trend.isPending ? (
        <Loading />
      ) : trend.isError ? (
        <Failed error={trend.error} what="The backlog could not be read." />
      ) : flows.length === 0 ? (
        <Empty title="Nothing open or moving." detail="No issue was open or moved in the window." />
      ) : (
        <>
          <section className="panel">
            <header>
              <h3>Open, new, returned and corrected</h3>
              <span style={{ marginLeft: "auto" }}>
                <OpenInBuilder
                  layers={[
                    { tree: asked.backlog, show: "lines" },
                    { tree: { ...asked.moves, by: ["move"] }, show: "bars" },
                  ]}
                />
              </span>
            </header>
            <Pace points={points} unit={daily ? "days" : "weeks"} />
            <p className="hint">
              Once per issue in each package. Back after a big inventory change: a mark, not a bar.
            </p>
          </section>

          <section className="panel">
            <header>
              <h3>Open by severity</h3>
              <span style={{ marginLeft: "auto" }}>
                <OpenInBuilder layers={[{ tree: asked.backlog, show: "area" }]} />
              </span>
            </header>
            <Mix points={points} />
            <p className="hint">The share matters as much as the total.</p>
          </section>

          <section className="panel">
            <h3>Arrivals and departures</h3>
            <p className="hint" style={{ marginTop: 0 }}>
              Both flows, split the same way.
            </p>
            <Wide>
              <table>
                <thead>
                  <tr>
                    <th>{daily ? "Day" : "Week ending"}</th>
                    <th>New</th>
                    {BANDS.map((band) => (
                      <th key={`in ${band}`}>{band}</th>
                    ))}
                    <th>Returned</th>
                    <th title="Back after an upload that moved much of the build">After a gap</th>
                    <th>Corrected</th>
                    {BANDS.map((band) => (
                      <th key={`out ${band}`}>{band}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {flows.map((point) => {
                    const arrived = folded(point.new_by_severity ?? {});
                    const answered = folded(point.corrected_by_severity ?? {});
                    return (
                      <tr key={point.at}>
                        <td className="id">{point.at}</td>
                        <td>{(point.new ?? 0).toLocaleString()}</td>
                        {BANDS.map((band) => (
                          <td key={`in ${band}`} className="hint">
                            {(arrived[band] ?? 0).toLocaleString()}
                          </td>
                        ))}
                        <td>{(point.returned ?? 0).toLocaleString()}</td>
                        <td>{(point.restored ?? 0).toLocaleString()}</td>
                        <td>{(point.corrected ?? 0).toLocaleString()}</td>
                        {BANDS.map((band) => (
                          <td key={`out ${band}`} className="hint">
                            {(answered[band] ?? 0).toLocaleString()}
                          </td>
                        ))}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </Wide>
          </section>
        </>
      )}
    </Sheet>
  );
}
