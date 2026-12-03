// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useSearchParams } from "react-router-dom";
import { textFile } from "../../api/chartQuery";
import { scopeQuery, useScope } from "../../app/scope";
import { Failed } from "../../ui/Failed";
import { Loading } from "../../ui/Loading";
import { settled } from "../../ui/trend";
import { stepsRead, whereOf } from "../../ui/trendSteps";
import { Empty } from "../../ui/Empty";
import { Sheet } from "./Sheet";
import { TrendWindow, useTrendWindow } from "./Window";
import { useWho } from "../../app/session";
import { counted, heldLine, holding } from "../../app/families";
import { HeldLine } from "../../ui/HeldLine";
import { Downloads } from "../../ui/Downloads";
import { OpenInBuilder } from "../../ui/OpenInBuilder";
import { arrivalsChart, severityChart, trendChart } from "../../ui/chart/builtins";
import { Charted, DefinedChart, useAnswers } from "../../ui/chart/Chart";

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
  // Daily unless the address says weekly or monthly. A value outside the
  // range falls back to the step's default, and a fraction is cut to a whole
  // number.
  const { step, days, weeks, months, last, said, ready } = useTrendWindow(params);

  // The backlog is dependency findings, asked and drawn only where the reader
  // reads them at the scope.
  const dependencies = holding(useWho().data, "dependency", at.product);
  const figures = counted(dependencies);
  // The backlog, dismissed issues included, its moves, by severity, and
  // what arrived and departed, over one selection.
  const where = whereOf(scope);
  const periods = { unit: step, ...(last ? { last } : {}) };
  const trend = trendChart(where, "as_of", periods);
  const severity = severityChart(where, "as_of", periods);
  const arrivals = arrivalsChart(where, periods);
  const drawn = useAnswers(trend, figures && ready);

  // From where scanning began: a leading empty step is the absence of us.
  const flows = settled(stepsRead(drawn.answers ?? []));
  const file = (format: "csv" | "json") => textFile(trend.layers[0]?.q ?? "", format);
  const movesFile = (format: "csv" | "json") => textFile(trend.layers[1]?.q ?? "", format);

  return (
    <Sheet
      settled={!figures || !!drawn.answers}
      name="Backlog over time"
      answers="whether the backlog is growing, and what kind of thing is making it grow."
      asked={said}
    >
      <div className="controls">
        <TrendWindow step={step} days={days} weeks={weeks} months={months} />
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
      ) : drawn.error ? (
        <Failed error={drawn.error} what="The backlog could not be read." />
      ) : !drawn.answers ? (
        <Loading />
      ) : flows.length === 0 ? (
        <Empty title="Nothing open or moving." detail="No issue was open or moved in the window." />
      ) : (
        <>
          <section className="panel">
            <header>
              <h3>Open, new, returned and corrected</h3>
              <span style={{ marginLeft: "auto" }}>
                <OpenInBuilder definition={trend} />
              </span>
            </header>
            <DefinedChart definition={trend} answers={drawn.answers} />
            <p className="hint">
              Once per issue in each package. Back after a big inventory change: a mark, not a bar.
            </p>
          </section>

          <section className="panel">
            <header>
              <h3>Open by severity</h3>
              <span style={{ marginLeft: "auto" }}>
                <OpenInBuilder definition={severity} />
              </span>
            </header>
            <Charted definition={severity} what="The backlog by severity could not be read." />
            <p className="hint">The share matters as much as the total.</p>
          </section>

          <section className="panel">
            <header>
              <h3>{arrivals.display.title}</h3>
              <span style={{ marginLeft: "auto" }}>
                <OpenInBuilder definition={arrivals} />
              </span>
            </header>
            <p className="hint" style={{ marginTop: 0 }}>
              Both flows, split the same way.
            </p>
            <Charted
              definition={arrivals}
              what="The arrivals and departures could not be read."
              table="Arrivals and departures"
            />
          </section>
        </>
      )}
    </Sheet>
  );
}
