// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { Link, useSearchParams } from "react-router-dom";
import { textFile } from "../../api/chartQuery";
import { OpenInBuilder } from "../../ui/OpenInBuilder";
import { codeFindingsAt } from "../../app/routes";
import { Downloads } from "../../ui/Downloads";
import { Empty } from "../../ui/Empty";
import { Failed } from "../../ui/Failed";
import { Loading } from "../../ui/Loading";
import { codeWindow, type TrendSplit } from "../codeTrend";
import { codeDaysChart, codeSplitChart, codeTrendChart } from "../../ui/chart/builtins";
import { Charted, DefinedChart, useAnswers } from "../../ui/chart/Chart";
import { countsAnything } from "../../ui/chart/draw";
import type { Answer } from "../../api/chartQuery";
import type { Definition } from "../../ui/chart/definition";
import { whereOf } from "../../ui/trendSteps";
import { Sheet } from "./Sheet";
import { TrendWindow, useTrendWindow } from "./Window";
import { Gate, useFigureAsked } from "./securityTesting";

// Whether the code findings backlog is shrinking: what is not fixed week by
// week, split by tier, series or method, what opened against what was fixed,
// and where an analyzer changed under the line.
//
// Code findings are security testing work, so a reader who does not read
// security testing material in the product is told so rather than shown a
// chart of zeros that reads as clean code. Never summed with the dependency
// backlog: a rule at a place and an advisory at a component are different
// units.

const SPLITS: { by: TrendSplit; words: string }[] = [
  { by: "tier", words: "Tier" },
  { by: "series", words: "Series" },
  { by: "method", words: "Method" },
];

export function CodeFindingTrend() {
  const { product, asked: narrowed, code, reads, needsBuild, of, params } = useFigureAsked();
  const [, setParams] = useSearchParams();
  // Daily unless the address says weekly or monthly, as the backlog sheet is.
  const { step, days, weeks, months, last, said, ready } = useTrendWindow(params);
  const by: TrendSplit =
    SPLITS.find((each) => each.by === params.get("by"))?.by ?? ("tier" as TrendSplit);
  // The narrowing's fields that name something, as conditions.
  const where = whereOf(
    Object.fromEntries(
      Object.entries({ ...narrowed, product }).filter(
        (entry): entry is [string, string] => typeof entry[1] === "string",
      ),
    ),
  );
  const periods = codeWindow(step, last);
  const chart = codeTrendChart(where, periods);
  const trend = useAnswers(chart, !!product && reads && !needsBuild && ready);

  const choose = (next: TrendSplit) => {
    const out = new URLSearchParams(params);
    if (next === "tier") out.delete("by");
    else out.set("by", next);
    setParams(out, { replace: true });
  };

  return (
    <Sheet
      settled={!product || !reads || needsBuild || !!trend.answers}
      name="Code findings over time"
      answers="whether the code findings backlog is shrinking, and where an analyzer change moved it."
      of={of}
      asked={`${said}, by ${by}`}
    >
      <div className="controls">
        <TrendWindow step={step} days={days} weeks={weeks} months={months} />
        <div className="seg" role="group" aria-label="Split by">
          {SPLITS.map((each) => (
            <button
              key={each.by}
              type="button"
              aria-pressed={by === each.by}
              onClick={() => choose(each.by)}
            >
              {each.words}
            </button>
          ))}
        </div>
        {product && reads && !needsBuild && trend.answers && (
          <>
            <span style={{ marginLeft: "auto" }} className="noprint">
              <Downloads
                href={(format: "csv" | "json") =>
                  textFile(codeSplitChart(where, periods, by).layers[0]?.q ?? "", format)
                }
              />
            </span>
            <span className="hint noprint">
              Moves:{" "}
              <Downloads
                href={(format: "csv" | "json") => textFile(chart.layers[1]?.q ?? "", format)}
                inline
              />
            </span>
          </>
        )}
      </div>

      <Gate product={product} code={code} needsBuild={needsBuild}>
        {trend.error ? (
          <Failed error={trend.error} what="The code findings over time could not be read." />
        ) : !trend.answers ? (
          <Loading />
        ) : (
          <Drawn
            chart={chart}
            answers={trend.answers}
            split={codeSplitChart(where, periods, by)}
            days={codeDaysChart(where, periods, by)}
            by={by}
            product={product}
            narrowed={narrowed}
          />
        )}
      </Gate>
    </Sheet>
  );
}

function Drawn({
  chart,
  answers,
  split,
  days,
  by,
  product,
  narrowed,
}: {
  chart: Definition;
  answers: Answer[];
  split: Definition;
  days: Definition;
  by: TrendSplit;
  product: string;
  narrowed: NonNullable<Parameters<typeof codeFindingsAt>[1]>;
}) {
  const absent = answers[0]?.notes.no_longer_detected ?? 0;
  if (!countsAnything(answers)) {
    return (
      <section className="panel">
        <Empty
          title="No code finding in these steps."
          detail="Nothing was open here, and no run opened anything."
        />
      </section>
    );
  }

  return (
    <>
      <section className="panel">
        <header>
          <h3>Not fixed, new and fixed</h3>
          <span style={{ marginLeft: "auto" }}>
            <OpenInBuilder definition={chart} />
          </span>
        </header>
        <DefinedChart definition={chart} answers={answers} />
        <p className="hint">
          Counted once per code finding, by when its run was applied. Only fixing takes one off the
          line.
        </p>
        <p className="hint">
          {absent === 0 ? (
            "None is no longer detected now."
          ) : (
            <>
              <Link to={codeFindingsAt(product, { ...narrowed, state: "no-longer-detected" })}>
                {absent.toLocaleString()} no longer detected
              </Link>{" "}
              now, still counted as not fixed: a run stopped seeing {absent === 1 ? "it" : "them"},
              which fixes nothing.
            </>
          )}
        </p>
      </section>

      <section className="panel">
        <header>
          <h3>Not fixed by {by}</h3>
          <span style={{ marginLeft: "auto" }}>
            <OpenInBuilder definition={split} />
          </span>
        </header>
        <Charted definition={split} what="The code findings over time could not be read." />
        {by === "tier" && (
          <p className="hint">The tier is the rule&rsquo;s weaknesses as rated now.</p>
        )}
      </section>

      <section className="panel">
        <header>
          <h3>Period by period</h3>
          <span style={{ marginLeft: "auto" }}>
            <OpenInBuilder definition={days} />
          </span>
        </header>
        <Charted
          definition={days}
          what="The code findings over time could not be read."
          table="Period by period"
        />
      </section>
    </>
  );
}
