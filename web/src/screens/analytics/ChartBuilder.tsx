// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useMemo, useState } from "react";
import { keepPreviousData, useQueries, useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { type ChartQuery, queryCatalog, runText, textFile } from "../../api/chartQuery";
import { scopeQuery, useScope } from "../../app/scope";
import {
  type ChartType,
  LAYER_TYPES,
  layerRefusal,
  shapeOf,
  tooLong,
  typeDrawn,
} from "../../ui/builder";
import { DefinedChart, DefinedTable } from "../../ui/chart/Chart";
import {
  type Definition,
  type Display,
  type Layer,
  definitionParams,
  linkedDefinition,
  fitsInLink,
} from "../../ui/chart/definition";
import { eventColumn, firstTree, nextLayer, nowAt } from "../../ui/builderForm";
import { EXAMPLES, exampleChart } from "../../ui/builderExamples";
import { Downloads } from "../../ui/Downloads";
import { Failed } from "../../ui/Failed";
import { Loading } from "../../ui/Loading";
import { TEXT_LIMIT, queryText } from "../../ui/queryText";
import { LayerForm } from "./BuilderLayer";
import { DisplayForm } from "./BuilderDisplay";

// The published guide to chart queries: the tables, the grammar, and worked
// examples from nothing to a trend.
export const QUERIES_GUIDE = "https://nexthop-ai.github.io/openpsirt/latest/charts/";

// The shape of a query's text, shown in an empty editor.
const TEXT_SHAPE =
  "SELECT as_of, severity, COUNT(*) FROM backlog WHERE product = 'mine' EVERY as_of WEEK LAST 12 WEEKS GROUP BY severity";

// Whether a query's text holds nothing to run.
function blank(text: string): boolean {
  return text.trim() === "";
}

// The chart builder: a query built from the catalog or written as text, drawn
// as a chart its shape takes, with further queries over the same periods
// layered on axes of their own. The chart travels in its address: each
// query's text and how it is drawn.
export function ChartBuilder() {
  const at = useScope();
  const [params, setParams] = useSearchParams();
  const chart = useMemo(() => linkedDefinition(params), [params]);
  const linked = chart.layers;
  const display = chart.display;
  const catalog = useQuery({
    queryKey: ["query", "catalog"],
    queryFn: queryCatalog,
    staleTime: Infinity,
  });

  // Opened with no chart in its address, the builder starts from open
  // findings by severity every week of the last 12, in the scope picked,
  // each level a filter that can be removed.
  const opened = linked.length === 0;
  const scope = JSON.stringify(scopeQuery(at));
  useEffect(() => {
    if (!opened) return;
    const first = firstTree(JSON.parse(scope) as Record<string, string>);
    setParams(definitionParams({ layers: [{ q: queryText(first), show: "" }], display: {} }), {
      replace: true,
    });
  }, [opened, scope, setParams]);

  const answers = useQueries({
    queries: linked.map((layer) => ({
      queryKey: ["query", "text", layer.q],
      queryFn: () => runText(layer.q),
      enabled: !blank(layer.q) && !tooLong(layer.q),
      retry: false,
      placeholderData: keepPreviousData,
    })),
  });

  // The tree each query last answered as. A query refused keeps the form it
  // had, so a filter the server refuses can be taken back from the form.
  // Taken from the answers as they arrive, while rendering, so the form never
  // draws a step behind them.
  const [held, setHeld] = useState<{ key: string; trees: (ChartQuery | undefined)[] }>({
    key: "",
    trees: [],
  });
  const answered = answers.map((each) => (each.isPlaceholderData ? undefined : each.data?.query));
  const answeredKey = JSON.stringify(answered);
  if (held.key !== answeredKey) {
    setHeld({ key: answeredKey, trees: answered.map((tree, i) => tree ?? held.trees[i]) });
  }
  const trees = held.trees;
  const setTrees = (change: (trees: (ChartQuery | undefined)[]) => (ChartQuery | undefined)[]) =>
    setHeld((now) => ({ ...now, trees: change(now.trees) }));

  // Text being written, by query, until it is run.
  const [drafts, setDrafts] = useState<(string | undefined)[]>([]);
  const [copied, setCopied] = useState(false);
  // An edit the link cannot carry is refused, since a display past the bound
  // is dropped whole when read back.
  const [full, setFull] = useState(false);

  const write = (next: Layer[], shown: Display = display) => {
    setCopied(false);
    setParams(definitionParams({ layers: next, display: shown }), { replace: true });
  };
  const setTree = (i: number, tree: ChartQuery, show?: ChartType) => {
    setTrees((held) => held.map((each, at) => (at === i ? tree : each)));
    setDrafts((held) => held.map((each, at) => (at === i ? undefined : each)));
    write(
      linked.map((layer, at) =>
        at === i ? { ...layer, q: queryText(tree), show: show ?? layer.show } : layer,
      ),
    );
  };
  // An example in place of every query on the screen.
  // The held key is emptied too: an example already on screen answers from
  // the cache under the same key, and only a moved key refills the form.
  const start = (definition: Definition) => {
    setHeld({ key: "", trees: [] });
    setDrafts([]);
    write(definition.layers, definition.display);
  };
  const run = (i: number) => {
    const text = drafts[i];
    setDrafts((held) => held.map((each, at) => (at === i ? undefined : each)));
    if (text !== undefined)
      write(linked.map((layer, at) => (at === i ? { ...layer, q: text } : layer)));
    else void answers[i]?.refetch();
  };
  const setShow = (i: number, show: ChartType) =>
    write(linked.map((layer, at) => (at === i ? { ...layer, show } : layer)));
  const remove = (i: number) => {
    setTrees((held) => held.filter((_, at) => at !== i));
    setDrafts((held) => held.filter((_, at) => at !== i));
    write(linked.filter((_, at) => at !== i));
  };

  if (catalog.isError)
    return <Failed error={catalog.error} what="Couldn't load the chart options." />;
  if (catalog.isPending || opened) return <Loading />;
  const cat = catalog.data;
  const first = trees[0];
  const shapes = linked.map((_, i) => {
    const tree = trees[i];
    return tree ? shapeOf(tree, eventColumn(cat, tree), nowAt(cat, tree)) : undefined;
  });
  const shows = linked.map((layer, i) => {
    const shape = shapes[i];
    if (!shape) return "table" as ChartType;
    if (i === 0) return typeDrawn(layer.show, shape);
    return LAYER_TYPES.find((type) => type === layer.show) ?? "lines";
  });
  const refusals = linked.map((_, i) => {
    const tree = trees[i];
    return i === 0 || !first || !tree ? null : layerRefusal(first, tree);
  });
  // The layers drawn: each as the type its shape takes, those refused or
  // failed left out, with the answers they draw.
  const drawnAt = linked.flatMap((_, i) =>
    i === 0 || (answers[i]?.data && !refusals[i] && !answers[i]?.isError) ? [i] : [],
  );
  const drawnChart: Definition = {
    layers: drawnAt.map((i) => ({
      ...linked[i],
      q: linked[i]?.q ?? "",
      show: shows[i] ?? "lines",
    })),
    display,
  };
  const drawnAnswers = drawnAt.flatMap((i) => (answers[i]?.data ? [answers[i].data] : []));
  const headQuery = answers[0]?.data?.query;
  const headShape = headQuery
    ? shapeOf(headQuery, eventColumn(cat, headQuery), nowAt(cat, headQuery))
    : undefined;
  const canLayer = !!first && !!shapes[0]?.overTime && (first.by?.length ?? 0) < 2;
  const longest = linked.some((layer) => tooLong(layer.q));
  const head = answers[0];

  return (
    <>
      <div className="screen-head">
        <h2>Build a chart</h2>
        <a className="linkish" href={QUERIES_GUIDE} target="_blank" rel="noreferrer noopener">
          How queries work
        </a>
      </div>

      <div className="controls builder-examples noprint" role="group" aria-label="Examples">
        <span className="builder-name" title="Replaces the chart">
          Start from
        </span>
        {EXAMPLES.map((example) => (
          <button
            key={example.name}
            type="button"
            className="chip"
            title={example.says}
            onClick={() =>
              start(exampleChart(example, JSON.parse(scope) as Record<string, string>))
            }
          >
            {example.name}
          </button>
        ))}
      </div>

      {linked.map((layer, i) => {
        const tree = trees[i];
        const answer = answers[i];
        const draft = drafts[i] ?? layer.q;
        return (
          <section key={i} className="panel builder-layer">
            <header>
              <h3>{i === 0 ? "Query" : `Layer ${i + 1}`}</h3>
              {i > 0 && (
                <button type="button" className="linkish" onClick={() => remove(i)}>
                  Remove layer
                </button>
              )}
              <span className="noprint" style={{ marginLeft: "auto" }}>
                {!tooLong(layer.q) && <Downloads href={(format) => textFile(layer.q, format)} />}
              </span>
            </header>
            {tree ? (
              <LayerForm
                catalog={cat}
                tree={tree}
                show={shows[i] ?? "table"}
                shape={shapes[i]}
                layer={i > 0}
                onTree={(next, show) => setTree(i, next, show)}
                onShow={(show) => setShow(i, show)}
              />
            ) : (
              !answer?.isPending &&
              !blank(layer.q) && <p className="hint">Fix the text and run it to use the form.</p>
            )}
            <form
              className="builder-text"
              onSubmit={(event) => {
                event.preventDefault();
                run(i);
              }}
            >
              <textarea
                aria-label="Query text"
                placeholder={TEXT_SHAPE}
                spellCheck={false}
                rows={3}
                value={draft}
                onChange={(event) =>
                  setDrafts((held) => {
                    const next = [...held];
                    next[i] = event.target.value;
                    return next;
                  })
                }
                onKeyDown={(event) => {
                  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
                    event.preventDefault();
                    run(i);
                  }
                }}
              />
              <button type="submit" className="btn" title="Run the query and update the form">
                Run
              </button>
            </form>
            <p className="hint builder-grammar">
              <code>SELECT … FROM table WHERE … EVERY column WEEK LAST 12 WEEKS GROUP BY …</code>{" "}
              Ctrl+Enter runs it.
            </p>
            {tooLong(draft) && (
              <p className="hint" role="alert">
                Over {TEXT_LIMIT.toLocaleString()} characters: too long to run or share as a link.
              </p>
            )}
            {answer?.isError && <Failed error={answer.error} what="The query was refused." />}
            {refusals[i] && (
              <p className="hint" role="alert">
                {refusals[i]}
              </p>
            )}
          </section>
        );
      })}

      <div className="controls builder-actions noprint">
        <button
          type="button"
          className="btn quiet"
          disabled={!canLayer}
          title={
            canLayer
              ? "Add another query to this chart"
              : "Only on a chart over time, with one breakdown at most"
          }
          onClick={() =>
            first && write([...linked, { q: queryText(nextLayer(cat, first)), show: "bars" }])
          }
        >
          + Add a layer
        </button>
        {navigator.clipboard && (
          <button
            type="button"
            className="btn quiet"
            disabled={longest}
            title={
              longest
                ? `Over ${TEXT_LIMIT.toLocaleString()} characters: too long for a link`
                : "Copy a link to this chart"
            }
            onClick={async () => {
              await navigator.clipboard.writeText(window.location.href);
              setCopied(true);
            }}
          >
            {copied ? "Link copied" : "Copy link"}
          </button>
        )}
      </div>

      {headShape && (
        <DisplayForm
          definition={chart}
          answers={drawnAnswers}
          overTime={headShape.overTime}
          onDisplay={(next) => {
            const fits = fitsInLink(next);
            setFull(!fits);
            if (fits) write(linked, next);
          }}
          onPanel={(i, panel) =>
            write(linked.map((layer, at) => (at === i ? { ...layer, panel } : layer)))
          }
        />
      )}
      {full && (
        <p className="hint" role="status">
          The display is as long as a link holds. Clear a series&apos; settings to change another.
        </p>
      )}

      <section className="panel">
        {blank(linked[0]?.q ?? "") ? (
          <p className="hint">Write a query and run it.</p>
        ) : !head || head.isPending ? (
          tooLong(linked[0]?.q ?? "") ? null : (
            <Loading />
          )
        ) : head.isError || !head.data || !headShape ? null : (
          <>
            <DefinedChart definition={drawnChart} answers={drawnAnswers} />
            <DefinedTable definition={drawnChart} answers={drawnAnswers} name="Answer" />
          </>
        )}
      </section>
    </>
  );
}
