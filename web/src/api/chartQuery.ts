// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { api, type Body } from "./client";
import { fileAt } from "./links";
import { Refused, unwrap } from "./queries";

// A chart query, as POST /v1/query takes it, and its answer.
export type ChartQuery = Body<"QueryBody">;
export type Answer = Body<"QueryAnswerBody">;

// The queries a screen asks at once are sent in one request, so the server
// works out what they share once: a backlog and its moves read one burndown.
// A query waits for the rest of the screen's until the current task ends.

type Waiting = {
  query: ChartQuery;
  resolve: (answer: Answer) => void;
  reject: (error: unknown) => void;
};

let waiting: Waiting[] = [];
let flushing = false;

// The most queries one request holds, as the server last said; until it has,
// the deployment default.
let most = 20;

function asked(query: ChartQuery): Promise<Answer> {
  return new Promise((resolve, reject) => {
    waiting.push({ query, resolve, reject });
    schedule();
  });
}

function schedule() {
  if (flushing) return;
  flushing = true;
  setTimeout(flush, 0);
}

function flush() {
  flushing = false;
  const all = waiting;
  waiting = [];
  for (let at = 0; at < all.length; at += most) void send(all.slice(at, at + most));
}

// One request of waiting queries. A query past the server's cap is sent
// again with the next request, at the cap the server stated.
async function send(batch: Waiting[]) {
  let answered;
  try {
    answered = unwrap(
      await api.POST("/v1/queries", { body: { queries: batch.map((each) => each.query) } }),
    );
  } catch (error) {
    for (const each of batch) each.reject(error);
    return;
  }
  most = answered.most;
  batch.forEach((each, i) => {
    const item = answered.answers?.[i];
    if (i >= most) {
      waiting.push(each);
      schedule();
    } else if (item?.status === 200 && item.answer) {
      each.resolve(item.answer);
    } else {
      each.reject(new Refused(item?.status ?? 500, item?.detail ?? "HTTP 500"));
    }
  });
}

// A chart's answer, read through the query language with the reader's own
// visibility.
export function runQuery(query: ChartQuery): Promise<Answer> {
  return asked(query);
}

// The catalog a query's names come from, and the deployment's bounds on one.
export type QueryCatalog = Body<"QueryCatalogBody">;

export async function queryCatalog(): Promise<QueryCatalog> {
  return unwrap(await api.GET("/v1/query/catalog"));
}

// A chart's answer to a query written as text. The answer states the tree the
// text wrote.
export function runText(text: string): Promise<Answer> {
  return asked({ text });
}

// The link a query written as text is fetched from as a file.
export function textFile(text: string, format: "csv" | "json"): string {
  return fileAt("/v1/query.{format}", format, { query: new URLSearchParams({ text }) });
}

// One count of a query's answer, as a link names it: the query's text, the
// count's column, the period or range it sits in, and the breakdown values
// of its series as field:value. A change lists what moved a line over the
// range instead; narrow keeps the rows at a summary's keys, as field:key.
export type CountedAsked = {
  text: string;
  count?: string;
  from?: string;
  through?: string;
  value?: string[];
  change?: boolean;
  narrow?: string[];
};

// What one count counted, a page of it.
export type Counted = Body<"CountedBody">;
export type CountedRow = Body<"CountedRowBody">;
export type CountedSummary = Body<"CountedSummaryBody">;
export type CountedGroup = Body<"CountedGroupBody">;
export type CountedMoved = Body<"CountedMovedBody">;

// The parameters a count is asked by, empty ones left out.
export function countedParams(asked: CountedAsked): URLSearchParams {
  const out = new URLSearchParams({ text: asked.text });
  if (asked.count) out.set("count", asked.count);
  if (asked.from) out.set("from", asked.from);
  if (asked.through) out.set("through", asked.through);
  for (const each of asked.value ?? []) out.append("value", each);
  if (asked.change) out.set("change", "true");
  for (const each of asked.narrow ?? []) out.append("narrow", each);
  return out;
}

// A page of what one count counted, with the reader's own visibility, and
// where grouped, its rows grouped by component.
export async function countedOf(
  asked: CountedAsked,
  limit: number,
  offset: number,
  grouped = false,
): Promise<Counted> {
  return unwrap(
    await api.GET("/v1/query/counted", {
      params: {
        query: {
          text: asked.text,
          count: asked.count,
          from: asked.from,
          through: asked.through,
          value: asked.value,
          ...(asked.change ? { change: true } : {}),
          ...(asked.narrow?.length ? { narrow: asked.narrow } : {}),
          ...(grouped ? { grouped: true } : {}),
          limit,
          offset,
        },
      },
    }),
  );
}

// The link what one count counted is fetched from as a file.
export function countedFile(asked: CountedAsked, format: "csv" | "json"): string {
  return fileAt("/v1/query/counted.{format}", format, { query: countedParams(asked) });
}
