// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { api, type Body } from "./client";
import { fileAt } from "./links";
import { unwrap } from "./queries";

// A chart query, as POST /v1/query takes it, and its answer.
export type ChartQuery = Body<"QueryBody">;
export type Answer = Body<"QueryAnswerBody">;

// A chart's answer, read through the query language with the reader's own
// visibility.
export async function runQuery(query: ChartQuery): Promise<Answer> {
  return unwrap(await api.POST("/v1/query", { body: query }));
}

// The link a chart's file is fetched from: the same query, as JSON in one
// parameter, so a plain link fetches it with the session it already has.
export function queryFile(query: ChartQuery, format: "csv" | "json"): string {
  return fileAt("/v1/query.{format}", format, {
    query: new URLSearchParams({ query: JSON.stringify(query) }),
  });
}

// The catalog a query's names come from, and the deployment's bounds on one.
export type QueryCatalog = Body<"QueryCatalogBody">;

export async function queryCatalog(): Promise<QueryCatalog> {
  return unwrap(await api.GET("/v1/query/catalog"));
}

// A chart's answer to a query written as text. The answer states the tree the
// text wrote.
export async function runText(text: string): Promise<Answer> {
  return unwrap(await api.POST("/v1/query", { body: { text } }));
}

// The link a query written as text is fetched from as a file.
export function textFile(text: string, format: "csv" | "json"): string {
  return fileAt("/v1/query.{format}", format, { query: new URLSearchParams({ text }) });
}
