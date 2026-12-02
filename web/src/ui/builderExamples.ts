// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { ChartQuery } from "../api/chartQuery";
import type { ChartType, Linked } from "./builder";
import { scoped } from "./builderForm";
import { queryText } from "./queryText";
import written from "./builderExamples.json";

// The starter charts the builder offers, each its queries and the type each
// is drawn as. Each text is held to its tree here and against the server's
// parser and a run on the server, so an example the server refuses fails a
// test rather than a reader.
type Example = {
  name: string;
  says: string;
  layers: { tree: ChartQuery; text: string; show: ChartType }[];
};

export const EXAMPLES = written as Example[];

// An example's queries as a chart's link carries them, narrowed to the scope
// picked as the builder's first query is.
export function exampleLayers(
  example: Example,
  scope: Record<string, string | undefined>,
): Linked[] {
  return example.layers.map((layer) => ({
    text: queryText(scoped(layer.tree, scope)),
    show: layer.show,
  }));
}
