// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { ChartQuery } from "../api/chartQuery";
import type { ChartType } from "./builder";
import type { Definition, Display } from "./chart/definition";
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
  layers: { tree: ChartQuery; text: string; show: ChartType; panel?: number }[];
  display?: Display;
};

export const EXAMPLES = written as Example[];

// An example as a chart, its queries narrowed to the scope picked as the
// builder's first query is.
export function exampleChart(
  example: Example,
  scope: Record<string, string | undefined>,
): Definition {
  return {
    layers: example.layers.map((layer) => ({
      q: queryText(scoped(layer.tree, scope)),
      show: layer.show,
      ...(layer.panel ? { panel: layer.panel } : {}),
    })),
    display: example.display ?? {},
  };
}
