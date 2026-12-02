// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { Link } from "react-router-dom";
import type { ChartQuery } from "../api/chartQuery";
import { chartBuilderAt } from "../app/routes";
import type { ChartType } from "./builder";
import type { Definition } from "./chart/definition";
import { queryText } from "./queryText";

// The moves a trend draws as bars. A baseline is the whole inventory arriving,
// and a return after a gap the inventory coming back; the trend draws each as
// a rule, so a bar of either would set the scale.
const DRAWN_MOVES = ["new", "returned", "fixed"];

// A query as the builder opens it: the moves of the backlog narrowed to those
// the trend draws as bars.
function opened(tree: ChartQuery): ChartQuery {
  if (tree.from !== "moves" || (tree.where ?? []).some((condition) => condition.field === "move")) {
    return tree;
  }
  return { ...tree, where: [...(tree.where ?? []), { field: "move", values: DRAWN_MOVES }] };
}

// The way from a chart to the chart builder holding it whole: its queries,
// each drawn as the chart draws it, and its display. A chart given as trees
// alone opens with no display of its own.
export function OpenInBuilder(
  props:
    | { definition: Definition }
    | { layers: { tree: ChartQuery; show: ChartType }[] },
) {
  const definition =
    "definition" in props
      ? props.definition
      : {
          layers: props.layers.map((layer) => ({
            q: queryText(opened(layer.tree)),
            show: layer.show,
          })),
          display: {},
        };
  return (
    <Link
      className="linkish noprint"
      to={chartBuilderAt(definition)}
      title="The queries this chart draws, in the chart builder"
    >
      Open in builder
    </Link>
  );
}
