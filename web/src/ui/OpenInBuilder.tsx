// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { Link } from "react-router-dom";
import type { ChartQuery } from "../api/chartQuery";
import { chartBuilderAt } from "../app/routes";
import type { ChartType } from "./builder";
import { queryText } from "./queryText";

// The way from a chart to the chart builder holding its own queries, each
// drawn as the chart draws it, the first one first.
export function OpenInBuilder({ layers }: { layers: { tree: ChartQuery; show: ChartType }[] }) {
  return (
    <Link
      className="linkish noprint"
      to={chartBuilderAt(
        layers.map((layer) => ({ text: queryText(layer.tree), show: layer.show })),
      )}
      title="The queries this chart draws, in the chart builder"
    >
      Open in builder
    </Link>
  );
}
