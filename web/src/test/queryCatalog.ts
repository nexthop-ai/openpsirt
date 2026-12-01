// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { QueryCatalog } from "../api/chartQuery";
import { BANDS as LADDER } from "../ui/severities";

const BANDS = [...LADDER];
const field = (name: string, over: object = {}) => ({
  name,
  label: name,
  description: "",
  kind: "text" as const,
  breakdown: true,
  filter: true,
  ...over,
});

// A catalog shaped as the server's: open findings, the backlog and its moves.
export const CATALOG: QueryCatalog = {
  measures: [
    {
      name: "findings",
      label: "Findings",
      description: "",
      breakdowns: ["severity", "product", "ecosystem", "release"],
    },
    {
      name: "issues_at_components",
      label: "Issues at components",
      description: "",
      breakdowns: ["severity", "product", "ecosystem", "release"],
    },
  ],
  fields: [
    field("severity", { values: BANDS }),
    field("product"),
    field("branch_or_tag", { needs_product: true }),
    field("variant", { needs_product: true }),
    field("ecosystem"),
    field("release", { needs_product: true }),
    field("exploited", { kind: "boolean" }),
  ],
  time: [
    {
      name: "opened_at",
      label: "Opened at",
      description: "",
      kind: "event",
      units: ["day", "week"],
    },
  ],
  tables: [
    {
      name: "backlog",
      label: "Backlog",
      description: "",
      measures: [
        {
          name: "issues_at_components",
          label: "Issues at components",
          description: "",
          breakdowns: ["severity", "fix_released", "dismissed"],
        },
      ],
      fields: [
        field("severity", { values: BANDS, and_worse: true }),
        field("fix_released", { kind: "boolean", one: true }),
        field("dismissed", { kind: "boolean", one: true }),
        field("product", { breakdown: false, one: true }),
      ],
      time: [
        {
          name: "as_of",
          label: "As of",
          description: "",
          kind: "snapshot",
          units: ["day", "week"],
        },
        {
          name: "built_at",
          label: "Built at",
          description: "",
          kind: "snapshot",
          units: ["day", "week"],
        },
      ],
    },
    {
      name: "moves",
      label: "Moves",
      description: "",
      measures: [
        { name: "moves", label: "Moves", description: "", breakdowns: ["move", "severity"] },
      ],
      fields: [
        field("move", { values: ["new", "returned", "fixed", "dismissed"] }),
        field("severity", { values: BANDS, and_worse: true }),
        field("product", { breakdown: false, one: true }),
      ],
      time: [
        {
          name: "moved_at",
          label: "Moved at",
          description: "",
          kind: "event",
          units: ["day", "week"],
        },
      ],
    },
  ],
  limits: { groups: 500, filter_values: 50, breakdowns: 3 },
};
