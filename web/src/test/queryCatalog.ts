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
  label: "Open findings",
  summary: "Every finding open now",
  over_time: "backlog",
  units: [
    { name: "day", label: "Every day", periods: "Days", most: 730 },
    { name: "week", label: "Every week", periods: "Weeks", most: 104 },
  ],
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
      label: "Date opened",
      description: "",
      kind: "event",
      units: ["day", "week"],
      lacks: [],
    },
  ],
  tables: [
    {
      name: "backlog",
      label: "Open findings over time",
      summary: "Every issue open at a component, counted on each day",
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
        field("branch_or_tag", { breakdown: false, one: true, needs_product: true }),
        field("beneath", { breakdown: false, one: true }),
        field("beneath_version", { breakdown: false, one: true, needs: "beneath" }),
      ],
      one_breakdown: false,
      windowed: false,
      time: [
        {
          name: "as_of",
          label: "Calendar date",
          description: "",
          kind: "snapshot",
          units: ["day", "week"],
          lacks: [],
        },
        {
          name: "built_at",
          label: "Build date",
          description: "",
          kind: "snapshot",
          units: ["day", "week"],
          lacks: ["fix_released", "dismissed"],
        },
      ],
    },
    {
      name: "moves",
      label: "New and fixed findings",
      summary: "Each issue at a component that moved, counted when it moved",
      description: "",
      measures: [
        { name: "moves", label: "Moves", description: "", breakdowns: ["move", "severity"] },
      ],
      fields: [
        field("move", { values: ["new", "returned", "fixed", "dismissed"] }),
        field("severity", { values: BANDS, and_worse: true }),
        field("product", { breakdown: false, one: true }),
      ],
      one_breakdown: false,
      windowed: false,
      time: [
        {
          name: "moved_at",
          label: "Date moved",
          description: "",
          kind: "event",
          units: ["day", "week"],
          lacks: [],
        },
      ],
    },
    {
      name: "code_findings",
      label: "Code findings",
      summary: "Every code finding nobody has fixed, counted on each day",
      description: "",
      measures: [
        {
          name: "code_findings",
          label: "Code findings",
          description: "",
          breakdowns: ["tier", "series"],
        },
      ],
      fields: [field("tier"), field("series"), field("product", { breakdown: false, one: true })],
      one_breakdown: true,
      windowed: true,
      time: [
        {
          name: "as_of",
          label: "Calendar date",
          description: "",
          kind: "snapshot",
          units: ["day", "week"],
          lacks: [],
        },
      ],
    },
  ],
  limits: { groups: 500, filter_values: 50, breakdowns: 3 },
};
