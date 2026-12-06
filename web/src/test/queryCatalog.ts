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
    { name: "day", label: "Every day", periods: "Days", most: 730, window: 30 },
    { name: "week", label: "Every week", periods: "Weeks", most: 104, window: 12 },
    { name: "month", label: "Every month", periods: "Months", most: 24, window: 12 },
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
    field("severity", { values: BANDS, counted: true, excludes: true }),
    field("product", { excludes: true }),
    field("branch_or_tag", { needs_product: true, excludes: true }),
    field("variant", { needs_product: true, excludes: true }),
    field("ecosystem", { excludes: true }),
    field("release", { needs_product: true, excludes: true }),
    field("exploited", { kind: "boolean" }),
    field("component", { breakdown: false, excludes: true, wildcard: true }),
  ],
  time: [
    {
      name: "opened_at",
      label: "Date opened",
      description: "",
      kind: "event",
      units: ["day", "week", "month"],
      lacks: [],
    },
  ],
  tables: [
    {
      name: "backlog",
      label: "Open findings over time",
      summary: "Open issues as they stood each day, once per component",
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
        field("severity", { values: BANDS, and_worse: true, counted: true }),
        field("fix_released", { kind: "boolean", one: true, counted: true }),
        field("dismissed", { kind: "boolean", one: true, counted: true }),
        field("product", { breakdown: false, one: true }),
        field("branch_or_tag", { breakdown: false, one: true, needs_product: true }),
        field("beneath", { breakdown: false, one: true }),
        field("beneath_version", { breakdown: false, one: true, needs: "beneath" }),
        field("component", { breakdown: false, excludes: true, wildcard: true }),
      ],
      one_breakdown: false,
      windowed: false,
      now: false,
      time: [
        {
          name: "as_of",
          label: "Scan date",
          description: "",
          kind: "snapshot",
          units: ["day", "week", "month"],
          lacks: [],
        },
        {
          name: "built_at",
          label: "Build date",
          description: "",
          kind: "snapshot",
          units: ["day", "week", "month"],
          lacks: ["fix_released", "dismissed"],
        },
      ],
    },
    {
      name: "moves",
      label: "New and fixed findings",
      summary: "Issues that came in or left, by when it happened",
      description: "",
      measures: [
        { name: "moves", label: "Moves", description: "", breakdowns: ["move", "severity"] },
      ],
      fields: [
        field("move", { values: ["new", "returned", "fixed", "dismissed"], counted: true }),
        field("severity", { values: BANDS, and_worse: true, counted: true }),
        field("product", { breakdown: false, one: true }),
      ],
      one_breakdown: false,
      windowed: false,
      now: false,
      time: [
        {
          name: "moved_at",
          label: "Date moved",
          description: "",
          kind: "event",
          units: ["day", "week", "month"],
          lacks: [],
        },
      ],
    },
    {
      name: "code_findings",
      label: "Code findings",
      summary: "Code findings not fixed yet, as they stood each day",
      description: "",
      measures: [
        {
          name: "code_findings",
          label: "Code findings",
          description: "",
          breakdowns: ["tier", "series"],
        },
      ],
      fields: [
        field("tier"),
        field("series"),
        field("product", { breakdown: false, one: true }),
        field("component", { breakdown: false, one: true }),
      ],
      one_breakdown: true,
      windowed: true,
      now: false,
      time: [
        {
          name: "as_of",
          label: "Scan date",
          description: "",
          kind: "snapshot",
          units: ["day", "week", "month"],
          lacks: [],
        },
      ],
    },
    {
      name: "code_releases",
      label: "Code findings by release",
      summary: "Code findings not fixed in each tagged release of one product, counted now",
      description: "",
      measures: [
        {
          name: "code_findings",
          label: "Code findings",
          description: "",
          breakdowns: ["release", "released_on", "tier"],
        },
      ],
      fields: [
        field("release", { leads: true }),
        field("released_on", { kind: "date" }),
        field("tier", { counted: true }),
        field("product", { breakdown: false, one: true }),
      ],
      one_breakdown: false,
      windowed: false,
      now: true,
      time: [],
    },
  ],
  limits: { groups: 500, filter_values: 50, breakdowns: 3 },
};

// The catalog with a month's starting window moved off its default, so a
// screen that starts a monthly chart on it is seen reading the catalog.
export function monthWindow(window: number): QueryCatalog {
  return {
    ...CATALOG,
    units: (CATALOG.units ?? []).map((unit) =>
      unit.name === "month" ? { ...unit, window } : unit,
    ),
  };
}
