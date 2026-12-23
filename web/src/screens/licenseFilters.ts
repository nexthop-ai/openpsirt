// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { paths } from "../api/schema";
import { ecosystemCalled } from "../ui/ecosystems";
import { ABSENT, type LabelAbsence } from "../ui/labels";

// What the Licenses screen keeps in its address, spelled as the server's own
// parameters: the list, its groups and its file are each asked with what the
// address holds, so none of them can narrow by something another leaves out.

type Listing =
  "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/component-licenses";
type ListQuery = NonNullable<paths[Listing]["get"]["parameters"]["query"]>;
export type Column = NonNullable<
  NonNullable<paths[`${Listing}.{format}`]["get"]["parameters"]["query"]>["column"]
>[number];
export type Sort = NonNullable<ListQuery["sort"]>;

// A label a component carries or lacks.
export type Field = "spdx_license" | "license" | "vendor" | "ecosystem";

export const FIELDS: Record<Field, string> = {
  spdx_license: "SPDX license",
  license: "SBOM license",
  vendor: "Vendor",
  ecosystem: "Type",
};

export const COLUMNS: Record<Column, string> = {
  name: "Component",
  version: "Version",
  type: "Type",
  vendor: "Vendor",
  license: "SBOM license",
  spdx_license: "SPDX license",
  spdx_match: "SPDX match",
  purl: "Package URL",
};
export const ALL_COLUMNS = Object.keys(COLUMNS) as Column[];

export const SORTS: Record<Sort, string> = {
  name: "Name",
  ecosystem: "Type",
  vendor: "Vendor",
  license: "SBOM license",
  spdx_license: "SPDX license",
};

// A filter as one key of the address, in the order the chips read.
type FilterKey = Exclude<keyof ListQuery, "limit" | "offset" | "sort" | "desc">;
const FILTERS: Record<FilterKey, string> = {
  name: "Name contains",
  exclude_name: "Name excludes",
  ecosystem: "Type",
  ecosystem_absent: "Type",
  exclude_ecosystem: "Not type",
  exclude_ecosystem_absent: "Not type",
  license_contains: "License contains",
  exclude_license_contains: "License excludes",
  spdx_license: "SPDX license",
  spdx_license_absent: "SPDX license",
  exclude_spdx_license: "Not SPDX license",
  exclude_spdx_license_absent: "Not SPDX license",
  license: "SBOM license",
  license_absent: "SBOM license",
  exclude_license: "Not SBOM license",
  exclude_license_absent: "Not SBOM license",
  vendor: "Vendor",
  vendor_absent: "Vendor",
  exclude_vendor: "Not vendor",
  exclude_vendor_absent: "Not vendor",
};
const FILTER_KEYS = Object.keys(FILTERS) as FilterKey[];

const isAbsence = (word: string): word is LabelAbsence => Object.hasOwn(ABSENT, word);

// The field a filter narrows, whichever way it narrows it.
export const fieldOf = (key: string) => key.replace("exclude_", "").replace("_absent", "");

// A reason a field can have none. Only an SPDX license can lack a name.
const reasonOf = (key: FilterKey, word: string) =>
  isAbsence(word) && (word !== "no-spdx-name" || fieldOf(key) === "spdx_license");

// The values of one filter the address holds, less any the server would
// refuse.
const held = (params: URLSearchParams, key: FilterKey) => {
  const all = params.getAll(key).filter(Boolean);
  return key.endsWith("_absent") ? all.filter((word) => reasonOf(key, word)) : all;
};

// Every filter in force, as the server takes them.
export function filtersOf(params: URLSearchParams): Partial<ListQuery> {
  const asked: Record<string, string[]> = {};
  for (const key of FILTER_KEYS) {
    const values = held(params, key);
    if (values.length > 0) asked[key] = values;
  }
  return asked as Partial<ListQuery>;
}

// The order the list and its file are written in.
export function orderOf(params: URLSearchParams): Pick<ListQuery, "sort" | "desc"> {
  const sort = params.get("sort") ?? "";
  return {
    ...(Object.hasOwn(SORTS, sort) ? { sort: sort as Sort } : {}),
    ...(params.get("desc") === "true" ? { desc: true } : {}),
  };
}

// The columns shown and written out, in the order they are always drawn.
export function columnsOf(params: URLSearchParams): Column[] {
  const asked = params.getAll("column");
  const kept = ALL_COLUMNS.filter((column) => asked.includes(column));
  return kept.length > 0 ? kept : ALL_COLUMNS;
}

// One filter value as its chip.
type Chip = { key: string; label: string; value: string; says: string };

export function chipsOf(params: URLSearchParams): Chip[] {
  return FILTER_KEYS.flatMap((key) =>
    held(params, key).map((value) => ({
      key,
      label: FILTERS[key],
      value,
      says:
        isAbsence(value) && key.endsWith("_absent") ? ABSENT[value].called : labelled(key, value),
    })),
  );
}

const labelled = (key: string, value: string) =>
  key.endsWith("ecosystem") ? ecosystemCalled(value) : value;

// One value of a field, or the reason a component has none.
type Label = { value?: string; absent?: LabelAbsence };

export const saidOf = (field: Field, label: Label) =>
  label.absent ? ABSENT[label.absent].called : labelled(field, label.value ?? "");

const keyOf = (field: Field, exclude: boolean, label: Label) =>
  `${exclude ? "exclude_" : ""}${field}${label.absent ? "_absent" : ""}`;

export const isTicked = (params: URLSearchParams, field: Field, exclude: boolean, label: Label) =>
  params.getAll(keyOf(field, exclude, label)).includes(label.absent ?? label.value ?? "");

// A key's values less one, leaving the address alone where the value is not there.
const without = (params: URLSearchParams, key: string, value: string) => {
  if (!params.has(key, value)) return;
  const left = params.getAll(key).filter((each) => each !== value);
  params.delete(key);
  for (const each of left) params.append(key, each);
};

// The address with one value added to a filter or taken out of it.
export function ticked(
  params: URLSearchParams,
  field: Field,
  exclude: boolean,
  label: Label,
  on: boolean,
): URLSearchParams {
  const next = new URLSearchParams(params);
  const value = label.absent ?? label.value ?? "";
  without(next, keyOf(field, exclude, label), value);
  if (on) {
    // Kept and left out at once is nothing at all.
    without(next, keyOf(field, !exclude, label), value);
    next.append(keyOf(field, exclude, label), value);
  }
  return next;
}

// The address without one chip.
export function unchipped(params: URLSearchParams, chip: Chip): URLSearchParams {
  const next = new URLSearchParams(params);
  without(next, chip.key, chip.value);
  return next;
}

export function cleared(params: URLSearchParams): URLSearchParams {
  const next = new URLSearchParams(params);
  for (const key of FILTER_KEYS) next.delete(key);
  return next;
}

// The component list holding what one group counted: the filters the groups
// were counted under, with the field narrowed to this one value.
export function groupOpened(params: URLSearchParams, field: Field, label: Label): URLSearchParams {
  const next = new URLSearchParams(params);
  next.delete("by");
  next.delete(field);
  next.delete(`${field}_absent`);
  next.append(keyOf(field, false, label), label.absent ?? label.value ?? "");
  return next;
}

// The filters in force on every field but one, which is what that field's own
// picker offers values under: narrowed by itself it would offer only what is
// already picked.
export function othersOf(params: URLSearchParams, field: Field): Partial<ListQuery> {
  const next = new URLSearchParams(params);
  for (const key of FILTER_KEYS) {
    if (fieldOf(key) === field) next.delete(key);
  }
  return filtersOf(next);
}
