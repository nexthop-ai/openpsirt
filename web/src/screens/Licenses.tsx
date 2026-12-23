// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { ReactNode } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, type Body } from "../api/client";
import { exportQuery, fileAt } from "../api/links";
import { keptWithin, unwrap } from "../api/queries";
import { type Build, componentAt } from "../app/routes";
import { Choices } from "../ui/Choices";
import { Crumbs } from "../ui/Crumbs";
import { Downloads } from "../ui/Downloads";
import { ecosystemCalled } from "../ui/ecosystems";
import { Empty } from "../ui/Empty";
import { Failed } from "../ui/Failed";
import { LabelAbsent } from "../ui/LabelAbsent";
import { unlistedSaid } from "../ui/labels";
import { Loading } from "../ui/Loading";
import { Paged } from "../ui/Paged";
import { usePage } from "../ui/paging";
import { useReseed } from "../ui/reseed";
import { SpdxLicense } from "../ui/SpdxLicense";
import { Wide } from "../ui/Wide";
import { Words } from "../ui/Words";
import {
  ALL_COLUMNS,
  chipsOf,
  cleared,
  type Column,
  COLUMNS,
  columnsOf,
  type Field,
  FIELDS,
  filtersOf,
  groupOpened,
  orderOf,
  saidOf,
  type Sort,
  SORTS,
  unchipped,
} from "./licenseFilters";
import { LicensePicker } from "./LicensePicker";

const PAGE = 200;

// The views the components are read through: each, or counted by a field.
// The longest license name the server looks for.
const LONGEST_NAME = 191;

const VIEWS = {
  "": "Components",
  spdx_license: "By SPDX license",
  license: "By SBOM license",
  vendor: "By vendor",
} as const;
type View = keyof typeof VIEWS;

type Row = Body<"ComponentLicenseBody">;

// What a build ships, with the vendor and license its own SBOM states for
// each component, filtered and written out as it is shown.
export function Licenses() {
  const { product = "", branch_or_tag: branchOrTag = "", variant = "" } = useParams();
  const build: Build = { product, branch_or_tag: branchOrTag, variant };
  const [params, setParams] = useSearchParams();
  const { offset, setOffset, go } = usePage();

  const by = params.get("by") ?? "";
  const view: View = Object.hasOwn(VIEWS, by) ? (by as View) : "";
  const filters = filtersOf(params);
  const order = orderOf(params);
  const columns = columnsOf(params);
  const chips = chipsOf(params);

  // A page belongs to one question, however the address came to ask another.
  useReseed(JSON.stringify([build, params.toString()]), () => setOffset(0));
  const ask = (next: URLSearchParams) => setParams(next);
  const asking = (key: string, values: readonly string[]) => {
    const next = new URLSearchParams(params);
    next.delete(key);
    for (const value of values) next.append(key, value);
    ask(next);
  };

  // Read in every view: its counts are the build's, which the head states.
  const listed = view === "";
  const list = useQuery({
    queryKey: ["component-licenses", build, filters, order, listed ? offset : 0, listed],
    placeholderData: keptWithin(build),
    queryFn: async () =>
      unwrap(
        await api.GET(
          "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/component-licenses",
          {
            params: {
              path: build,
              query: {
                ...filters,
                ...order,
                limit: listed ? PAGE : 1,
                offset: listed ? offset : 0,
              },
            },
          },
        ),
      ),
  });

  if (list.isPending) return <Loading />;
  if (list.isError) {
    return <Failed error={list.error} what="The build's components could not be read." />;
  }
  const data = list.data;

  return (
    <>
      <Crumbs product={product} branch_or_tag={branchOrTag} variant={variant} />
      <div className="screen-head">
        <h2>
          Licenses <span className="n">{data.components.toLocaleString()}</span>
        </h2>
        <p>
          {branchOrTag} · {variant} — {data.components.toLocaleString()} components
          {data.not_recorded < data.components && (
            <>
              : {data.without_license.toLocaleString()} with no license stated
              {data.without_spdx_license > 0 && (
                <>, {data.without_spdx_license.toLocaleString()} with no SPDX name</>
              )}
              {data.partly_spdx_license > 0 && (
                <>, {data.partly_spdx_license.toLocaleString()} with a partial one</>
              )}
              , {data.without_vendor.toLocaleString()} with no vendor
            </>
          )}
          .
        </p>
      </div>

      {data.not_recorded > 0 && (
        <p className="hint">
          Vendor and license not recorded for {data.not_recorded.toLocaleString()} components. A
          newer SBOM records them; the same file again does not.
        </p>
      )}

      {data.components === 0 ? (
        <Empty title="No SBOM has been read for this build." />
      ) : (
        <>
          <div
            className="seg"
            role="group"
            aria-label="View"
            style={{ marginBottom: 10, flexWrap: "wrap" }}
          >
            {(Object.keys(VIEWS) as View[]).map((each) => (
              <button
                key={each}
                type="button"
                aria-pressed={view === each}
                onClick={() => asking("by", each ? [each] : [])}
              >
                {VIEWS[each]}
              </button>
            ))}
          </div>

          <div className="filters">
            {(Object.keys(FIELDS) as Field[]).map((field) => (
              <LicensePicker
                key={field}
                build={build}
                field={field}
                params={params}
                onChange={ask}
              />
            ))}
            {listed && (
              <label className="sortby">
                <span>Sorted by</span>
                <select
                  value={order.sort ?? "name"}
                  onChange={(event) =>
                    asking("sort", event.target.value === "name" ? [] : [event.target.value])
                  }
                >
                  {(Object.keys(SORTS) as Sort[]).map((each) => (
                    <option key={each} value={each}>
                      {SORTS[each]}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className="chip"
                  aria-label="Reverse the order"
                  aria-pressed={!!order.desc}
                  onClick={() => asking("desc", order.desc ? [] : ["true"])}
                >
                  {order.desc ? "Z–A" : "A–Z"}
                </button>
              </label>
            )}
          </div>
          <div className="license-names">
            <Words
              label="Name contains"
              words={params.getAll("name").filter(Boolean)}
              onChange={(words) => asking("name", words)}
            />
            <Words
              label="Name excludes"
              words={params.getAll("exclude_name").filter(Boolean)}
              onChange={(words) => asking("exclude_name", words)}
            />
            <Words
              label="License contains"
              placeholder="GPL-3.0"
              most={LONGEST_NAME}
              words={params.getAll("license_contains").filter(Boolean)}
              onChange={(words) => asking("license_contains", words)}
            />
            <Words
              label="License excludes"
              most={LONGEST_NAME}
              words={params.getAll("exclude_license_contains").filter(Boolean)}
              onChange={(words) => asking("exclude_license_contains", words)}
            />
            <Choices
              label="Columns"
              everything="All"
              options={ALL_COLUMNS.map((column) => [column, COLUMNS[column]])}
              chosen={columns}
              onChange={(chosen) =>
                asking("column", chosen.length === ALL_COLUMNS.length ? [] : chosen)
              }
            />
          </div>

          {chips.length > 0 && (
            <div className="narrowed">
              <span className="hint">Narrowed by</span>
              {chips.map((chip) => (
                <button
                  key={`${chip.key} ${chip.value}`}
                  type="button"
                  className="chip"
                  aria-pressed
                  title="Remove this filter"
                  onClick={() => ask(unchipped(params, chip))}
                >
                  <span className="l">{chip.label}:</span> {chip.says}
                  <span aria-hidden>&times;</span>
                </button>
              ))}
              {chips.length > 1 && (
                <button type="button" className="linkish" onClick={() => ask(cleared(params))}>
                  Clear all {chips.length} filters
                </button>
              )}
            </div>
          )}

          {(data.license_names ?? []).map((name, i) => (
            <p key={`${name.asked} ${i}`} className="hint narrowed">
              <b>{name.asked}</b>{" "}
              {(name.found ?? []).length > 0
                ? `matches ${name.found?.join(", ")}`
                : "matches no license in this build"}
            </p>
          ))}

          <div className="controls">
            <span className="hint">
              {data.total.toLocaleString()} of {data.components.toLocaleString()} components
            </span>
            <span>
              <Downloads
                formats={["xlsx", "csv", "json"]}
                href={(format) =>
                  fileAt(
                    "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/component-licenses.{format}",
                    format,
                    {
                      path: build,
                      query: exportQuery({
                        ...filters,
                        ...order,
                        column: columns.length === ALL_COLUMNS.length ? undefined : columns,
                      }),
                    },
                  )
                }
              />
            </span>
          </div>

          {view === "" ? (
            data.total === 0 ? (
              <Empty title="No component matches these filters." />
            ) : (
              <>
                <Components build={build} rows={data.items ?? []} columns={columns} />
                <Paged
                  shown={data.items?.length ?? 0}
                  total={data.total}
                  offset={offset}
                  limit={PAGE}
                  onGo={go}
                />
              </>
            )
          ) : (
            <Groups build={build} by={view} params={params} onOpen={ask} />
          )}
        </>
      )}
    </>
  );
}

function Components({ build, rows, columns }: { build: Build; rows: Row[]; columns: Column[] }) {
  return (
    <Wide>
      <table>
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column}>{COLUMNS[column]}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            // Two components can agree on everything shown, so the place in the
            // page is part of the key.
            <tr key={`${row.purl ?? ""} ${row.name} ${row.version} ${i}`}>
              {columns.map((column) => (
                <td key={column} className={CELL_CLASS[column]}>
                  {CELLS[column](row, build)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </Wide>
  );
}

const CELL_CLASS: Partial<Record<Column, string>> = { version: "id", purl: "id hint" };

const CELLS: Record<Column, (row: Row, build: Build) => ReactNode> = {
  name: (row, build) => (
    <Link to={componentAt(build.product, row.name, row.version, build)} className="linkish">
      {row.name}
    </Link>
  ),
  version: (row) => row.version || "—",
  type: (row) => ecosystemCalled(row.ecosystem) || "—",
  vendor: (row) => row.vendor || <LabelAbsent why={row.vendor_absent} />,
  license: (row) => row.license || <LabelAbsent why={row.license_absent} />,
  spdx_license: (row) => row.spdx_license || <LabelAbsent why={row.spdx_license_absent} />,
  spdx_match: (row) => {
    const unlisted = row.unlisted_licenses ?? [];
    if (unlisted.length > 0) return <span title={unlistedSaid(unlisted)}>Partial</span>;
    if (row.spdx_license) return "Full";
    return row.spdx_license_absent === "no-spdx-name" ? "None" : "—";
  },
  purl: (row) => row.purl || "—",
};

// What stands beside a group: the SBOM's wordings of an SPDX license, or the
// SPDX license of a wording.
const BESIDE: Record<Exclude<View, "">, string | undefined> = {
  spdx_license: "SBOM license",
  license: "SPDX license",
  vendor: undefined,
};

function beside(by: Exclude<View, "">, group: Body<"LicenseGroupBody">) {
  if (by === "license") {
    return (
      <SpdxLicense
        license={group.spdx_license}
        absent={group.spdx_license_absent}
        unlisted={group.unlisted_licenses}
      />
    );
  }
  const stated = group.licenses ?? [];
  const more = (group.licenses_total ?? 0) - stated.length;
  if (stated.length === 0) return "—";
  return stated.join(" · ") + (more > 0 ? ` and ${more.toLocaleString()} more` : "");
}

// The components counted by license or vendor, each count opening its rows.
function Groups({
  build,
  by,
  params,
  onOpen,
}: {
  build: Build;
  by: Exclude<View, "">;
  params: URLSearchParams;
  onOpen: (next: URLSearchParams) => void;
}) {
  const filters = filtersOf(params);
  // A page belongs to one question, so another begins on its own first page.
  return (
    <GroupPage
      key={JSON.stringify([build, by, filters])}
      build={build}
      by={by}
      params={params}
      onOpen={onOpen}
    />
  );
}

function GroupPage({ build, by, params, onOpen }: Parameters<typeof Groups>[0]) {
  const filters = filtersOf(params);
  const { offset, go } = usePage();
  const groups = useQuery({
    queryKey: ["component-license-groups", "view", build, by, filters, offset],
    placeholderData: keptWithin(build),
    queryFn: async () =>
      unwrap(
        await api.GET(
          "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/component-license-groups",
          { params: { path: build, query: { ...filters, by, limit: PAGE, offset } } },
        ),
      ),
  });
  if (groups.isPending) return <Loading />;
  if (groups.isError) {
    return <Failed error={groups.error} what="The groups could not be read." />;
  }
  const items = groups.data.items ?? [];
  const total = groups.data.total ?? 0;
  if (total === 0) return <Empty title="No component matches these filters." />;
  return (
    <>
      <Wide>
        <table>
          <thead>
            <tr>
              <th>{FIELDS[by]}</th>
              {BESIDE[by] && <th>{BESIDE[by]}</th>}
              <th className="num">Components</th>
            </tr>
          </thead>
          <tbody>
            {items.map((group) => (
              <tr key={`${group.absent ?? ""} ${group.value ?? ""}`}>
                <td>
                  {by === "spdx_license" ? (
                    <SpdxLicense
                      license={group.value}
                      absent={group.absent}
                      unlisted={group.unlisted_licenses}
                    />
                  ) : (
                    group.value || <LabelAbsent why={group.absent} />
                  )}
                </td>
                {BESIDE[by] && <td>{beside(by, group)}</td>}
                <td className="num">
                  <button
                    type="button"
                    className="linkish"
                    title={`${FIELDS[by]}: ${saidOf(by, group)}`}
                    onClick={() => onOpen(groupOpened(params, by, group))}
                  >
                    {group.components.toLocaleString()}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Wide>
      <Paged shown={items.length} total={total} offset={offset} limit={PAGE} onGo={go} />
    </>
  );
}
