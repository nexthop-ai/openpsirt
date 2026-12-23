// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useMemo, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, type Body } from "../api/client";
import { buildKey } from "../ui/builds";
import { beneathOf, unwrap, whichOf } from "../api/queries";
import { analyticsReportAt, componentAt, dependenciesAt } from "../app/routes";
import { aroundKey, fetchAround } from "../api/around";
import { Loading } from "../ui/Loading";
import { Failed } from "../ui/Failed";
import { Empty } from "../ui/Empty";
import { Outward } from "../ui/Outward";
import { on } from "../ui/when";
import {
  StepSwitch,
  stepReady,
  useStepUnits,
  type TrendStep,
  stepLast,
  stepSaid,
} from "../ui/Charts";
import { ROLLED } from "../ui/severities";
import { Incident, Severity } from "../ui/Severity";
import { ecosystemCalled } from "../ui/ecosystems";
import { Shape } from "../ui/Shape";
import { settled } from "../ui/trend";
import { stepsRead, whereOf } from "../ui/trendSteps";
import { trendChart } from "../ui/chart/builtins";
import { DefinedChart, useAnswers } from "../ui/chart/Chart";
import { OpenInBuilder } from "../ui/OpenInBuilder";
import { Wide } from "../ui/Wide";
import { binaries, findingsAt, openIssues } from "./componentLinks";
import { useUpstreamSaid } from "../api/upstream";
import { mayOf, useWho } from "../app/session";
import { counted, holding, refusedAt } from "../app/families";
import { HeldLine } from "../ui/HeldLine";
import { LabelAbsent } from "../ui/LabelAbsent";
import { SpdxLicense } from "../ui/SpdxLicense";
import { UpstreamSaid } from "../ui/UpstreamSaid";
import { useComponentCodeCounts } from "../api/codeFindings";
import {
  BuildCodeCell,
  CodeHistory,
  SecurityTesting,
  codeByBuild,
  holdsAny,
} from "./ComponentCode";
import { Landed, SHOWN, Upgrade } from "./ComponentUpgrade";

// One source package, and the one piece of work it is.
//
// The binaries built from one source package at one version are one upgrade,
// so they are one page: curl, libcurl4t64 and libcurl3t64 are decided together.
// The graph and the history are about one binary, because what pulls a library
// in is not what pulls its command in, so one of them is picked — the one the
// address named, arriving from the tree or a findings list.
//
// Arranged on where it sits. What can be done about a package is mostly a
// function of its position: a leaf carries its own risk and is upgraded, and
// something vendored in pre-built carries everything beneath it and moves only
// when it does. So the graph leads — what pulls it in, the package, what it
// carries — and the act hangs off that.
//
// A build is listed because it ships it, not because something is open
// against it. A package whose risk is all inherited still has a version, a
// position, and things pulling it in.
//
// One entry per version. A build shipping a source at two versions holds two
// folds, and they are two pieces of code to decide about. The page is about the
// one asked for and says what the others are.
type Build = Body<"PerBuildBody">;
type Package = Body<"FoldPackageBody">;

// The binary the graph and the history are about: the one asked for by name,
// then the one carrying most, so a page opened on a source name lands on the
// binary with something to answer.
function pickPackage(row: Build, asked: string): Package | undefined {
  const all = row.packages ?? [];
  const wanted = asked.toLowerCase();
  return (
    all.find((each) => each.name === asked) ??
    all.find((each) => each.name.toLowerCase() === wanted) ??
    [...all].sort((a, b) => (b.issues ?? 0) - (a.issues ?? 0))[0]
  );
}

export function Component() {
  const { product = "", component = "" } = useParams();
  const [params, setParams] = useSearchParams();
  // Every count on this page is of dependency findings. Where the reader does
  // not read them here, a zero would say the component is clean, so no count
  // is drawn and nothing is said to be open or not.
  const who = useWho();
  const dependencies = holding(who.data, "dependency", product);
  const counts = counted(dependencies);
  // Code findings sit beside them, counted and asked for only where the reader
  // reads security testing material here, which the session has to say first.
  // A product the session does not list is asked, and a refusal says the
  // family is read elsewhere. Every code count is drawn from the answer
  // alone: a column drawn while it loads reads as zeros. The trend is a read
  // of its own under the same grant, and draws from its own answer.
  const asking = holding(who.data, "code", product);
  const codeHeld = useComponentCodeCounts(product, component, !!who.data && counted(asking));
  const code = refusedAt(asking, codeHeld.error, product);
  const codeCounts = !!who.data && counted(code);
  const codeOn = useMemo(() => codeByBuild(codeHeld.data), [codeHeld.data]);
  const codeAnswered = codeCounts && !!codeHeld.data;

  const builds = useQuery({
    queryKey: ["component", product, component],
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/products/{product}/components/{component}", {
          params: { path: { product, component } },
        }),
      ),
  });
  const rows = useMemo(() => builds.data?.items ?? [], [builds.data]);

  // The one the page is about. The address names it, so a link from the
  // tree or from a findings list arrives on what somebody was reading.
  const branchOrTag = params.get("branch_or_tag") ?? "";
  const variant = params.get("variant") ?? "";
  const version = params.get("version") ?? "";
  const here = useMemo(() => {
    const match = rows.find(
      (row) =>
        (!branchOrTag || row.branch_or_tag === branchOrTag) &&
        (!variant || row.variant === variant) &&
        (!version || row.version === version),
    );
    // The worst of them where nothing was named, so the page opens on the build
    // with something to answer rather than on whichever sorted first.
    return match ?? [...rows].sort((a, b) => (b.issues ?? 0) - (a.issues ?? 0))[0];
  }, [rows, branchOrTag, variant, version]);

  // The versions this product ships the name at. More than one is two pieces of
  // code, and the reader picks which.
  const versions = useMemo(() => {
    const seen = new Map<string, number>();
    for (const row of rows) {
      const at = row.version ?? "";
      seen.set(at, (seen.get(at) ?? 0) + (row.issues ?? 0));
    }
    return [...seen.entries()].map(([at, issues]) => ({ at, issues }));
  }, [rows]);

  function go(next: Record<string, string>) {
    const to = new URLSearchParams(params);
    for (const [key, value] of Object.entries(next)) to.set(key, value);
    setParams(to);
  }

  if (builds.isPending) return <Loading />;
  if (builds.isError) {
    return <Failed error={builds.error} what="This component could not be read." />;
  }
  const pkg = here ? pickPackage(here, params.get("package") || component) : undefined;
  if (!here || !pkg) {
    // A build's root is no package any build row ships, and it is where the
    // code findings no repository holds are placed: its card stands alone.
    const rooted = codeAnswered && holdsAny(codeHeld.data);
    return (
      <>
        <div className="screen-head">
          <h2 className="id">{component}</h2>
        </div>
        {rooted ? (
          <SecurityTesting product={product} source={component} code={code} counts={codeHeld} />
        ) : codeCounts && codeHeld.isPending ? (
          <Loading />
        ) : (
          <Empty
            title="No build of this product ships it."
            detail="The name is not one any scanned build carries."
          />
        )}
      </>
    );
  }

  const sameVersion = rows.filter((row) => row.version === here.version);
  // The index the package is published on, as the server worked it out. This
  // screen holds no table of its own: a second table answers differently for
  // the same identifier — an Ubuntu package sent to Debian's tracker lands on
  // a record for different code with a different version history and a
  // different advisory status. A link that lands on a record for the wrong
  // thing costs more than no link, because it is followed before it is
  // disbelieved.
  const link = pkg.package_page_url ?? null;
  // The bands are declared worst first, so the first one present is the worst.
  const worst = ROLLED.find((band) => (here.by_severity ?? {})[band]);
  const action = counts ? openIssues(product, here) : undefined;

  return (
    <>
      <div className="screen-head">
        <div className="titlerow">
          <h2 className="id">{here.source}</h2>
          {action && (
            <Link className="btn noprint" to={action.to}>
              {action.label}
            </Link>
          )}
        </div>
        <p className="variants">
          <span className="vchip" title="The source package the binaries were built from">
            source
          </span>
          <span className="vchip id">{here.version}</span>
          {here.ecosystem && (
            <span className="vchip" title={here.ecosystem}>
              {ecosystemCalled(here.ecosystem)}
            </span>
          )}
          {counts && !action && <span className="vchip ok">no dependency findings open</span>}
          <Incident when={here.incident} />
          {here.exploited && <span className="vchip bad">known exploited</span>}
          {worst && <Severity word={worst} />}
          {here.due_at && <span className="vchip differs">due {on(here.due_at)}</span>}
        </p>
        <HeldLine at={dependencies} />
      </div>

      <SecurityTesting product={product} source={component} code={code} counts={codeHeld} />

      {versions.length > 1 && (
        <div className="card" style={{ marginBottom: 12 }}>
          <h3>Shipped at {versions.length} versions</h3>
          <p className="reading" style={{ marginBottom: 8 }}>
            Different code, decided separately.
          </p>
          <p className="variants">
            {versions.map((each) => (
              <button
                key={each.at}
                type="button"
                className={each.at === here.version ? "vchip on" : "vchip"}
                aria-pressed={each.at === here.version}
                onClick={() => {
                  // The build that ships it, because the two versions need not
                  // be in the same one: keeping the old branch or tag and variant
                  // matches no row and falls back to whatever is worst.
                  const row = rows.find((r) => (r.version ?? "") === each.at);
                  go({
                    version: each.at,
                    branch_or_tag: row?.branch_or_tag ?? "",
                    variant: row?.variant ?? "",
                  });
                }}
              >
                <span className="id">{each.at}</span>
                {counts && <span className="hint"> {each.issues} open</span>}
              </button>
            ))}
          </p>
        </div>
      )}

      {(here.packages ?? []).length > 1 && (
        <Binaries here={here} pkg={pkg} counts={counts} onPick={(name) => go({ package: name })} />
      )}

      <div className="detail">
        <div>
          <Sits
            product={product}
            pkg={pkg}
            here={here}
            builds={rows}
            counts={counts}
            onBuild={(row) =>
              go({
                branch_or_tag: row.branch_or_tag ?? "",
                variant: row.variant ?? "",
                version: row.version ?? "",
                package: pickPackage(row, pkg.name)?.name ?? "",
              })
            }
          />
          {/* Keyed on the build and version, so choosing another one builds a
              new form rather than keeping the version and releases the old one
              opened with — which it would then submit. */}
          <Upgrade
            key={buildKey(here, here.version)}
            product={product}
            component={pkg.name}
            pkg={pkg}
            here={here}
            covering={sameVersion}
          />
        </div>

        <div>
          <div className="card">
            <h3>
              The package <span className="id">{pkg.name}</span>
            </h3>
            {/* The index's line where it gave one, the inventory's where it did
                not: a package no index is asked about has only the
                inventory's. Text, never markup, because both are somebody
                else's. */}
            {pkg.summary ? (
              <p className="reading">{pkg.summary}</p>
            ) : (
              pkg.description && (
                <p className="reading" title="As the inventory describes it">
                  {pkg.description}
                </p>
              )
            )}
            <dl className="facts">
              <dt>Identifier</dt>
              <dd className="id" style={{ wordBreak: "break-all" }}>
                {pkg.purl || "—"}
              </dd>
              <dt>Project</dt>
              <dd>
                {pkg.project_url ? (
                  <Outward href={pkg.project_url}>
                    {pkg.project_url.replace(/^https?:\/\//, "")}
                  </Outward>
                ) : link ? (
                  // The record itself, not what its address spells. Which
                  // distribution's or which index's page this is decides
                  // whether it answers the question a reader has, and a
                  // hostname makes them work that out — the server names it
                  // for exactly this, and stripping the scheme instead threw
                  // the name away.
                  <Outward href={link}>
                    {pkg.package_page_name || link.replace(/^https:\/\//, "")}
                  </Outward>
                ) : (
                  <span className="hint">not known</span>
                )}
              </dd>
              <dt>Vendor</dt>
              <dd>
                {pkg.vendor || (
                  <LabelAbsent why={pkg.vendor_absent} stated="This build's SBOM names no vendor" />
                )}
              </dd>
              <dt>License</dt>
              <dd>
                {pkg.license ? (
                  <span className="id">{pkg.license}</span>
                ) : (
                  <LabelAbsent
                    why={pkg.license_absent}
                    stated="This build's SBOM states no license"
                  />
                )}
              </dd>
              {pkg.license && (
                <>
                  <dt>SPDX license</dt>
                  <dd>
                    <span className={pkg.spdx_license ? "id" : undefined}>
                      <SpdxLicense
                        license={pkg.spdx_license}
                        absent={pkg.spdx_license_absent}
                        unlisted={pkg.unlisted_licenses}
                      />
                    </span>
                  </dd>
                </>
              )}
              <dt>Newest known</dt>
              <dd>
                {pkg.newest_version ? (
                  <>
                    <span className="id">{pkg.newest_version}</span>
                    {pkg.newest_released_at && (
                      <span className="hint"> · {on(pkg.newest_released_at)}</span>
                    )}
                  </>
                ) : (
                  <span
                    className="hint"
                    title={
                      here.ecosystem === "deb" || here.ecosystem === "rpm"
                        ? "No index is asked about a distribution package: the distribution is its maintainer, and an upstream release date says nothing about the software inside"
                        : "Nothing has answered for this one — an index this does not ask, a package no index knows, or asking turned off"
                    }
                  >
                    not known
                  </span>
                )}
              </dd>
              <dt>First seen</dt>
              <dd className="hint">{pkg.first_seen ? on(pkg.first_seen) : "—"}</dd>
              {(pkg.stated_versions ?? []).length > 0 && (
                <>
                  <dt title="A container image is tracked by its name. Each build's version of it is listed here">
                    Image versions
                  </dt>
                  <dd>
                    <ImageVersions stated={pkg.stated_versions ?? []} />
                  </dd>
                </>
              )}
              <dt>Upgrade scheduled</dt>
              <dd>
                {here.upgrade_to ? (
                  <>
                    <span className="id">{here.upgrade_to}</span>
                    {here.committed_to && <span className="hint"> by {on(here.committed_to)}</span>}
                  </>
                ) : (
                  <span className="hint">none</span>
                )}
              </dd>
            </dl>
          </div>

          {counts && <Landed here={here} />}
        </div>
      </div>

      <Ships
        product={product}
        rows={rows}
        here={here}
        counts={counts}
        source={component}
        code={codeAnswered ? codeOn : undefined}
      />

      <UpstreamStatements product={product} component={component} />

      {counts && <History product={product} pkg={pkg} here={here} />}

      {/* Its own read, asked once the counts have settled: a refusal there
          says the reader holds the family elsewhere, and asks nothing more. */}
      {codeCounts && !codeHeld.isPending && (
        <CodeHistory
          product={product}
          build={here}
          component={pkg.name}
          which={{ version: pkg.version, ecosystem: here.ecosystem, namespace: pkg.namespace }}
          code={code}
        />
      )}
    </>
  );
}

// What the upstream this product trusts says about this component, at any
// version. Drawn only where it says something.
function UpstreamStatements({ product, component }: { product: string; component: string }) {
  const said = useUpstreamSaid(product, component);
  const who = useWho();
  const mayTriage = !!mayOf(who.data, product)?.triages_public;
  const rows = said.data?.items ?? [];
  if (said.isError)
    return <Failed error={said.error} what="What the upstream says could not be read." />;
  if (rows.length === 0) return null;
  return (
    <div className="card">
      <h3>Upstream statements</h3>
      <Wide>
        <table>
          <thead>
            <tr>
              <th>Issue</th>
              <th>Version</th>
              <th>Says</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((one) => (
              <tr key={one.statement} className="row">
                <td className="id">{one.issue.toUpperCase()}</td>
                <td className="id">{one.version || "any"}</td>
                <td
                  title={
                    [one.reasoning, one.notes && `Notes: ${one.notes}`]
                      .filter(Boolean)
                      .join("\n") || undefined
                  }
                >
                  {one.publisher}: {one.status.replace("_", " ")}
                  {one.justification && (
                    <span className="hint"> · {one.justification.replaceAll("_", " ")}</span>
                  )}
                </td>
                <td>
                  <UpstreamSaid
                    statement={one.statement}
                    forAnybody={one.for_anybody}
                    declined={one.declined}
                    document={one.document}
                    mayTriage={mayTriage}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Wide>
    </div>
  );
}

// The versions a build stamped a container image with, newest first. The image
// is one component however often it is rebuilt, so its version is a fact about
// each build rather than part of what it is. The first few are shown and the
// rest counted, because a nightly build stamps a new one every night.
function ImageVersions({ stated }: { stated: Body<"StatedVersionBody">[] }) {
  const [all, setAll] = useState(false);
  const shown = all ? stated : stated.slice(0, SHOWN);
  return (
    <ul style={{ listStyle: "none", margin: 0, padding: 0 }}>
      {shown.map((each) => (
        <li key={`${each.from}-${each.version}`}>
          <span className="id" title={each.purl || undefined}>
            {each.version || "no version"}
          </span>{" "}
          <span className="hint">
            {on(each.from)}
            {each.until ? ` to ${on(each.until)}` : " to now"}
          </span>
        </li>
      ))}
      {stated.length > shown.length && (
        <li>
          <button type="button" className="linkish" onClick={() => setAll(true)}>
            {stated.length - shown.length} earlier
          </button>
        </li>
      )}
    </ul>
  );
}

// The binaries built from the source package, and which one the graph and the
// history below are about.
function Binaries({
  here,
  pkg,
  counts,
  onPick,
}: {
  here: Build;
  pkg: Package;
  counts: boolean;
  onPick: (name: string) => void;
}) {
  const all = here.packages ?? [];
  return (
    <div className="card" style={{ marginBottom: 12 }}>
      <h3>{all.length} binaries</h3>
      <p className="reading" style={{ marginBottom: 8 }}>
        One upgrade moves all of them.
      </p>
      <p className="variants">
        {all.map((each) => (
          <button
            key={each.name}
            type="button"
            className={each.name === pkg.name ? "vchip on" : "vchip"}
            aria-pressed={each.name === pkg.name}
            title="Show its place in the graph"
            onClick={() => onPick(each.name)}
          >
            <span className="id">{each.name}</span>
            {counts && <span className="hint"> {each.issues ?? 0} open</span>}
          </button>
        ))}
      </p>
    </div>
  );
}

// The package's place, drawn as the chain it sits in.
//
// Per build, because an edge is a fact about one: the same library is pulled in
// by different things in different builds. The build comes from the rows rather
// than being typed.
function Sits({
  product,
  pkg,
  here,
  builds,
  counts,
  onBuild,
}: {
  product: string;
  pkg: Package;
  here: Build;
  builds: Build[];
  counts: boolean;
  onBuild: (row: Build) => void;
}) {
  const scope = { product, branch_or_tag: here.branch_or_tag ?? "", variant: here.variant ?? "" };
  const component = pkg.name;
  const around = useQuery({
    queryKey: aroundKey(scope, component, pkg.version, here.ecosystem, pkg.namespace),
    queryFn: fetchAround(scope, component, pkg.version, here.ecosystem, pkg.namespace),
    retry: false,
  });

  const above = around.data?.above ?? [];
  const below = around.data?.below ?? [];
  const carrying = below.filter((each) => (each.findings ?? 0) > 0);
  const componentHere = (name: string, version?: string) =>
    componentAt(product, name, version, scope);

  return (
    <div>
      <div className="screen-head" style={{ marginBottom: 10 }}>
        {builds.length > 1 && (
          <label className="hint" style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
            <span>Build</span>
            <select
              aria-label="The build"
              style={{ width: "auto" }}
              value={buildKey(here, here.version)}
              onChange={(event) => {
                const row = builds.find(
                  (each) => buildKey(each, each.version) === event.target.value,
                );
                if (row) onBuild(row);
              }}
            >
              {builds.map((row) => (
                <option key={buildKey(row, row.version)} value={buildKey(row, row.version)}>
                  {row.branch_or_tag} · {row.variant} · {row.version}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>

      {around.isError ? (
        <Failed error={around.error} what="Its place could not be read." />
      ) : (
        <ol className="sits">
          <li>
            <span className="eyebrow">
              Pulled in by{above.length > 0 ? ` · ${above.length}` : ""}
            </span>
            {around.isPending ? (
              <span className="sub">Working it out…</span>
            ) : above.length === 0 ? (
              <span className="sub">The build contains it directly.</span>
            ) : (
              <span className="nm">
                {above.slice(0, 3).map((parent, i) => (
                  <span key={(parent.component ?? "") + i}>
                    {i > 0 && ", "}
                    <Link className="id" to={componentHere(parent.component ?? "", parent.version)}>
                      {parent.component}
                    </Link>
                  </span>
                ))}
                {above.length > 3 && <span className="sub"> and {above.length - 3} more</span>}
                {above.length > 1 && (
                  <span className="sub">
                    {" "}
                    · reached {above.length} ways, not {above.length} copies
                  </span>
                )}
              </span>
            )}
          </li>

          <li className="here">
            <span className="eyebrow">
              This package{here.ecosystem ? ` · ${ecosystemCalled(here.ecosystem)}` : ""}
            </span>
            <span className="nm id">
              {component} <span className="hint">{pkg.version}</span>
            </span>
            <span className="sub">
              {counts && (
                <>
                  {(pkg.issues ?? 0) > 0 ? (
                    <Link to={findingsAt(product, here, [component])}>
                      {(pkg.issues ?? 0).toLocaleString()} open
                    </Link>
                  ) : (
                    "0 open"
                  )}{" "}
                  on it,{" "}
                </>
              )}
              under {(pkg.consumers ?? 0).toLocaleString()}{" "}
              {pkg.consumers === 1 ? "consumer" : "consumers"}
            </span>
            {counts && (here.packages ?? []).length === 1 && <Shape by={here.by_severity} />}
          </li>

          <li>
            <span className="eyebrow">
              What it carries{below.length > 0 ? ` · ${below.length.toLocaleString()}` : ""}
            </span>
            {around.isPending ? (
              <span className="sub">Working it out…</span>
            ) : below.length === 0 ? (
              <span className="sub">Nothing — a leaf</span>
            ) : !counts ? (
              <span className="sub">{below.length.toLocaleString()} packages</span>
            ) : (
              <>
                <span className="sub">
                  {below.length.toLocaleString()} packages, {carrying.length} with something open ·{" "}
                  {(below.length - carrying.length).toLocaleString()} carry nothing
                </span>
                {carrying.length > 0 && (
                  <Wide className="plain">
                    <table>
                      <tbody>
                        {carrying.slice(0, SHOWN).map((each, i) => (
                          <tr key={(each.component ?? "") + i}>
                            <td>
                              <Link
                                className="id"
                                to={componentHere(each.component ?? "", each.version)}
                              >
                                {each.component}
                              </Link>{" "}
                              <span className="hint">{each.version}</span>
                            </td>
                            {/* What is open at the package itself, and what its
                                own subtree holds — a container carries none of
                                its own, so the second is what says whether the
                                branch is worth opening. */}
                            <td className="num">
                              <Link to={componentHere(each.component ?? "", each.version)}>
                                {each.findings}
                              </Link>
                            </td>
                            <td className="num" style={{ color: "var(--faint)" }}>
                              {(each.beneath ?? 0) > (each.findings ?? 0)
                                ? (each.beneath ?? 0).toLocaleString()
                                : ""}
                            </td>
                            <td style={{ width: "30%" }}>
                              <Shape by={each.beneath_by_severity} key_={false} />
                            </td>
                          </tr>
                        ))}
                        {carrying.length > SHOWN && (
                          <tr>
                            <td className="hint" colSpan={4}>
                              and {carrying.length - SHOWN} more carrying something
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </Wide>
                )}
              </>
            )}
            <Link
              className="linkish"
              to={dependenciesAt(scope, {
                at: component,
                ...whichOf({
                  version: pkg.version,
                  ecosystem: here.ecosystem,
                  namespace: pkg.namespace,
                }),
              })}
            >
              Open in the tree →
            </Link>
          </li>
        </ol>
      )}
    </div>
  );
}

// The version each release ships, and what is open against it there.
function Ships({
  product,
  rows,
  here,
  counts,
  source,
  code,
}: {
  product: string;
  rows: Build[];
  here: Build;
  counts: boolean;
  // The name the code findings were counted by, which their links ask by.
  source: string;
  // The open code findings per build and source version, where the reader
  // reads them and the counts answered; absent, the column is not drawn.
  code?: Map<string, number>;
}) {
  return (
    <div className="card" style={{ marginTop: 12 }}>
      <div className="screen-head" style={{ marginBottom: 8 }}>
        <h3>Releases shipping it</h3>
        <span className="eyebrow" style={{ marginLeft: "auto" }}>
          {rows.length} {rows.length === 1 ? "release" : "releases"}
        </span>
      </div>
      <Wide>
        <table>
          <thead>
            <tr>
              <th>Release</th>
              <th>Ships</th>
              {counts && <th className="num">Open on it</th>}
              {code && (
                <th className="num" title="Open code findings on it in that build">
                  Code findings
                </th>
              )}
              <th className="num">Consumers</th>
              <th className="num">Occurrences</th>
              <th>Due</th>
              <th>Upgrade scheduled</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr
                key={buildKey(row, row.version)}
                className={
                  buildKey(row, row.version) === buildKey(here, here.version) ? "row on" : "row"
                }
              >
                <td>
                  <span className="id">{row.branch_or_tag}</span>{" "}
                  <span className="hint">{row.variant}</span>
                </td>
                <td className="id">{row.version}</td>
                {counts && (
                  <td className="num">
                    <Link to={findingsAt(product, row, binaries(row))}>
                      {(row.issues ?? 0).toLocaleString()}
                    </Link>
                  </td>
                )}
                {code && <BuildCodeCell product={product} source={source} row={row} code={code} />}
                <td className="num">{(row.consumers ?? 0).toLocaleString()}</td>
                <td className="num" style={{ color: "var(--faint)" }}>
                  {(row.occurrences ?? 0).toLocaleString()}
                </td>
                <td className="hint">{row.due_at ? on(row.due_at) : "—"}</td>
                <td>
                  {row.upgrade_to ? (
                    <>
                      <span className="id">{row.upgrade_to}</span>
                      {row.committed_to && <span className="hint"> by {on(row.committed_to)}</span>}
                    </>
                  ) : (
                    <span className="hint">—</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Wide>
    </div>
  );
}

// The trend window of what opened and closed at this package and under it.
function History({ product, pkg, here }: { product: string; pkg: Package; here: Build }) {
  const component = pkg.name;
  const beneath = beneathOf(component, {
    version: pkg.version,
    ecosystem: here.ecosystem,
    namespace: pkg.namespace,
  });
  const [step, setStep] = useState<TrendStep>("day");
  const units = useStepUnits();
  const chart = trendChart(
    whereOf({
      product,
      branch_or_tag: here.branch_or_tag,
      variant: here.variant,
      // The subtree of one component, so it says which where the name is
      // held as more than one.
      ...beneath,
    }),
    "as_of",
    { unit: step, last: stepLast(step, units) },
  );
  const trend = useAnswers(chart, stepReady(units));
  // Anything open or moving, a first scan's baseline and a return after a gap
  // included: the steps the chart draws.
  const moved = settled(stepsRead(trend.answers ?? [])).length > 0;

  return (
    <div className="card" style={{ marginTop: 12 }}>
      <div className="screen-head" style={{ marginBottom: 8 }}>
        <h3>{stepSaid(step, units)}</h3>
        <span className="eyebrow" style={{ marginLeft: "auto" }}>
          {here.branch_or_tag} · {here.variant}
        </span>
        <StepSwitch step={step} onStep={setStep} />
      </div>
      <p className="hint" style={{ marginTop: 0 }}>
        Burndown:{" "}
        <Link
          to={analyticsReportAt("findings-burndown", {
            branch_or_tag: here.branch_or_tag,
            variant: here.variant,
            ...beneath,
          })}
        >
          this and what it pulls in
        </Link>{" "}
        ·{" "}
        <Link
          to={analyticsReportAt("findings-burndown", { component, branch_or_tag: "", variant: "" })}
        >
          any version
        </Link>{" "}
        · <OpenInBuilder definition={chart} />
      </p>
      {trend.error ? (
        <p className="hint">Could not be read.</p>
      ) : !trend.answers ? (
        <Loading />
      ) : !moved ? (
        <p className="hint">Nothing opened or closed in {stepSaid(step, units)}.</p>
      ) : (
        <DefinedChart definition={chart} answers={trend.answers} />
      )}
    </div>
  );
}
