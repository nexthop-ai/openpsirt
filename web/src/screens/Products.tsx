// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { MINIMUM_SEVERITIES } from "../ui/severities";
import { useState } from "react";
import { Loading } from "../ui/Loading";
import { DAY_MS, on, since } from "../ui/when";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { unwrap } from "../api/queries";
import { AddButton, Declare, Field, RenameDrawer, RetireRefused } from "../ui/Declare";
import { Empty } from "../ui/Empty";
import { EndOfLife } from "../ui/EndOfLife";
import { Failed } from "../ui/Failed";
import { Unread } from "../ui/Reading";
import type { Who } from "../app/session";
import { Wide } from "../ui/Wide";
import { productAt, repositoriesAt, branchesAndTagsAt } from "../app/routes";
import { UpstreamDrawer } from "./Upstream";
import { holding } from "../app/families";
import { HeldCell } from "../ui/HeldLine";

// You pick a product first, and everything below is bound to it. What each one
// holds is on the row, so the list answers the question it exists to answer
// without every row being opened.
export function Products({ who }: { who: Who }) {
  const queries = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [displayName, setDisplayName] = useState("");
  // The product the edit drawer is open on, by its stored name. Empty is
  // closed, so one piece of state answers both which row and whether.
  const [editing, setEditing] = useState("");
  const [renameTo, setRenameTo] = useState("");
  // The product whose upstream drawer is open, empty for none.
  const [upstreamOf, setUpstreamOf] = useState("");
  const [showAs, setShowAs] = useState("");
  // Counted, and keyed as counted. What is open against each row is asked for
  // rather than always done, and a read that asked shares nothing with one
  // that did not — keyed the same, the picker's uncounted answer and this
  // screen's would be one cache entry and whichever arrived first would win.
  //
  // The open count is of dependency findings: asked only of a reader of them
  // in some product, and drawn only in the rows they read them in.
  const counts = holding(who, "dependency").held !== "nowhere";
  const products = useQuery({
    queryKey: ["products", "counts", counts],
    queryFn: async () => unwrap(await api.GET("/v1/products", { params: { query: { counts } } })),
  });
  // How long a build may go unscanned before it counts as quiet: the
  // deployment's own setting, which the coverage read reports beside its rows.
  // One row is enough to carry it. Nothing is flagged until it has arrived.
  const scanning = useQuery({
    queryKey: ["scanning", "quiet-after"],
    queryFn: async () =>
      unwrap(await api.GET("/v1/last-uploads", { params: { query: { limit: 1 } } })),
  });
  const quietAfter = scanning.data?.quiet_after_days;
  const declare = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST("/v1/products", {
          body: { name: name.trim(), display_name: displayName.trim() || undefined },
        }),
      ),
    onSuccess: () => {
      setName("");
      setDisplayName("");
      setAdding(false);
      void queries.invalidateQueries({ queryKey: ["products"] });
    },
  });

  const amend = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PATCH("/v1/products/{product}", {
          params: { path: { product: editing } },
          body: {
            ...(renameTo.trim() && renameTo.trim() !== editing ? { name: renameTo.trim() } : {}),
            display_name: showAs.trim(),
          },
        }),
      ),
    onSuccess: () => {
      setEditing("");
      void queries.invalidateQueries({ queryKey: ["products"] });
    },
  });

  const retire = useMutation({
    mutationFn: async (product: string) =>
      unwrap(await api.DELETE("/v1/products/{product}", { params: { path: { product } } })),
    onSuccess: () => void queries.invalidateQueries({ queryKey: ["products"] }),
  });

  const edit = (product: { name?: string; display_name?: string }) => {
    setEditing(product.name ?? "");
    setRenameTo(product.name ?? "");
    setShowAs(product.display_name || product.name || "");
    amend.reset();
  };

  const setEndOfLife = useMutation({
    mutationFn: async ({ product, on }: { product: string; on: string }) =>
      unwrap(
        await api.PUT("/v1/products/{product}/end-of-life", {
          params: { path: { product } },
          body: { on },
        }),
      ),
    onSuccess: () => void queries.invalidateQueries({ queryKey: ["products"] }),
  });

  const setMinimumSeverity = useMutation({
    mutationFn: async ({ product, minimum }: { product: string; minimum: Minimum }) =>
      unwrap(
        await api.PUT("/v1/products/{product}/minimum-severity", {
          params: { path: { product } },
          body: { minimum_severity: minimum },
        }),
      ),
    onSuccess: () => void queries.invalidateQueries({ queryKey: ["products"] }),
  });

  const setPublishes = useMutation({
    mutationFn: async ({ product, publishes }: { product: string; publishes: boolean }) =>
      unwrap(
        await api.PUT("/v1/products/{product}/publication", {
          params: { path: { product } },
          body: { publishes },
        }),
      ),
    onSuccess: () => void queries.invalidateQueries({ queryKey: ["products"] }),
  });

  const setPairs = useMutation({
    mutationFn: async ({
      product,
      share,
      approvers,
    }: {
      product: string;
      share: number;
      approvers: number;
    }) =>
      unwrap(
        await api.PUT("/v1/products/{product}/pair-thresholds", {
          params: { path: { product } },
          body: { share, approvers },
        }),
      ),
    onSuccess: () => void queries.invalidateQueries({ queryKey: ["products"] }),
  });

  const setOwnPackages = useMutation({
    mutationFn: async ({ product, prefixes }: { product: string; prefixes: string[] }) =>
      unwrap(
        await api.PUT("/v1/products/{product}/own-packages", {
          params: { path: { product } },
          body: { prefixes },
        }),
      ),
    onSuccess: () => void queries.invalidateQueries({ queryKey: ["products"] }),
  });

  const unsetOwnPackages = useMutation({
    mutationFn: async (product: string) =>
      unwrap(
        await api.DELETE("/v1/products/{product}/own-packages", {
          params: { path: { product } },
        }),
      ),
    onSuccess: () => void queries.invalidateQueries({ queryKey: ["products"] }),
  });

  if (products.isPending) return <Loading />;
  if (products.isError) {
    return <Failed error={products.error} what="The products could not be read." />;
  }

  const items = products.data?.items ?? [];
  // One instant for the whole table rather than a reading per row. Two rows
  // judged against two different "now"s is a difference nobody would ever see
  // reported, and a week-old threshold does not need better than this.
  //
  // Reading the clock is impure whether it happens here or inside a memo,
  // because a memo's body still runs during render. There is no pure source
  // for it: the answer this asks for is what the time is, and the alternatives
  // are state written from an effect, which is the pattern this same ruleset
  // argues against, or a field the server does not send.
  // eslint-disable-next-line react-hooks/purity -- The answer asked for is the time, which no pure source holds.
  const asOf = Date.now();

  return (
    <>
      <div className="screen-head">
        <h2>Products</h2>
        <p>Products are declared before scans can be filed against them.</p>
        {who.admin && <AddButton label="Add product" onClick={() => setAdding(true)} />}
      </div>

      <Unread
        of={scanning}
        what="How long a build may go unscanned could not be read, so nothing is flagged."
      />
      {setEndOfLife.isError && (
        <Failed error={setEndOfLife.error} what="That support date could not be set." />
      )}
      {setMinimumSeverity.isError && (
        <Failed error={setMinimumSeverity.error} what="That minimum severity could not be set." />
      )}
      {setPairs.isError && (
        <Failed error={setPairs.error} what="Those pair thresholds could not be set." />
      )}
      {setOwnPackages.isError && (
        <Failed error={setOwnPackages.error} what="Those packages could not be set." />
      )}
      {unsetOwnPackages.isError && (
        <Failed error={unsetOwnPackages.error} what="Those packages could not be unset." />
      )}
      {setPublishes.isError && (
        <Failed error={setPublishes.error} what="Whether it is published could not be set." />
      )}

      {items.length === 0 ? (
        <Empty
          title={
            !who.admin && who.everywhere ? "No product is open." : "You can reach no product yet."
          }
          detail={
            who.admin
              ? "Declare one before a build can file a scan against it."
              : who.everywhere
                ? "Your role reaches each product while it's open."
                : "An administrator grants a role before anything appears here."
          }
        />
      ) : (
        <Wide>
          <table>
            <thead>
              <tr>
                <th>Product</th>
                <th className="num">Branches</th>
                <th className="num">Tags</th>
                <th className="num">Variants</th>
                {/* Findings, not distinct issues: one issue at one component,
                    counted once per build it is in. The rail's own number is
                    the same unit and the tree's is not, so the column says
                    which. */}
                {counts && (
                  <th className="num" title="Open findings — an issue at a component, per build">
                    Open findings
                  </th>
                )}
                <th>Minimum severity</th>
                <th title="Raised when one proposer and approver pair makes this share of agreements, with at least this many approvers">
                  One pair
                </th>
                <th title="Operating system packages built here. What any other one installs is judged through that package">
                  Own packages
                </th>
                <th>Out of support</th>
                <th title="Its advisories and VEX documents are served to anyone, without signing in, where this deployment publishes">
                  Published
                </th>
                <th>Last inventory</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {items.map((product) => {
                const stale =
                  quietAfter !== undefined &&
                  !!product.last_scan_at &&
                  asOf - Date.parse(product.last_scan_at) > quietAfter * DAY_MS;
                return (
                  <tr key={product.name} className="row">
                    <td>
                      {/* The product's own page rather than its branches.
                          This table is an administration surface — a minimum
                          severity in a select, a date in an input — and "how is
                          this one doing" is a different question. */}
                      <Link to={productAt(product.name)} className="id">
                        {product.display_name || product.name}
                      </Link>
                      {product.display_name && product.display_name !== product.name && (
                        <>
                          <br />
                          <span className="id" style={{ color: "var(--faint)" }}>
                            {product.name}
                          </span>
                        </>
                      )}
                    </td>
                    <td className="num">{product.branches ?? 0}</td>
                    <td className="num">{product.tags ?? 0}</td>
                    <td className="num">{product.variants ?? 0}</td>
                    {counts && (
                      <HeldCell at={holding(who, "dependency", product.name)}>
                        {(product.open ?? 0).toLocaleString()}
                      </HeldCell>
                    )}
                    <td>
                      <MinimumSeverity
                        product={product.name ?? ""}
                        stated={product.minimum_severity ?? ""}
                        admin={who.admin}
                        onSet={(minimum) =>
                          setMinimumSeverity.mutate({ product: product.name ?? "", minimum })
                        }
                      />
                    </td>
                    <td>
                      <Pairs
                        product={product.name ?? ""}
                        share={product.pair_share ?? 0}
                        approvers={product.pair_approvers ?? 0}
                        admin={who.admin}
                        busy={setPairs.isPending}
                        onSet={(share, approvers) =>
                          setPairs.mutateAsync({ product: product.name ?? "", share, approvers })
                        }
                      />
                    </td>
                    <td>
                      <OwnPackages
                        product={product.name ?? ""}
                        prefixes={product.own_packages}
                        admin={who.admin}
                        busy={setOwnPackages.isPending || unsetOwnPackages.isPending}
                        onSet={(prefixes) =>
                          setOwnPackages.mutateAsync({ product: product.name ?? "", prefixes })
                        }
                        onUnset={() => unsetOwnPackages.mutateAsync(product.name ?? "")}
                      />
                    </td>
                    <td>
                      <EndOfLife
                        what={`${product.name} goes out of support`}
                        on={product.end_of_life ?? ""}
                        admin={who.admin}
                        onSet={(on) => setEndOfLife.mutate({ product: product.name ?? "", on })}
                      />
                    </td>
                    <td>
                      {who.admin ? (
                        <input
                          type="checkbox"
                          aria-label={`Publish ${product.name}'s security documents`}
                          checked={!!product.publishes}
                          disabled={setPublishes.isPending}
                          onChange={(event) =>
                            setPublishes.mutate({
                              product: product.name ?? "",
                              publishes: event.target.checked,
                            })
                          }
                        />
                      ) : product.publishes ? (
                        "yes"
                      ) : (
                        <span className="hint">no</span>
                      )}
                    </td>
                    <td
                      className={stale ? "" : "hint"}
                      style={stale ? { color: "var(--sev-high)", fontWeight: 600 } : undefined}
                    >
                      {product.last_scan_at ? (
                        <span title={on(product.last_scan_at)}>{since(product.last_scan_at)}</span>
                      ) : (
                        "never"
                      )}
                    </td>
                    <td className="rowacts">
                      <Link to={branchesAndTagsAt(product.name)} className="linkish">
                        Manage
                      </Link>
                      {who.admin && (
                        <>
                          <button
                            type="button"
                            className="linkish"
                            title="Correct what it is called."
                            onClick={() => edit(product)}
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            className="linkish"
                            title="The project this forks, whose published statements it takes."
                            onClick={() => setUpstreamOf(product.name ?? "")}
                          >
                            Upstream
                          </button>
                          <Link
                            to={repositoriesAt(product.name ?? "")}
                            className="linkish"
                            title="The hosts its source links open on, and which source is kept."
                          >
                            Repositories
                          </Link>
                          <button
                            type="button"
                            className="linkish"
                            style={{ color: "var(--muted)" }}
                            title="Take it out of use, with its releases and variants. Findings, decisions and published documents keep naming it."
                            disabled={retire.isPending}
                            onClick={() => retire.mutate(product.name ?? "")}
                          >
                            Retire
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </Wide>
      )}

      <UpstreamDrawer
        product={upstreamOf}
        open={upstreamOf !== ""}
        onClose={() => setUpstreamOf("")}
      />

      <RenameDrawer
        editing={editing}
        onClose={() => setEditing("")}
        save={amend}
        ready={renameTo.trim() !== "" && showAs.trim() !== ""}
        hint="Locked once a published document names it. The display name can always change."
        name={{
          value: renameTo,
          onChange: setRenameTo,
          placeholder: "sonic",
          hint: "What scans, paths and documents call it",
        }}
      >
        <Field
          label="Shown as"
          value={showAs}
          onChange={setShowAs}
          placeholder="SONiC"
          hint="What screens and reports show"
        />
      </RenameDrawer>

      <RetireRefused error={retire.error} />

      <Declare
        title="Add product"
        open={adding}
        onClose={() => setAdding(false)}
        onSubmit={() => declare.mutate()}
        error={declare.error}
        busy={declare.isPending || name.trim() === ""}
        ok="Add product"
        hint="Declared rather than created on first use, so a typo in a pipeline cannot invent a product."
      >
        <Field
          label="Name"
          value={name}
          onChange={setName}
          placeholder="sonic"
          hint="The name scans use for it. Capitals do not matter."
        />
        <Field
          label="Display name"
          value={displayName}
          onChange={setDisplayName}
          placeholder="SONiC"
          hint="Optional. Defaults to the name"
        />
      </Declare>
    </>
  );
}

// The words a minimum severity may be, plus the one that is not a word at all:
// following the deployment. Following is not the same as stating the
// deployment's current minimum severity — a product that stated it would stop following the next time
// the deployment changed its mind, and nobody would see that happen.
type Minimum = "" | (typeof MINIMUM_SEVERITIES)[number];

const minimums: Minimum[] = ["", ...MINIMUM_SEVERITIES];

// The least severity a product triages, and a way to say something else.
//
// Below it a finding is still recorded, still counted and still
// reportable; it is out of the working list, not out of the system. Shown to
// everybody because it explains a number, and editable by an administrator
// because hiding findings is what every other part of this gates.
function MinimumSeverity({
  product,
  stated,
  admin,
  onSet,
}: {
  product: string;
  stated: Minimum;
  admin: boolean;
  onSet: (minimum: Minimum) => void;
}) {
  if (!admin) {
    return stated ? <span>{stated}</span> : <span className="hint">deployment&rsquo;s</span>;
  }
  return (
    <select
      className="minimumseverity"
      value={stated}
      aria-label={`What ${product} considers worth triaging`}
      onChange={(event) => onSet(event.target.value as Minimum)}
      title="Below this a finding is still recorded and counted, and is out of the working list"
    >
      {minimums.map((word) => (
        <option key={word || "inherit"} value={word}>
          {word || "deployment\u2019s"}
        </option>
      ))}
    </select>
  );
}

// Pairs is a product's own thresholds for raising one pair of people agreeing
// to most of its work. Empty follows the deployment.
function Pairs({
  product,
  share,
  approvers,
  admin,
  busy,
  onSet,
}: {
  product: string;
  share: number;
  approvers: number;
  admin: boolean;
  busy: boolean;
  // Settles once the write has. The inputs stay open on a refusal, so what
  // was typed is still there to correct.
  onSet: (share: number, approvers: number) => Promise<unknown>;
}) {
  const [editing, setEditing] = useState(false);
  const [shareSaid, setShare] = useState(share ? String(share) : "");
  const [approversSaid, setApprovers] = useState(approvers ? String(approvers) : "");
  const said =
    share || approvers ? (
      <span>
        {share ? `${share}%` : "deployment\u2019s share"}
        {" · "}
        {approvers ? `${approvers} people` : "deployment\u2019s floor"}
      </span>
    ) : (
      <span className="hint">deployment&rsquo;s</span>
    );
  if (!admin) return said;
  if (!editing) {
    return (
      <button type="button" className="linkish" onClick={() => setEditing(true)}>
        {said}
      </button>
    );
  }
  return (
    <span>
      <input
        type="number"
        min={0}
        max={100}
        aria-label={`Share of ${product}'s agreements one pair may give, as a percentage`}
        placeholder="%"
        style={{ width: "6ch" }}
        value={shareSaid}
        onChange={(event) => setShare(event.target.value)}
      />{" "}
      <input
        type="number"
        min={0}
        aria-label={`Fewest people who may approve in ${product}`}
        placeholder="people"
        style={{ width: "7ch" }}
        value={approversSaid}
        onChange={(event) => setApprovers(event.target.value)}
      />{" "}
      <button
        type="button"
        className="linkish"
        disabled={busy}
        onClick={() => {
          onSet(Number(shareSaid) || 0, Number(approversSaid) || 0).then(
            () => setEditing(false),
            () => undefined,
          );
        }}
      >
        Save
      </button>
    </span>
  );
}

// OwnPackages is the package identifier prefixes naming a product's own
// operating system packages. Undefined is unset, which judges nothing through
// a package; empty names none, so every one is built elsewhere.
function OwnPackages({
  product,
  prefixes,
  admin,
  busy,
  onSet,
  onUnset,
}: {
  product: string;
  prefixes: string[] | undefined;
  admin: boolean;
  busy: boolean;
  // Each settles once the write has. The editor stays open on a refusal, so
  // what was ticked and typed is still there to correct.
  onSet: (prefixes: string[]) => Promise<unknown>;
  onUnset: () => Promise<unknown>;
}) {
  const [editing, setEditing] = useState(false);
  const [ticked, setTicked] = useState<string[]>(prefixes ?? []);
  const [typed, setTyped] = useState("");
  // The namespaces of the product's most recent build, read when the editor
  // opens, never for the table.
  const namespaces = useQuery({
    queryKey: ["products", product, "package-namespaces"],
    enabled: editing,
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/products/{product}/own-packages/namespaces", {
          params: { path: { product } },
        }),
      ),
  });
  const said =
    prefixes === undefined ? (
      <span className="hint" title="Nothing is judged through the package that installed it">
        not set
      </span>
    ) : prefixes.length > 0 ? (
      <span className="id">{prefixes.join(", ")}</span>
    ) : (
      <span className="hint" title="Every OS package is built elsewhere">
        none
      </span>
    );
  if (!admin) return said;
  if (!editing) {
    return (
      <button
        type="button"
        className="linkish"
        onClick={() => {
          setTicked(prefixes ?? []);
          setTyped("");
          setEditing(true);
        }}
      >
        {said}
      </button>
    );
  }
  // What the build holds, then what is set and the build does not hold, so a
  // prefix set earlier is never dropped by saving.
  const found = (namespaces.data?.items ?? []).map((one) => ({
    prefix: one.prefix,
    components: one.components as number | undefined,
  }));
  const rows = [
    ...found,
    ...(prefixes ?? [])
      .filter((prefix) => !found.some((one) => one.prefix === prefix))
      .map((prefix) => ({ prefix, components: undefined as number | undefined })),
  ];
  function toggle(prefix: string, on: boolean) {
    setTicked((was) => (on ? [...was, prefix] : was.filter((each) => each !== prefix)));
  }
  return (
    <span>
      {namespaces.isPending && <span className="hint">Reading packages…</span>}
      {namespaces.isError && (
        <span className="hint" title="Type the prefixes below">
          Packages couldn't be read
        </span>
      )}
      {rows.map((row) => (
        <label key={row.prefix} style={{ display: "block" }}>
          <input
            type="checkbox"
            checked={ticked.includes(row.prefix)}
            onChange={(event) => toggle(row.prefix, event.target.checked)}
          />{" "}
          <span className="id">{row.prefix}</span>
          {row.components !== undefined && (
            <span className="hint"> · {row.components.toLocaleString()}</span>
          )}
        </label>
      ))}
      <textarea
        aria-label={`Further package identifier prefixes of ${product}'s own packages, one to a line`}
        placeholder="pkg:deb/sonic/"
        rows={2}
        style={{ width: "24ch" }}
        value={typed}
        onChange={(event) => setTyped(event.target.value)}
      />{" "}
      <button
        type="button"
        className="linkish"
        disabled={busy}
        onClick={() => {
          const more = typed
            .split("\n")
            .map((line) => line.trim())
            .filter((line) => line !== "" && !ticked.includes(line));
          onSet([...ticked, ...more]).then(
            () => setEditing(false),
            () => undefined,
          );
        }}
      >
        Save
      </button>{" "}
      <button
        type="button"
        className="linkish"
        disabled={busy || prefixes === undefined}
        title="Judge nothing through the package that installed it"
        onClick={() =>
          onUnset().then(
            () => setEditing(false),
            () => undefined,
          )
        }
      >
        Unset
      </button>
    </span>
  );
}
