// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { decidedAs } from "../ui/decided";
import { Loading } from "../ui/Loading";
import { Link, useParams } from "react-router-dom";
import { useIssue } from "../api/issue";
import { Empty } from "../ui/Empty";
import { Failed } from "../ui/Failed";
import { Severity, Exploited } from "../ui/Severity";
import { IssueAdvisory } from "./IssueAdvisory";
import { IssueNotes } from "./FindingNotes";
import { useWho } from "../app/session";
import { useRowOpener } from "../ui/opens";
import { Wide } from "../ui/Wide";
import { on } from "../ui/when";
import { findingAt } from "../app/routes";
import { fixTaken } from "../ui/fixTaken";

// One issue, everywhere it sits.
//
// The work starts from an issue as often as from a product. "A critical
// just landed in openssl — which of our products ship an affected version" is
// answered here once rather than a product at a time.
//
// One row per build and component, not per occurrence: the same component in
// two builds is two things somebody ships, and sixty occurrences of it in one build
// is one piece of work with a count.
export function Issue() {
  const { issue: vulnerability = "" } = useParams();
  const who = useWho();
  const opener = useRowOpener();
  // The identity alone. A note records who wrote it by the name they sign in
  // under, and a display name is a label anybody can be given, so ownership
  // does not turn on one.
  const mine = (writtenBy: string) => !!who.data && writtenBy === who.data.identity;
  const found = useIssue(vulnerability);

  if (found.isPending) return <Loading />;
  if (found.isError) {
    // Nothing you can read carrying the issue is an empty answer rather than a
    // refusal, and it is drawn below; an error here is a read that did not
    // happen.
    return (
      <>
        <div className="screen-head">
          <h2>
            <span className="id">{vulnerability}</span>
          </h2>
        </div>
        <Failed error={found.error} what="This issue could not be read." />
      </>
    );
  }

  const it = found.data;
  const rows = it?.items ?? [];
  // The products carrying it, once each and in the order they appear. An
  // advisory names a flaw together with the product it is covered in, and
  // this issue may sit in several.
  // Anything of it still undisclosed there is folded in per
  // product, because one undisclosed occurrence makes the whole of it undisclosed
  // for anybody deciding what may be said about it.
  const products = Array.from(
    rows
      .reduce((seen, row) => {
        const name = row.product ?? "";
        if (!name) return seen;
        const held = seen.get(name);
        seen.set(name, {
          called: held?.called || row.product_name || name,
          undisclosed: !!held?.undisclosed || !!row.undisclosed,
        });
        return seen;
      }, new Map<string, { called: string; undisclosed: boolean }>())
      .entries(),
  ).map(([name, held]) => ({ name, ...held }));
  return (
    <>
      <div className="screen-head">
        <h2>
          <span className="id">{it?.vulnerability}</span> <Severity word={it?.severity} />{" "}
          {it?.exploited && <Exploited when />}
        </h2>
        <p>
          {(it?.products ?? 0).toLocaleString()}{" "}
          {(it?.products ?? 0) === 1 ? "product" : "products"} · {(it?.total ?? 0).toLocaleString()}{" "}
          {(it?.total ?? 0) === 1 ? "build and component" : "builds and components"} carry it — one
          row per build and component, however many occurrences each sits at
        </p>
      </div>

      {(it?.aliases ?? []).length > 0 && (
        <p className="hint" style={{ marginBottom: 10 }}>
          Also known as <span className="id">{(it?.aliases ?? []).join(" · ")}</span>
        </p>
      )}
      {it?.dates === "stated" && it.published && (
        <p className="hint" style={{ marginBottom: 10 }} title="As OSV states">
          Published {on(it.published)}
          {it.modified && <> · updated {on(it.modified)}</>}
        </p>
      )}
      {it?.dates === "unknown" && (
        <p className="hint" style={{ marginBottom: 10 }} title="OSV has no record of it">
          Publication date unknown
        </p>
      )}
      {it?.dates === "unasked" && (
        <p className="hint" style={{ marginBottom: 10 }} title="OSV hasn't been asked about it yet">
          Publication date not asked yet
        </p>
      )}
      {(it?.merged ?? []).map((one) => (
        <p key={one.vulnerability} className="hint" style={{ marginBottom: 10 }}>
          Merged from <span className="id">{one.vulnerability}</span> on {on(one.merged_at)}, when a
          report named both
        </p>
      ))}

      {it?.description && (
        <div className="card" style={{ marginBottom: 12 }}>
          {/* What a scan file said is shown and never rendered. */}
          <p style={{ whiteSpace: "pre-wrap", margin: 0 }}>{it.description}</p>
        </div>
      )}

      {/* The one output of this tool that leaves the company. Per product,
          because that is the grain of the document. */}
      {products.length > 0 && (
        <IssueAdvisory
          vulnerability={it?.vulnerability ?? ""}
          products={products}
          recorded={(it?.items ?? []).some((row) => row.recorded)}
        />
      )}

      {/* What people have written about this issue, a product at a time. The
          thread is here whether or not anybody has decided anything, which is
          the whole of what separates it from a decision's comments. */}
      {products.length > 0 && (
        <IssueNotes vulnerability={it?.vulnerability ?? ""} products={products} mine={mine} />
      )}

      {rows.length === 0 ? (
        <Empty title="Nothing carries it." detail="Nothing open in what you can see holds this." />
      ) : (
        <Wide>
          <table>
            <thead>
              <tr>
                <th>Product</th>
                <th>Build</th>
                <th>Component</th>
                <th
                  className="num"
                  title="Each way this component enters the build, judged on its own"
                >
                  Occurrences
                </th>
                <th>State</th>
                <th>Due</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const to = findingAt(
                  {
                    product: row.product ?? "",
                    branch_or_tag: row.branch_or_tag ?? "",
                    variant: row.variant ?? "",
                  },
                  { ...row, vulnerability: it?.vulnerability },
                );
                return (
                  <tr
                    key={`${row.product} ${row.branch_or_tag} ${row.variant} ${row.component} ${row.version}`}
                    className="row opens"
                    onClick={opener(to)}
                  >
                    <td>{row.product_name || row.product}</td>
                    <td className="hint">
                      {row.branch_or_tag} · {row.variant}
                    </td>
                    <td>
                      <Link to={to} className="id">
                        {row.component}
                      </Link>{" "}
                      <span className="id" style={{ color: "var(--faint)" }}>
                        {row.version}
                      </span>
                      {row.undisclosed && (
                        <>
                          {" "}
                          <span className="state waiting" title="Not disclosed">
                            undisclosed
                          </span>
                        </>
                      )}
                    </td>
                    <td className="num">{row.occurrences}</td>
                    <td>
                      <span className={`state ${decidedAs(row.state).cls}`}>
                        {decidedAs(row.state).word}
                      </span>
                    </td>
                    <td className="hint">
                      {row.due ?? "—"}
                      {row.fixed_in && (
                        <>
                          {" "}
                          · fixed in{" "}
                          <span className="id">{fixTaken(row.fixed_in, row.fixed_package)}</span>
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

      {(it?.total ?? 0) > rows.length && (
        <p className="hint" style={{ marginTop: 10 }}>
          Showing {rows.length.toLocaleString()} of {(it?.total ?? 0).toLocaleString()}.
        </p>
      )}
    </>
  );
}
