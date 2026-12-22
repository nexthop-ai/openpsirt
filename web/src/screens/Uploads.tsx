// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { Loading } from "../ui/Loading";
import { at as minute, on } from "../ui/when";
import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { api, type Body } from "../api/client";
import { PAGE, unwrap } from "../api/queries";
import { Carried } from "../ui/Carried";
import { CarriedPatches } from "../ui/CarriedPatches";
import { Empty } from "../ui/Empty";
import { Failed } from "../ui/Failed";
import { Fab } from "../ui/Drawer";
import { Icon } from "../ui/Icons";
import { UploadDrawer } from "../ui/Upload";
import { Wide } from "../ui/Wide";
import { sizeSaid } from "../ui/size";
import { inventoryChangesAt, runAt, uploadsAt, type Build, type UploadType } from "../app/routes";
import { linkTo } from "../api/links";
import { useWho } from "../app/session";
import { counted as familyCounted, holding } from "../app/families";
import { HeldLine } from "../ui/HeldLine";
import { AnalysisRuns, Documents } from "./UploadLists";
import { Paged } from "../ui/Paged";
import { usePage } from "../ui/paging";

// How often a page holding an unsettled upload is asked for again.
const UNSETTLED = 15_000;

// The tabs, one per kind of upload, in the order the server lists them. The
// label is plain words and the acronym is on hover.
const TABS: { type: UploadType; label: string; title: string }[] = [
  { type: "sbom", label: "SBOMs", title: "Software bills of materials" },
  { type: "sarif", label: "Static analysis", title: "SARIF runs from static analyzers" },
  {
    type: "vex",
    label: "VEX documents",
    title: "Vulnerability Exploitability eXchange. All builds of this product",
  },
  {
    type: "supplier-advisory",
    label: "Supplier advisories",
    title: "CSAF security advisories. All builds of this product",
  },
];

// Everything one build was sent, one tab per kind of upload. SBOMs and static
// analysis runs are this build's; VEX documents and supplier advisories are
// its product's, so every build of the product shows the same ones.
//
// The tabs come from the every-kind list, which leaves out a kind the reader
// may not read. Each tab's rows come from that kind's own list.
export function Uploads() {
  const { product = "", branch_or_tag: branchOrTag = "", variant = "", type } = useParams();
  const build = { product, branch_or_tag: branchOrTag, variant };
  const [uploading, setUploading] = useState(false);

  const kinds = useQuery({
    queryKey: ["uploads", product, branchOrTag, variant],
    queryFn: async () =>
      unwrap(
        await api.GET(
          "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/uploads",
          {
            params: { path: { product, branch_or_tag: branchOrTag, variant } },
          },
        ),
      ),
    refetchInterval: (query) =>
      query.state.data?.items?.some((each) => each.latest?.status === "in-progress")
        ? UNSETTLED
        : false,
  });
  const listed = kinds.data?.items ?? [];
  // The ones the reader may read, once the list says which. Where it cannot
  // be read, every tab, and each kind's own list says whether it answers.
  const shown = kinds.isSuccess
    ? TABS.filter((tab) => listed.some((each) => each.type === tab.type))
    : TABS;
  const tab = shown.find((each) => each.type === (type ?? "sbom"))?.type ?? "sbom";

  return (
    <>
      <div className="screen-head">
        <h2>Uploads</h2>
        <p>
          {product} · {branchOrTag} · {variant}
        </p>
        <span style={{ marginLeft: "auto" }} className="noprint">
          <button type="button" className="btn" onClick={() => setUploading(true)}>
            <Icon name="upload" size={14} /> Upload inventory
          </button>
        </span>
      </div>

      {kinds.isError && <Failed error={kinds.error} what="The uploads could not be read." />}

      {/* The tab is in the address, so a link lands on one kind and the
          back button leaves it. */}
      <nav className="tabs2" aria-label="Upload types">
        {shown.map((each) => {
          const held = listed.find((one) => one.type === each.type);
          const wrong = held?.latest?.status === "failed" || held?.latest?.status === "refused";
          return (
            <Link
              key={each.type}
              to={uploadsAt(build, each.type)}
              className={wrong ? "tab2 urgent" : "tab2"}
              title={wrong ? `${each.title}. The newest one ${held?.latest?.status}` : each.title}
              aria-selected={tab === each.type}
              aria-current={tab === each.type ? "page" : undefined}
            >
              {each.label}
              {held && <span className="n">{held.total.toLocaleString()}</span>}
            </Link>
          );
        })}
      </nav>

      {kinds.isPending ? (
        <Loading />
      ) : tab === "sarif" ? (
        <AnalysisRuns build={build} />
      ) : tab === "vex" || tab === "supplier-advisory" ? (
        // Keyed so a page reached on one kind is not carried to the other.
        <Documents key={`${product} ${tab}`} product={product} type={tab} />
      ) : (
        <SBOMs build={build} />
      )}

      <Fab label="Upload inventory" onClick={() => setUploading(true)} />
      <UploadDrawer open={uploading} onClose={() => setUploading(false)} />
    </>
  );
}

// Each build's SBOM uploads, and what the scan of them found.
//
// A build quietly dropping out is the failure that makes everything else
// wrong, so a build that has gone quiet is named at the top rather than being
// invisible on the screen about it.
function SBOMs({ build }: { build: Build }) {
  const { product, branch_or_tag: branchOrTag, variant } = build;
  const at = build;
  // What a run opened and closed are dependency findings, narrowed to the
  // reader: a reader who does not read them here would see a zero on every row.
  const dependencies = holding(useWho().data, "dependency", product);
  const changes = familyCounted(dependencies);
  const { offset, go } = usePage();
  const scans = useQuery({
    queryKey: ["scans", product, branchOrTag, variant, offset],
    queryFn: async () =>
      unwrap(
        await api.GET(
          "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/sboms",
          {
            params: {
              path: { product, branch_or_tag: branchOrTag, variant },
              query: { limit: PAGE, offset },
            },
          },
        ),
      ),
    // Asked again only while an upload on the page is still being read or
    // scanned: a settled page has nothing to move, and a page of receipts is
    // an expensive answer to ask for on a timer. An upload from here asks
    // again through the drawer, and one from a pipeline is shown when the
    // screen is opened or returned to.
    refetchInterval: (query) =>
      query.state.data?.items?.some((r) => r.state === "reading" || r.state === "scanning")
        ? UNSETTLED
        : false,
  });
  const scanning = useQuery({
    queryKey: ["scanning", product],
    queryFn: async () =>
      unwrap(await api.GET("/v1/last-uploads", { params: { query: { product } } })),
  });
  const quiet = (scanning.data?.items ?? []).filter((b) => b.quiet);
  // The total, against the number named. These rows are named
  // rather than counted, so the page is what a reader sees — but a page short
  // of the answer named some builds and stayed silent about the rest, which on
  // this screen reads as "those are the quiet ones".
  const quietTotal = scanning.data?.quiet ?? 0;
  // Silence on a release that has gone out of support is expected rather than
  // a fault, so it is said quietly rather than raised — but it is still said.
  // "Not scanned, and that is fine" and "not mentioned" are different answers.
  const retired = (scanning.data?.items ?? []).filter((b) => b.out_of_support && b.quiet_days > 0);

  if (scans.isPending) return <Loading />;
  if (scans.isError) return <Failed error={scans.error} what="The SBOMs could not be read." />;

  const items = scans.data?.items ?? [];
  const total = scans.data?.total ?? items.length;
  const measured = scans.data?.measured_against;

  return (
    <>
      {scanning.isError && (
        <Failed error={scanning.error} what="Which builds have gone quiet could not be read." />
      )}

      {quiet.map((build) => (
        <div
          className="alert"
          key={`${build.branch_or_tag} ${build.variant}`}
          style={{ marginBottom: 10 }}
        >
          <strong>
            {build.branch_or_tag} · {build.variant}: no inventory
            {build.last_received_at ? ` for ${build.quiet_days} days` : " ever"}
          </strong>
          <span>
            {build.last_received_at
              ? "Nothing has arrived. A build that stops being scanned looks healthy."
              : `Declared ${build.quiet_days} days ago, and nothing has ever been filed against it.`}
          </span>
        </div>
      ))}

      {quietTotal > quiet.length && (
        <p className="hint" style={{ marginBottom: 10 }}>
          {(quietTotal - quiet.length).toLocaleString()} more{" "}
          {quietTotal - quiet.length === 1 ? "build has" : "builds have"} gone quiet here and are
          not named above. Last upload per build lists them all.
        </p>
      )}

      {retired.length > 0 && (
        <p className="hint" style={{ marginBottom: 10 }}>
          {retired.map((build) => `${build.branch_or_tag} · ${build.variant}`).join(", ")}
          {retired.length === 1 ? " is" : " are"} out of support, so nothing is expected to arrive
          for {retired.length === 1 ? "it" : "them"}. The findings and the history stay.
        </p>
      )}

      {items.length > 0 && <HeldLine at={dependencies} />}

      {total === 0 ? (
        <Empty
          title="Nothing has been uploaded here."
          detail="A build pipeline uploads an inventory, or somebody does from the button above, and what became of it appears here."
        />
      ) : (
        <Wide>
          <table>
            <thead>
              <tr>
                <th>Received</th>
                <th>Built</th>
                <th>State</th>
                {changes && <th className="num">Opened</th>}
                {changes && <th className="num">Closed</th>}
                <th>Sent</th>
                <th className="num">Placed</th>
                <th>Inventory moved</th>
                <th>Measured with</th>
                <th>Serial</th>
              </tr>
            </thead>
            <tbody>
              {items.map((scan) => (
                <tr key={scan.scan_id}>
                  <td>{minute(scan.received_at)}</td>
                  <td className="hint">{minute(scan.built_at)}</td>
                  <td>
                    {/* The run's own page, where there is one: a state
                        word is where somebody asks "what did it find". */}
                    {scan.run_id ? (
                      <Link
                        to={runAt({ product, branch_or_tag: branchOrTag, variant }, scan.run_id)}
                        title="The known vulnerability scan: what it changed, and the tooling it was measured with"
                      >
                        <State state={scan.state} />
                      </Link>
                    ) : (
                      <State state={scan.state} />
                    )}
                    {scan.failure && (
                      <div className="hint" style={{ marginTop: 4 }}>
                        {scan.failure}
                      </div>
                    )}
                    {/* A scanner that answers and warns its answer is coarse
                        is qualifying every finding of that run. Shown beside a
                        run that worked, because that is when it is said. */}
                    {scan.caution && (
                      <div
                        className="hint"
                        style={{ marginTop: 4 }}
                        title="A warning from a scan that still succeeded"
                      >
                        ⚠ {scan.caution}
                      </div>
                    )}
                    {scan.checked?.caution && (
                      <div
                        className="hint"
                        style={{ marginTop: 4 }}
                        title="A warning from the check of this inventory once it was replaced"
                      >
                        ⚠ {scan.checked.caution}
                      </div>
                    )}
                    {scan.checked?.found_after_fixed ? (
                      <div
                        className="hint"
                        style={{ marginTop: 4 }}
                        title="Published while this inventory was current, and gone from the one that replaced it"
                      >
                        {counted(scan.checked.found_after_fixed)} found after fixed
                      </div>
                    ) : null}
                  </td>
                  {/* Grouped, like every other count here. Seven thousand
                      findings written as 7587 is a number somebody has to
                      count the digits of.

                      A run that changed nothing says 0. Nothing at all is
                      left blank, which is the row of an upload whose run is
                      reported against a newer one — a run covers a build
                      rather than an upload — and of one no run has answered
                      yet. Drawn as a dash, both of those read as "this upload
                      opened nothing", which is a statement about a scan that
                      never read it. */}
                  {changes && <td className="num">{counted(scan.opened)}</td>}
                  {changes && <td className="num">{counted(scan.closed)}</td>}
                  <td>
                    <Sent at={at} scan={scan.scan_id ?? 0} sent={scan.sent ?? []} />
                  </td>
                  <td className="num">
                    <Placed components={scan.components} placed={scan.placed} />
                  </td>
                  {/* What this upload did to the build's contents, against the
                      upload before it. The row somebody is on when they ask
                      why a build grew by two hundred dependencies overnight,
                      and the names behind it are a click away. */}
                  <td>
                    <Moved at={at} scan={scan.scan_id ?? 0} inventory={scan.inventory} />
                  </td>
                  {/* What the run answering *this* upload was made with,
                      rather than what the newest run was. A page spanning a
                      scanner upgrade, or a vulnerability database that
                      stopped moving, is exactly what somebody reads this
                      screen to notice — and it is what makes a corrected feed
                      answerable afterwards. */}
                  <td className="hint">
                    {scan.measured ? (
                      <span
                        title={
                          `${scan.measured.scanner ?? ""} ${scan.measured.scanner_version ?? ""}` +
                          `, vulnerability database ${scan.measured.database_version || "unstated"}` +
                          (scan.measured.ran_here ? "" : ", run by the build rather than here")
                        }
                      >
                        {shortly(scan.measured.database_version) || "—"}
                        {scan.measured.scanner_version && (
                          <>
                            <br />
                            <span style={{ color: "var(--faint)" }}>
                              {scan.measured.scanner} {scan.measured.scanner_version}
                            </span>
                          </>
                        )}
                      </span>
                    ) : (
                      ""
                    )}
                  </td>
                  {/* A document that named itself, or an em dash. An empty
                      cell reads as a column that failed to load rather than
                      as a producer that supplied no serial. */}
                  <td className="id hint">{scan.serial || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Wide>
      )}
      <Paged shown={items.length} total={total} offset={offset} limit={PAGE} onGo={go} />

      {measured && (
        <div className="card" style={{ marginTop: 16 }}>
          <h3 title="Every inventory is scanned here, on a schedule, by the same scanner against the same database, so counts compare between products">
            Scanner
          </h3>
          <div className="scores">
            <div className="score">
              <span className="n">{measured.scanner ?? "—"}</span>
              <span className="l">Scanner</span>
            </div>
            <div className="score">
              <span className="n">{measured.scanner_version ?? "—"}</span>
              <span className="l">Version</span>
            </div>
            <div className="score">
              <span className="n">{measured.database_version ?? "—"}</span>
              <span className="l">Vulnerability data</span>
            </div>
            <div className="score">
              <span className="n">{on(measured.ran_at) || "—"}</span>
              <span className="l">Last run</span>
            </div>
          </div>
        </div>
      )}

      {/* What this line would inherit from another, and which of it to take.
          Here because this is the screen somebody is on when a line
          has just had its first scan, which is the moment the question
          arises. */}
      <Carried at={{ product, branch_or_tag: branchOrTag, variant }} />

      {/* What the build says about itself, which is the other half of what it
          sent: the inventory says what it ships and this says what it has
          already dealt with. Folded by default — most visits are
          about whether a scan landed. */}
      <CarriedPatches at={{ product, branch_or_tag: branchOrTag, variant }} />
    </>
  );
}

// The documents an upload was made of, and whether they are still here.
//
// The record outlives the files: a branch build's contents are let go once
// they have been read, because the next night supersedes them, and a tagged
// release keeps them because re-scanning it years from now needs what it
// contained. Both read back as what arrived, so an upload whose files are gone
// does not look like one that arrived with nothing.
//
// The hash is on the title rather than on the row. Somebody needs it about
// once — when a build is asked to send a file again and the second copy has to
// be checked against the first — and a column of hexadecimal on every row for
// that is a table nobody can read.
//
// One that is still here is a link. Retaining a tag's documents is what makes
// re-scanning a release later possible, and without a route that hands one
// back the inventory a release was scanned against is answered from the build
// system, which is the copy that may have moved since. One whose contents were
// let go is not a link, because a link that answers 410 is a control that
// looks like it works.
function Sent({
  at,
  scan,
  sent,
}: {
  at: { product: string; branch_or_tag: string; variant: string };
  scan: number;
  sent: {
    document_id?: number;
    kind?: string;
    size_bytes?: number;
    hash?: string;
    held?: boolean;
  }[];
}) {
  if (sent.length === 0) return <span className="hint">—</span>;
  const where = (document: number) =>
    linkTo(
      "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/sboms/{sbom}/documents/{document}",
      {
        path: {
          product: at.product,
          branch_or_tag: at.branch_or_tag,
          variant: at.variant,
          sbom: scan,
          document,
        },
      },
    );
  return (
    <span className="sent">
      {sent.map((doc, i) => {
        const what = doc.kind === "suppressions" ? "suppressions" : "inventory";
        const said = `${doc.hash ?? ""}${doc.held ? "" : " — contents let go; the record of what arrived is kept"}`;
        if (!doc.held || !doc.document_id) {
          return (
            <span key={`${doc.kind}-${i}`} className="doc letgo" title={said}>
              {what} {sizeSaid(doc.size_bytes ?? 0)}
            </span>
          );
        }
        return (
          <a
            key={`${doc.kind}-${i}`}
            className="doc"
            href={where(doc.document_id)}
            title={`Download it as it arrived — ${said}`}
          >
            {what} {sizeSaid(doc.size_bytes ?? 0)}
          </a>
        );
      })}
    </span>
  );
}

// A count of what a run changed, or nothing where this row is not where that
// is reported.
//
// Zero is an answer: a nightly run that opened nothing is a fact about the
// night. Absent is a different one — the run that answers this upload is
// reported against a newer upload, because a run covers a build rather than an
// upload, or no run has answered it yet. Drawn as a dash, both of those read
// as a scan that looked and found nothing.
function counted(howMany?: number | null) {
  if (howMany == null) return "";
  return howMany.toLocaleString();
}

// The share of an inventory anything placed in the graph.
//
// The pair, not one number. A document that places none of its components
// produces findings that are each correct and cannot answer "why is this
// here" about any of them — and one unplaced component is ordinary while a
// producer emitting none of the edges is not. Only the ratio tells the two
// apart, so the ratio is what is drawn.
//
// Marked when nothing was placed, because that is the case somebody has to
// notice: it means the dependency tree for this build will be empty and every
// finding in it will say nothing recorded what pulls it in.
function Placed({ components, placed }: { components?: number; placed?: number }) {
  if (components == null || placed == null) return <span className="hint">—</span>;
  const none = components > 0 && placed === 0;
  return (
    <span
      className={none ? "state lapsed" : undefined}
      title={
        none
          ? "This inventory lists no dependencies, so the tree " +
            "for this build is empty and no finding can say why it is here."
          : `${placed.toLocaleString()} of ${components.toLocaleString()} components are placed in the graph`
      }
    >
      {placed.toLocaleString()} / {components.toLocaleString()}
    </span>
  );
}

// What one upload changed about the build's contents, counted by name.
//
// Nothing at all for the first upload read for a build, which is a picture
// rather than a change to one, and for one nothing has read yet. A rebuild
// that moved nothing says so: zero and no answer are different statements,
// and a dash for both reads as the second.
function Moved({
  at,
  scan,
  inventory,
}: {
  at: { product: string; branch_or_tag: string; variant: string };
  scan: number;
  inventory?: { added?: number; removed?: number; changed?: number };
}) {
  if (!inventory) return <span className="hint">—</span>;
  const added = inventory.added ?? 0;
  const removed = inventory.removed ?? 0;
  const changed = inventory.changed ?? 0;
  const where = inventoryChangesAt(at, scan);
  if (added + removed + changed === 0) {
    return (
      <Link to={where} className="hint" title="Nothing about this build's contents moved">
        no change
      </Link>
    );
  }
  // Said in words rather than in signs. A cell reading "−4 +6 ~11" is three
  // numbers somebody has to hover to name, on the screen they came to for one
  // of the three.
  //
  // Removals first, and marked: a build that stopped describing a dependency
  // looks exactly like one that stopped shipping it.
  const said = [
    { n: removed, word: "removed", marked: true },
    { n: added, word: "added", marked: false },
    { n: changed, word: "moved", marked: false },
  ].filter((each) => each.n > 0);
  return (
    <Link to={where} title="What this upload changed about the build's contents">
      {said.map((each, i) => (
        <span key={each.word} className={each.marked ? "sev high" : undefined}>
          {i > 0 && " · "}
          {each.n.toLocaleString()} {each.word}
        </span>
      ))}
    </Link>
  );
}

// The vocabulary the server declares for what an upload is doing, read out of
// the generated client rather than retyped.
type Uploaded = NonNullable<Body<"ReceiptBody">["state"]>;

// The states an upload passes through, and the one it can end in.
//
// One table keyed on the vocabulary the server declares, so a state has its
// label and its color together. Keyed on the generated union, a state the
// server adds is a compile error at this table rather than a silent neutral
// badge.
const STATES: Record<Uploaded, { cls: string; label: string; means: string }> = {
  reading: {
    cls: "waiting",
    label: "Queued — parsing",
    means: "accepted, not yet parsed",
  },
  scanning: {
    cls: "waiting",
    label: "Scanning",
    means: "parsed; the vulnerability scan is still running",
  },
  scanned: { cls: "agreed", label: "Completed", means: "complete" },
  failed: {
    cls: "bad",
    label: "Failed",
    means: "it did not finish, and the reason is beside it",
  },
};

function State({ state }: { state?: string }) {
  const it = state ? STATES[state as Uploaded] : undefined;
  if (!it) return <span className="state open">{state ?? "—"}</span>;
  return (
    <span className={`state ${it.cls}`} title={it.means}>
      {it.label}
    </span>
  );
}

// A vulnerability database's version, short enough for a column.
//
// Producers stamp it as a full timestamp, which wraps over two lines beside
// everything else on the row and says nothing the date does not. The whole of
// it is on the title, where somebody comparing two runs to the minute can
// still read it.
function shortly(version: string | undefined): string {
  if (!version) return "";
  return version.length > 10 && version[4] === "-" ? on(version) : version;
}
