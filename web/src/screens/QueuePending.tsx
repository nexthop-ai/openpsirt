// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useMutation, useQueryClient } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { api, type Body } from "../api/client";
import { PAGE, unwrap } from "../api/queries";
import { Failed } from "../ui/Failed";
import { Paged } from "../ui/Paged";
import { Severity } from "../ui/Severity";
import type { PageMove } from "../ui/paging";

// AssessmentRow is one decision about how bad an issue is.
type AssessmentRow = Body<"AssessmentBody">;

// The two things waiting for a second person that are not decisions.
//
// A movement of a disclosure date and a severity rating both hide risk on one
// person's say-so unless somebody agrees, which is why they are in the review
// queue at all — and neither is a decision about code, so neither shares the card, the
// selection or the batch that the decisions use. They are here together because
// what they have in common is exactly that.

// said is how many there are, or the page length where the server reported no
// total.
//
// A page length printed bare is a count of the page rather than of the list,
// and the reader has no way to tell which they are looking at — so where the
// figure is the page's, the pager under the section is what says so. Both
// routes here do report a total; the fallback is for a response that somehow
// carries none, and it is never the whole story on its own.
function said(shown: number, total?: number): string {
  if (total != null && total > 0) return total.toLocaleString();
  return shown.toLocaleString();
}

// What either section is drawn from: one page of what waits, and where the
// page sits in the whole.
type Pending<T> = {
  waiting: T[];
  // The number waiting in all. Without it the page length is printed as the
  // figure.
  total?: number;
  // The offset this page starts at, and the controls that move it, so every
  // row the total counts is reachable.
  offset?: number;
  onGo?: PageMove;
  // Where paging brings the reader: the section's heading, since it sits
  // under the queue.
  top?: (element: HTMLElement | null) => void;
  // A failed read, so the section says so rather than drawing nothing. Absent
  // and empty look identical, and empty is the ordinary state here.
  error?: unknown;
};

// One section of what waits for a second person: its heading, its cards, the
// agreement each card offers, and the pager. A read that failed says so, and
// nothing waiting draws nothing.
function PendingSection<T extends { id?: number }>({
  waiting,
  total,
  offset = 0,
  onGo,
  top,
  error,
  id,
  heading,
  saying,
  unread,
  agreeTo,
  onAgreed,
  card,
}: Pending<T> & {
  id: string;
  heading: string;
  // What the count above the cards counts.
  saying: string;
  // What a failed read says could not be read.
  unread: string;
  // Sends one agreement, by the row's identifier.
  agreeTo: (id: number) => Promise<unknown>;
  // Reads again what an agreement moves. The key is written where the section
  // is drawn, as a literal the invalidation check reads.
  onAgreed: () => void;
  card: (row: T, agree: () => void, busy: boolean) => ReactNode;
}) {
  const agree = useMutation({
    mutationFn: agreeTo,
    onSuccess: onAgreed,
  });

  if (error != null) {
    return (
      <div style={{ marginTop: 22 }}>
        <Failed error={error} what={unread} />
      </div>
    );
  }
  if (waiting.length === 0) return null;

  return (
    <>
      <div className="screen-head" id={id} ref={top} style={{ marginTop: 22 }}>
        <h2>{heading}</h2>
        <p>
          {said(waiting.length, total)} · {saying}
        </p>
      </div>
      {agree.error != null && <Failed error={agree.error} what="That could not be agreed to." />}
      <div className="queue">
        {waiting.map((row) => (
          <div className="card" key={row.id}>
            {card(row, () => agree.mutate(row.id ?? 0), agree.isPending)}
          </div>
        ))}
      </div>
      <Paged shown={waiting.length} total={total} offset={offset} limit={PAGE} onGo={onGo} />
    </>
  );
}

// Movements of a disclosure date waiting for a second person.
//
// The reason is the whole of what is being agreed to. A movement changes a
// date somebody outside could hold us to, and the only thing distinguishing a
// decision from a habit is why, so the reason leads and the dates follow it.
//
// Which act it is leads the dates, because an embargo ending later and one
// ending sooner are different things to agree to.
//
// A request of your own is shown and cannot be agreed to. The person who
// asked may not be the one who agrees, which is the control the threshold
// exists to reach; hiding it would leave somebody hunting for what is holding
// their case up.
export function Embargoes(pending: Pending<Body<"PendingMovementBody">>) {
  const queries = useQueryClient();
  return (
    <PendingSection
      {...pending}
      id="embargoes"
      heading="Disclosure dates"
      saying="moves and disclosures waiting for a second person."
      unread="Requests to move a disclosure date could not be read."
      agreeTo={async (id) =>
        unwrap(
          await api.POST("/v1/disclosure-movements/{id}/approval", { params: { path: { id } } }),
        )
      }
      onAgreed={() => void queries.invalidateQueries({ queryKey: ["movements"] })}
      card={(row, agree, busy) => (
        <>
          <div className="cardhead">
            <span className="id">{row.vulnerability}</span>
            <span className="hint">
              {row.product} · asked by {row.by_name || row.by}
              {row.mine && <> · yours</>}
            </span>
          </div>
          <p className="reading">{row.reason}</p>
          {row.act === "disclosure" ? (
            <p className="hint">
              Disclose · the issue becomes public in {row.product}. This can&rsquo;t be undone.
            </p>
          ) : (
            <p className="hint">
              {row.act === "duplicate"
                ? "Brought forward by a duplicate report"
                : row.act === "shortening"
                  ? "Brought forward"
                  : "Extended"}{" "}
              · ends <b>{row.was}</b> → <b>{row.until}</b> · {(row.days ?? 0).toLocaleString()} days
              {row.act === "extension" ? " longer" : " sooner"}.
            </p>
          )}
          <div className="cardfoot">
            <button
              type="button"
              className="btn"
              disabled={busy || row.mine}
              title={
                row.mine
                  ? "You asked for this one. The person who asks may not be the one who agrees"
                  : row.act === "disclosure"
                    ? "Agree, and make it public"
                    : "Agree, and move the date"
              }
              onClick={agree}
            >
              Agree
            </button>
            {row.mine && (
              <span className="note">Waiting on somebody else — you asked for this one</span>
            )}
          </div>
        </>
      )}
    />
  );
}

// Ratings of issues waiting for a second person.
//
// A milder rating hides things, so it waits the way a dismissal does, and
// this is where the second person acts.
//
// The point is what it says beyond "agree or not". Rating something milder
// pushes its deadline out, which is what the second person is there for. But
// where a product has said what it considers worth triaging at all, a rating
// that crosses that line does something different in kind: the findings stop
// being work rather than becoming later work, and they carry no deadline at
// all. Those are two different things to agree to, and an approver is shown
// which one it is.
//
// Each row names its product, because a rating belongs to one and two
// products may rate the same issue differently. A row saying only "CVE-… low"
// is a word an approver cannot act on: what they are agreeing to is a deadline
// and a minimum severity in one named place.
export function Ratings(pending: Pending<AssessmentRow>) {
  const queries = useQueryClient();
  return (
    <PendingSection
      {...pending}
      id="ratings"
      heading="Ratings awaiting approval"
      saying="issues rated milder than the world rates them."
      unread="Ratings awaiting approval could not be read."
      agreeTo={async (id) =>
        unwrap(await api.POST("/v1/assessments/{id}/agreement", { params: { path: { id } } }))
      }
      onAgreed={() => void queries.invalidateQueries({ queryKey: ["queue"] })}
      card={(row, agree, busy) => (
        <>
          <div className="cardhead">
            <span className="id">{row.vulnerability}</span>
            <span>
              <Severity word={row.published ?? ""} /> → <Severity word={row.severity ?? ""} />
            </span>
          </div>
          <p className="hint" style={{ margin: "0 0 6px" }}>
            In <b>{row.product_name || row.product}</b> — and nowhere else.
          </p>
          <p className="reading">{row.reasoning}</p>
          <p className="hint">
            {(row.open ?? 0).toLocaleString()} open {(row.open ?? 0) === 1 ? "finding" : "findings"}{" "}
            you can see in {row.product_name || row.product}.
          </p>
          {(row.off_the_list ?? 0) > 0 ? (
            <p className="alert" style={{ margin: "6px 0 0" }}>
              <strong>
                This takes {(row.off_the_list ?? 0).toLocaleString()} of them off the working list
                in {row.product_name || row.product}.
              </strong>
              <span>They stay recorded, with no deadline.</span>
            </p>
          ) : (
            <p className="hint" style={{ margin: "6px 0 0" }}>
              Still above {row.product_name || row.product}'s minimum severity: later work, not no
              work.
            </p>
          )}
          <div className="cardfoot">
            {/* The same rule the extensions above hold to, and the same
            reason: the server refuses your own either way, so offering
            the button means a click that answers 422 and says nothing
            about why. */}
            <button
              type="button"
              className="btn"
              disabled={busy || row.mine}
              title={
                row.mine
                  ? "You made this rating. The person who proposes may not be the one who agrees"
                  : `Agree, and put the rating in force in ${row.product_name || row.product || "this product"}`
              }
              onClick={agree}
            >
              Agree
            </button>
            {row.mine && <span className="hint">Yours, so somebody else agrees to it.</span>}
          </div>
        </>
      )}
    />
  );
}
