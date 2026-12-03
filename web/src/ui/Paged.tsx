// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { PageMove } from "./paging";

// A list that is a page of something larger says so.
//
// A page of fifty drawn as if it were everything reads as a count, and the
// count is wrong: "twelve pending" over a queue of three hundred, "select all
// 500" against thousands. Where the server says how many there are, the
// footer says how many of them are shown and pages through the rest; where
// it only caps what it returns, the footer says the cap was hit rather than
// letting the cap pass for the whole.
export function Paged({
  shown,
  total,
  offset = 0,
  limit,
  onGo,
  what = "shown",
}: {
  shown: number;
  // The total, where the server reports it.
  total?: number;
  offset?: number;
  // The most one request returns.
  limit: number;
  // Moves to another page and brings the list to its top. Absent where the
  // list cannot be paged, in which case only the count is said.
  onGo?: PageMove;
  what?: string;
}) {
  if (total === undefined) {
    // A hard cap with no total: the only honest thing to say is that the cap
    // was reached, which is all the server has said.
    if (shown < limit) return null;
    return (
      <p className="hint" style={{ margin: "8px 0 0" }}>
        The first {limit.toLocaleString()} are {what}; there may be more.
      </p>
    );
  }
  if (offset === 0 && total <= shown) return null;
  // An offset at or past the end, from a kept address or a list that shrank
  // under it: the page holds nothing, and the way back is the last page that
  // holds anything rather than one page back, which can still be past the end.
  const past = offset > 0 && offset >= total;
  const last = Math.max(0, Math.floor((total - 1) / limit) * limit);
  const from = Math.min(offset + 1, total);
  const upto = Math.min(offset + shown, total);
  return (
    <div
      className="hint"
      style={{ margin: "8px 0 0", display: "flex", alignItems: "center", gap: 6 }}
    >
      <span>
        {past
          ? `Nothing on this page of ${total.toLocaleString()}`
          : `Showing ${from.toLocaleString()}–${upto.toLocaleString()} of ${total.toLocaleString()}`}
      </span>
      {onGo && (
        <span style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
          <button
            type="button"
            className="chip"
            disabled={offset === 0}
            onClick={() => onGo(past ? last : Math.max(0, offset - limit))}
          >
            Previous
          </button>
          <button
            type="button"
            className="chip"
            disabled={upto >= total}
            onClick={() => onGo(offset + limit)}
          >
            Next
          </button>
        </span>
      )}
    </div>
  );
}
