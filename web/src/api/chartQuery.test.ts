// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it, vi } from "vitest";
import { runQuery, runText } from "./chartQuery";
import { api } from "./client";
import { Refused } from "./queries";

type Item = { status: number; answer?: unknown; detail?: string };

// The fake server: each request's queries answered by a function of each,
// with the cap it states.
function serving(most: number, item: (query: { text?: string }) => Item) {
  return vi.spyOn(api, "POST").mockImplementation((async (path: string, init: unknown) => {
    if (path !== "/v1/queries") throw new Error(`asked ${path}`);
    const { queries } = (init as { body: { queries: { text?: string }[] } }).body;
    return {
      data: { answers: queries.map(item), most },
      error: undefined,
      response: new Response(null, { status: 200 }),
    };
  }) as never);
}

const sentIn = (spy: ReturnType<typeof serving>) =>
  (spy.mock.calls as unknown as [string, unknown][]).map(([, init]) =>
    (init as { body: { queries: { text?: string }[] } }).body.queries.map((q) => q.text ?? "tree"),
  );

describe("chart queries asked together", () => {
  it("sends the queries asked in one task in one request, each answered with its own", async () => {
    const spy = serving(20, (q) => ({ status: 200, answer: { rows: [[q.text ?? "tree"]] } }));
    const answers = await Promise.all([
      runText("a"),
      runText("b"),
      runQuery({ measures: ["issues"] }),
    ]);
    expect(sentIn(spy)).toEqual([["a", "b", "tree"]]);
    expect(answers.map((each) => each.rows)).toEqual([[["a"]], [["b"]], [["tree"]]]);
  });

  it("refuses only the query the server refused, with its status and words", async () => {
    serving(20, (q) =>
      q.text === "bad"
        ? { status: 422, detail: "the query text is refused" }
        : { status: 200, answer: { rows: [] } },
    );
    const [good, bad] = await Promise.allSettled([runText("good"), runText("bad")]);
    expect(good.status).toBe("fulfilled");
    expect(bad.status).toBe("rejected");
    const reason = (bad as PromiseRejectedResult).reason;
    expect(reason).toBeInstanceOf(Refused);
    expect([reason.status, reason.message]).toEqual([422, "the query text is refused"]);
  });

  it("sends the queries past the server's cap again, at that cap", async () => {
    const spy = serving(2, (q) =>
      ["a", "b", "c", "d", "e"].indexOf(q.text ?? "") >= 0
        ? { status: 200, answer: { rows: [] } }
        : { status: 500 },
    );
    // The first request goes out at the default cap; the server says two.
    spy.mockImplementationOnce((async (_path: string, init: unknown) => {
      const { queries } = (init as { body: { queries: unknown[] } }).body;
      return {
        data: {
          answers: queries.map((_, i) =>
            i < 2 ? { status: 200, answer: { rows: [] } } : { status: 422, detail: "past the cap" },
          ),
          most: 2,
        },
        error: undefined,
        response: new Response(null, { status: 200 }),
      };
    }) as never);
    await Promise.all(["a", "b", "c", "d", "e"].map(runText));
    expect(sentIn(spy)).toEqual([["a", "b", "c", "d", "e"], ["c", "d"], ["e"]]);
  });
});
