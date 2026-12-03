// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
// @ts-expect-error - a gate script, which is plain ESM with no types of its own
import { sweep, unscrolledPagers } from "./page-top.mjs";

describe("a list paging without the scroll to its top", () => {
  it("is reported where a state setter is the pager's move", () => {
    const text = `const [offset, setOffset] = useState(0);\nconst a = <Paged offset={offset} onGo={setOffset} />;`;
    expect(unscrolledPagers("x.tsx", text)).toEqual({
      examined: 1,
      found: ["x.tsx:2: a state setter handed to a pager"],
    });
  });

  it("is reported where the move is built beside the pager", () => {
    const text = `const page = usePage();\nconst a = <Pager onGo={(to) => page.setOffset(to)} />;`;
    expect(unscrolledPagers("x.tsx", text).found).toEqual([
      "x.tsx:2: a move built where the pager is drawn",
    ]);
  });

  it("is reported where the file holds no page move", () => {
    const text = `function L({ go }: { go: (to: number) => void }) {\n  return <Paged onGo={go} />;\n}`;
    expect(unscrolledPagers("x.tsx", text).found).toEqual([
      "x.tsx:2: a pager in a file holding no page move",
    ]);
  });

  it("is reported where Previous or Next is drawn outside the pagers", () => {
    const text = `const a = <button onClick={() => setOffset(offset + 50)}>Next</button>;`;
    expect(unscrolledPagers("x.tsx", text).found).toEqual([
      "x.tsx:1: Next drawn outside the pagers",
    ]);
  });

  it("passes a move made by the hooks or carried as one", () => {
    const ways = [
      `const { offset, go } = usePage();\nconst a = <Paged offset={offset} onGo={go} />;`,
      `const page = usePaging("code_offset");\nconst a = <Paged onGo={page.go} />;`,
      `function L({ onGo }: { onGo: PageMove }) {\n  return <Pager onGo={onGo} />;\n}`,
      `const a = <Paged shown={1} total={2} limit={50} />;`,
    ];
    for (const way of ways) expect(unscrolledPagers("x.tsx", way).found, way).toEqual([]);
  });

  it("finds every pager in the interface bringing its list to its top", () => {
    const { files, examined, found } = sweep();
    expect(files, "no sources were found, so this checked nothing").toBeGreaterThan(0);
    expect(examined, "no pagers were found, so this checked nothing").toBeGreaterThan(0);
    expect(found).toEqual([]);
  });
});
