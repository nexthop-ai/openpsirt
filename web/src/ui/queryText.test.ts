// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import type { ChartQuery } from "../api/chartQuery";
import { queryText } from "./queryText";
import pairs from "./queryTexts.json";

// Each pair is a tree and the text the builder writes for it. The server's
// own test parses each text back to its tree, so the two halves together are
// the round trip from the form to the text and back.
describe("a tree written as text", () => {
  it("covers some pairs", () => {
    expect(pairs.length).toBeGreaterThan(0);
  });

  it.each(pairs.map((pair) => [pair.text, pair.tree] as const))("%s", (text, tree) => {
    expect(queryText(tree as ChartQuery)).toBe(text);
  });
});
