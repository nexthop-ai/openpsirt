// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { shapeOf, typesFor } from "./builder";
import { EXAMPLES, exampleLayers } from "./builderExamples";
import { queryText } from "./queryText";

// Each example's text is what the form writes for its tree. The server's own
// test parses each text back to its tree and runs it, so the two halves hold
// every example to a query the server answers.
describe("the builder's examples", () => {
  it("offers some", () => {
    expect(EXAMPLES.length).toBeGreaterThan(0);
  });

  it.each(
    EXAMPLES.flatMap((example) => example.layers.map((layer) => [layer.text, layer] as const)),
  )("%s", (text, layer) => {
    expect(queryText(layer.tree)).toBe(text);
    // A type the shape takes, whether its time column is an event column
    // or not.
    expect([
      ...typesFor(shapeOf(layer.tree, false, true)),
      ...typesFor(shapeOf(layer.tree, true, true)),
    ]).toContain(layer.show);
  });

  it("narrows each query to the scope picked", () => {
    const [first] = EXAMPLES;
    if (!first) throw new Error("no example");
    expect(exampleLayers(first, { product: "sonic" })[0]?.text).toBe(
      "SELECT as_of, severity, COUNT(*) FROM backlog WHERE product = 'sonic' EVERY as_of WEEK LAST 12 WEEKS GROUP BY severity",
    );
  });
});
