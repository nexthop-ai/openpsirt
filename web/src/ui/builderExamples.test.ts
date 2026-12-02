// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { shapeOf, typesFor } from "./builder";
import { CATALOG } from "../test/queryCatalog";
import { EXAMPLES, exampleChart } from "./builderExamples";
import { eventColumn, nowAt } from "./builderForm";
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
    // A type the shape takes, read with the example's own time column and
    // table.
    const shape = shapeOf(layer.tree, eventColumn(CATALOG, layer.tree), nowAt(CATALOG, layer.tree));
    expect(typesFor(shape)).toContain(layer.show);
  });

  it("narrows each query to the scope picked", () => {
    const [first] = EXAMPLES;
    if (!first) throw new Error("no example");
    expect(exampleChart(first, { product: "sonic" }).layers[0]?.q).toBe(
      "SELECT as_of, severity, COUNT(*) FROM backlog WHERE product = 'sonic' EVERY as_of WEEK LAST 12 WEEKS GROUP BY severity",
    );
  });
});
