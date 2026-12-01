// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { exportQuery, fileAt, linkTo } from "./links";

describe("an address a browser fetches directly", () => {
  it("escapes each placeholder as a path segment", () => {
    expect(linkTo("/v1/advisories/{advisory}/document", { path: { advisory: "a/b c" } })).toBe(
      "/v1/advisories/a%2Fb%20c/document",
    );
  });

  it("carries the question as it was asked, and nothing where nothing was", () => {
    expect(
      linkTo("/v1/findings", { query: { outcome: ["deferred", "wont-fix"], q: "open ssl" } }),
    ).toBe("/v1/findings?outcome=deferred&outcome=wont-fix&q=open+ssl");
    expect(linkTo("/v1/findings", { query: "" })).toBe("/v1/findings");
    expect(linkTo("/v1/findings")).toBe("/v1/findings");
  });

  it("is the front page where a placeholder is a dot segment", () => {
    // A browser resolves "." and ".." before it fetches, percent-encoded or
    // not, so the address would reach the route above the thing it names.
    for (const advisory of [".", ".."]) {
      expect(linkTo("/v1/advisories/{advisory}/document", { path: { advisory } })).toBe("/");
    }
    expect(linkTo("/v1/advisories/{advisory}/document", { path: { advisory: "..." } })).toBe(
      "/v1/advisories/.../document",
    );
  });

  it("refuses a placeholder left without a value", () => {
    const unfilled = { path: {} } as unknown as { path: { advisory: string } };
    expect(() => linkTo("/v1/advisories/{advisory}/document", unfilled)).toThrow("{advisory}");
  });
});

describe("a report file's address", () => {
  it("fills the format as the extension, beside the route's own placeholders", () => {
    expect(
      fileAt("/v1/query.{format}", "csv", { query: new URLSearchParams({ query: "{}" }) }),
    ).toBe("/v1/query.csv?query=%7B%7D");
    expect(
      fileAt("/v1/products/{product}/comparison.{format}", "json", { path: { product: "son ic" } }),
    ).toBe("/v1/products/son%20ic/comparison.json");
    expect(fileAt("/v1/deferrals/repeated.{format}", "json")).toBe("/v1/deferrals/repeated.json");
  });
});

describe("the question a file asks", () => {
  it("repeats the key for each value of a list, and leaves off the paging and anything unset", () => {
    expect(
      exportQuery({
        component: ["a", "b,c"],
        severity: "high",
        days: 30,
        q: "",
        state: undefined,
        limit: 50,
        offset: 100,
      }).toString(),
    ).toBe("component=a&component=b%2Cc&severity=high&days=30");
  });
});
