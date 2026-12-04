// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { ecosystemCalled } from "./ecosystems";

describe("what a package type is called", () => {
  it("is the language or distribution a named type belongs to", () => {
    expect(ecosystemCalled("pypi")).toBe("Python");
    expect(ecosystemCalled("cargo")).toBe("Rust");
    expect(ecosystemCalled("nuget")).toBe(".NET");
  });

  it("is the type as written where none is named", () => {
    expect(ecosystemCalled("conan")).toBe("conan");
    // A name an object inherits is no package type.
    expect(ecosystemCalled("constructor")).toBe("constructor");
  });

  it("is nothing where there is no type", () => {
    expect(ecosystemCalled(undefined)).toBe("");
    expect(ecosystemCalled(null)).toBe("");
    expect(ecosystemCalled("")).toBe("");
  });
});
