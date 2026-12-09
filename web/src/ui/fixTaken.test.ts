// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { fixTaken } from "./fixTaken";

describe("the fix a finding names", () => {
  it("is the version where it is the component's own", () => {
    expect(fixTaken("0.23.0")).toBe("0.23.0");
  });

  it("names the package a newer version of it is", () => {
    expect(fixTaken("1.7.28-1", "containerd.io")).toBe("containerd.io 1.7.28-1");
  });

  it("is nothing where no version is named", () => {
    expect(fixTaken(undefined, "containerd.io")).toBe("");
  });
});
