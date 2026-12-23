// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { describe, expect, it } from "vitest";

import { NameMatch } from "./FindingNames";
import { accept, mounted, screen, settle } from "../test/mount";
import { change } from "../test/controls";

const mount = mounted();

function press(label: string) {
  const button = Array.from(mount.host().querySelectorAll("button")).find((each) =>
    each.textContent?.includes(label),
  );
  if (!button) throw new Error(`no button ${label}`);
  return act(async () => button.click());
}

function draw(names: string[] | undefined, mayTriage = true) {
  mount.render(
    screen(
      <NameMatch
        product="sonic"
        vulnerability="CVE-1"
        component="curl"
        names={names}
        mayTriage={mayTriage}
      />,
    ),
  );
  return mount.host().textContent ?? "";
}

describe("a match made under another name", () => {
  it("says nothing about a match under the component's own name", () => {
    expect(draw(undefined)).toBe("");
  });

  it("names it, and offers no correction to somebody who may not triage", () => {
    const text = draw(["haxx:libcurl"], false);
    expect(text).toContain("haxx:libcurl");
    expect(text).not.toContain("Different product");
  });

  it("offers no correction where several names matched", () => {
    const text = draw(["curl:libcurl", "haxx:libcurl"]);
    expect(text).toContain("curl:libcurl, haxx:libcurl");
    expect(text).not.toContain("Different product");
  });

  it("proposes for the component and the name matched", async () => {
    const sent = accept(() => ({ data: { decision_id: 4, answered: 12 }, status: 201 }));
    draw(["haxx:libcurl"]);
    await press("Different product");
    change(
      mount.host().querySelector<HTMLTextAreaElement>("#correctionreasoning"),
      "Only the tool is here.",
    );
    await press("Propose");
    await settle();
    expect(sent()[0]?.[0]).toBe("/v1/products/{product}/name-corrections");
    expect((sent()[0]?.[1] as { body: Record<string, unknown> }).body).toEqual({
      component: "curl",
      name: "haxx:libcurl",
      justification: "vulnerable_code_not_present",
      reasoning: "Only the tool is here.",
    });
    expect(mount.host().textContent).toContain("Answers 12 now");
  });
});
