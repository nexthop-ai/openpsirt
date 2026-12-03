// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { act } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Paged } from "./Paged";
import { usePage } from "./paging";
import { mounted } from "../test/mount";

const mount = mounted();

// A list below something else: its heading, drawn only while it has rows, as
// a list read again per page draws, and its pager under the rows.
function Below({ rows }: { rows: boolean }) {
  const { offset, setOffset, go, top } = usePage();
  return (
    <>
      <p>Above the list</p>
      {rows && <h2 ref={top}>The list</h2>}
      <span data-offset={offset} />
      <button type="button" onClick={() => setOffset(0)}>
        Narrow
      </button>
      <Paged shown={50} total={120} offset={offset} limit={50} onGo={go} />
    </>
  );
}

// A list that is the page: nothing is named as its top.
function Whole() {
  const { offset, go } = usePage();
  return <Paged shown={50} total={120} offset={offset} limit={50} onGo={go} />;
}

const button = (text: string) =>
  Array.from(mount.host().querySelectorAll("button")).find((each) => each.textContent === text);

let scrolled: Element[];
let kept: PropertyDescriptor | undefined;

beforeEach(() => {
  scrolled = [];
  kept = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "scrollIntoView");
  HTMLElement.prototype.scrollIntoView = function (this: Element) {
    scrolled.push(this);
  };
});

afterEach(() => {
  if (kept) Object.defineProperty(HTMLElement.prototype, "scrollIntoView", kept);
  else delete (HTMLElement.prototype as Partial<HTMLElement>).scrollIntoView;
});

describe("a list paged in the screen's own state", () => {
  // Verified by dropping the scroll from the shared hook: nothing is brought
  // into view and the test fails.
  it("brings its heading into view on Next", () => {
    mount.render(<Below rows />);
    act(() => button("Next")?.click());
    expect(mount.host().querySelector("[data-offset]")?.getAttribute("data-offset")).toBe("50");
    expect(scrolled.map((each) => each.textContent)).toEqual(["The list"]);
  });

  // The page drawn when the scroll happens, which is what the position is
  // recorded against. Verified by scrolling as Next is pressed: the scroll
  // happens on the page left and the test fails.
  it("scrolls once the next page is drawn, never as Next is pressed", () => {
    const drawn: (string | null | undefined)[] = [];
    HTMLElement.prototype.scrollIntoView = function () {
      drawn.push(mount.host().querySelector("[data-offset]")?.getAttribute("data-offset"));
    };
    mount.render(<Below rows />);
    act(() => button("Next")?.click());
    expect(drawn).toEqual(["50"]);
  });

  // Verified by scrolling to the window where the heading is missing: the
  // window is scrolled and the heading never is.
  it("waits for a heading that leaves while the next page is read", () => {
    const window_ = vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
    mount.render(<Below rows />);
    act(() => button("Next")?.click());
    scrolled.length = 0;
    mount.render(<Below rows={false} />);
    act(() => button("Previous")?.click());
    expect(scrolled).toEqual([]);
    mount.render(<Below rows />);
    expect(scrolled.map((each) => each.textContent)).toEqual(["The list"]);
    expect(window_).not.toHaveBeenCalled();
  });

  it("brings the window to its top where the list is the page", () => {
    const window_ = vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
    mount.render(<Whole />);
    act(() => button("Next")?.click());
    expect(window_).toHaveBeenCalledWith({ top: 0 });
  });

  // Verified by asking for the scroll in setOffset too: narrowing scrolls and
  // the test fails.
  it("leaves the page where it is when narrowed back to its first page", () => {
    mount.render(<Below rows />);
    act(() => button("Next")?.click());
    scrolled.length = 0;
    act(() => button("Narrow")?.click());
    expect(mount.host().querySelector("[data-offset]")?.getAttribute("data-offset")).toBe("0");
    expect(scrolled).toEqual([]);
  });
});
