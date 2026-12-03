// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useRef, useState } from "react";

declare const moves: unique symbol;

// A pager's way to another page. Only `usePage` and `usePaging` make one, so
// a list cannot page without being brought to its top.
export type PageMove = ((to: number) => void) & { readonly [moves]: true };

// The scroll paging makes: the list that paged, brought to its top once the
// new offset is committed.
//
// The pager sits under the rows, so the next page drawn there opens at its
// foot, on rows the reader has to scroll up to reach. The list's top is the
// element given `top`, its heading where a screen holds it below other things
// or beside another list; with none ever given the list is the page, and its
// top is the window's.
//
// Scrolled once the new offset is committed, never as the button is pressed:
// the position is recorded per address as somebody scrolls, and a scroll made
// under the old address would record the top as where the old page was read.
// A heading drawn only while rows are on screen leaves while the next page is
// read; the scroll then waits for it to return. A filter, a sort or Back moves
// the offset without asking, and leaves the page where it is.
function useToTop(offset: number): {
  ask: (to: number) => void;
  top: (element: HTMLElement | null) => void;
} {
  const head = useRef<HTMLElement | null>(null);
  const named = useRef(false);
  const wanted = useRef<number | null>(null);
  const committed = useRef(offset);
  const land = useCallback(() => {
    wanted.current = null;
    if (head.current) head.current.scrollIntoView({ block: "start" });
    else window.scrollTo({ top: 0 });
  }, []);
  useEffect(() => {
    committed.current = offset;
    if (wanted.current === null) return;
    if (wanted.current !== offset) wanted.current = null;
    else if (head.current || !named.current) land();
  }, [offset, land]);
  const top = useCallback(
    (element: HTMLElement | null) => {
      head.current = element;
      if (!element) return;
      named.current = true;
      if (wanted.current !== null && wanted.current === committed.current) land();
    },
    [land],
  );
  const ask = useCallback((to: number) => {
    // An offset already in force commits nothing, and a request left
    // standing would scroll on the next filter change.
    wanted.current = to === committed.current ? null : to;
  }, []);
  return { ask, top };
}

// Turns a function that moves the offset into a pager's move, which asks for
// the scroll first. Held by the two hooks below.
function moving(ask: (to: number) => void, move: (to: number) => void): PageMove {
  return ((to: number) => {
    const at = Math.max(0, to);
    ask(at);
    move(at);
  }) as PageMove;
}

// A list paged in the screen's own state rather than its address.
//
// `setOffset` moves the offset without the scroll, for a narrowed list going
// back to its first page or a page that emptied stepping back; `go` is the
// pager's. `moved` runs on every page the pager asks for, such as dropping a
// selection that belonged to the page left.
export function usePage(moved?: (to: number) => void): {
  offset: number;
  setOffset: (offset: number) => void;
  go: PageMove;
  top: (element: HTMLElement | null) => void;
} {
  const [offset, setOffset] = useState(0);
  const { ask, top } = useToTop(offset);
  const go = moving(ask, (to) => {
    moved?.(to);
    setOffset(to);
  });
  return { offset, setOffset, go, top };
}

// The same scroll for a list whose offset another hook keeps, the address
// among them.
export function usePageMove(
  offset: number,
  move: (to: number) => void,
): { go: PageMove; top: (element: HTMLElement | null) => void } {
  const { ask, top } = useToTop(offset);
  return { go: moving(ask, move), top };
}
