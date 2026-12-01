// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { matchPath, useLocation } from "react-router-dom";

import { ownsSession, SCOPE_KEPT } from "./drafts";
import {
  BUILD,
  ROUTES,
  allFindingsAt,
  codeFindingsAt,
  codeFindingsAcrossAt,
  buildFindingsAt,
  uploadsAt,
  productAt,
  productFindingsAt,
  sameProductScreenAt,
  sameScreenAt,
  branchOrTagAt,
  branchesAndTagsAt,
} from "./routes";

// The selection in hand.
//
// Read from the path rather than with useParams, because the frame is drawn
// outside the routes it wraps — useParams there is always empty, which is a
// silent kind of wrong: the rail and the picker never learn what was picked,
// and every screen below them works fine.
//
// A screen that names a build in its path is the authority for that build.
// Everything else — home, the queue, the product list — remembers the last one
// instead, so walking away from a build and back does not lose it.
// The findings list for anything wider than one build. The product is in the
// path because a list of findings is always a product's; the two levels below
// it ride in the query, which is the shape the server takes them in and the
// only shape that keeps them independent.
const LIST = ROUTES.productFindings;
// The same list with no product picked.
const EVERY = ROUTES.findings;

// Anything else under a product: every address below `/products/:product`
// names that product, and a shape added to the router without being listed
// still yields it. It names no branch or variant, so it keeps the ones
// remembered for the same product.
const UNDER = `${ROUTES.product}/*`;

// The exact shapes first, then anything else under a product.
const SHAPES = [
  `${BUILD}/*`,
  BUILD,
  ROUTES.branchOrTag,
  ROUTES.branchesAndTags,
  ROUTES.product,
  UNDER,
];

export type Scoped = { product?: string; branch_or_tag?: string; variant?: string };

// A screen at this path that needs a whole build.
//
// Their data exists for one build and no other: each is about a way down, and
// there is no dependency graph across branches. So the
// picker cannot go partial while somebody is standing on one — the levels that
// would say "all" are disabled there and say why, rather than accepting the
// choice and moving somebody somewhere it makes sense, which turns a filter
// into a jump nobody asked for.
//
// The findings list is not one of them. It is a build's list when it is given
// a build and answers for every build under the product when it is not, so it
// takes whatever the picker selects.
export function needsBuild(pathname: string): boolean {
  if (onFindings(pathname)) return false;
  return matchPath(`${BUILD}/*`, pathname) !== null || matchPath(BUILD, pathname) !== null;
}

// The findings list, at any of its three addresses: a build's,
// a product's, and every product's.
export function onFindings(pathname: string): boolean {
  return (
    pathname === EVERY ||
    matchPath(ROUTES.buildFindings, pathname) !== null ||
    matchPath(LIST, pathname) !== null
  );
}

// The address of the findings list for a selection.
//
// A whole build keeps the path it has, because the screens around it — the
// finding, the tree, the uploads — are that build's and share the prefix.
// Anything wider is the product's list carrying the levels that are set, so
// the address says what is being answered for and can be sent to somebody.
// The parameters the list writes into its own address when the address says
// nothing: no work lands in a tag, none lands in a release past end-of-life,
// and the by-issue view sets aside what a promised upgrade already answers.
//
// A figure counted without them opens a list that has them, which is how a
// number and the list behind it come to disagree in front of somebody. A link
// from such a figure carries them turned off, so the list asks what the figure
// was counted with.
export const UNNARROWED = "on=branch&on=tag&support=in-support&support=past-eol&planned=either";

//
// A filter a caller adds goes in as `extra`, never after the returned string:
// the address for a partial scope already carries a query, and a second `?`
// joined to it becomes part of the branch's name.
export function findingsPath(
  at: Scoped,
  unnarrowed = false,
  extra?: URLSearchParams | Record<string, string>,
): string {
  const query = new URLSearchParams();
  // Without a product it is the list across every product somebody can read,
  // which is the same screen. Sent to the catalog instead — the cross-product
  // list being a screen of its own, reached from its own rail entry — one list
  // would have two doors, and the one in the scope group would be dead
  // whenever no product is picked.
  let whole: { product: string; branch_or_tag: string; variant: string } | undefined;
  if (at.product && at.branch_or_tag && at.variant) {
    whole = { product: at.product, branch_or_tag: at.branch_or_tag, variant: at.variant };
  } else if (at.product) {
    if (at.branch_or_tag) query.set("branch_or_tag", at.branch_or_tag);
    if (at.variant) query.set("variant", at.variant);
  }
  if (unnarrowed)
    for (const [name, value] of new URLSearchParams(UNNARROWED)) query.append(name, value);
  for (const [name, value] of new URLSearchParams(extra)) query.append(name, value);
  if (whole) return buildFindingsAt(whole, query);
  return at.product ? productFindingsAt(at.product, query) : allFindingsAt(query);
}

// The place the tab remembers a selection. Named beside the
// sign-out clear that takes it away, so the two cannot drift apart.
const KEPT = SCOPE_KEPT;

// Remembered for the tab rather than the browser: it is where somebody is
// working right now, not a preference, and a second tab looking at another
// product should not drag the first one with it.
export function remember(scope: Scoped) {
  try {
    window.sessionStorage.setItem(KEPT, JSON.stringify(scope));
  } catch {
    // A browser that refuses storage still works; it just forgets.
  }
}

// The event that opens the scope picker from somewhere other than its own
// buttons. The picker is drawn once, in the frame, and holds its own open
// state; a screen asking somebody to pick a scope opens that picker rather
// than drawing a second one.
const PICK = "openpsirt:pick-scope";

// Open the scope picker.
export function askForScope() {
  window.dispatchEvent(new Event(PICK));
}

// Call `open` whenever a screen asks for the scope picker.
export function onAskForScope(open: () => void): () => void {
  window.addEventListener(PICK, open);
  return () => window.removeEventListener(PICK, open);
}

// The kept selection, checked rather than asserted.
//
// The value reaches a URL path segment and a request's query string, and it
// comes from browser storage — which an older build of this application wrote,
// which a person can edit, and which a cast does not examine. A number or an
// object there would become `[object Object]` in a query parameter. So each
// level is taken only when it is a non-empty string, and anything else is
// forgotten.
//
// Nothing at all where the selection was somebody else's: the product they
// were in is a name the person here may hold no grant on.
function remembered(): Scoped {
  if (!ownsSession()) return {};
  try {
    const kept = window.sessionStorage.getItem(KEPT);
    if (!kept) return {};
    const raw: unknown = JSON.parse(kept);
    if (typeof raw !== "object" || raw === null) return {};
    const at = raw as Record<string, unknown>;
    const scope: Scoped = {};
    for (const level of ["product", "branch_or_tag", "variant"] as const) {
      const value = at[level];
      if (typeof value === "string" && value) scope[level] = value;
    }
    return scope;
  } catch {
    // A malformed entry is not something a reader can act on, and throwing
    // here would take the screen down over a remembered preference.
    return {};
  }
}

// The picker's selection as query parameters, with the levels that cannot
// stand alone dropped. A branch or a variant without a product is refused by
// the server rather than guessed at, and sending one would only turn a
// selection nobody can make in the interface into an error.
export function scopeQuery(at: Scoped): Record<string, string> {
  if (!at.product) return {};
  return {
    product: at.product,
    ...(at.branch_or_tag ? { branch_or_tag: at.branch_or_tag } : {}),
    ...(at.variant ? { variant: at.variant } : {}),
  };
}

export function useScope(): Scoped {
  const { pathname, search } = useLocation();
  const kept = remembered();
  const named = scopeAt(pathname, search, kept);
  if (!named) return kept;
  if (named.product) remember(named);
  return named;
}

// The scope an address names, or null where it names none and the tab's
// remembered one stands. An address under a product is the authority for each
// level it names and keeps each level it does not name from what is remembered
// for that product: a component, the product page and the branches and tags
// list keep the branch and variant, and the remembered branch's own page keeps
// the variant. Opening one from the rail or a breadcrumb leaves the scope as it was,
// and a level picked while standing on one stays picked.
export function scopeAt(pathname: string, search: string, kept: Scoped = {}): Scoped | null {
  // The wider findings list is the one address whose scope is not all in the
  // path: the product is, and the two levels below it are in the query, which
  // is what lets either of them be "all" independently.
  const list = matchPath(LIST, pathname);
  if (list) {
    const asked = new URLSearchParams(search);
    return {
      product: list.params.product,
      branch_or_tag: asked.get("branch_or_tag") || undefined,
      variant: asked.get("variant") || undefined,
    };
  }
  for (const shape of SHAPES) {
    const hit = matchPath(shape, pathname);
    if (hit) {
      const { product, branch_or_tag: branchOrTag, variant } = hit.params;
      // Another product's branch and variant are not this one's.
      if (product !== kept.product) return { product, branch_or_tag: branchOrTag, variant };
      return {
        product,
        branch_or_tag: branchOrTag ?? kept.branch_or_tag,
        // A variant belongs to the branch it was built on, as in the picker.
        variant:
          variant ??
          (branchOrTag === undefined || branchOrTag === kept.branch_or_tag
            ? kept.variant
            : undefined),
      };
    }
  }
  return null;
}

// The parts that survive a product change, per address that names a product.
//
// The name in the path is what these screens read, so remembering a different
// product and staying put means the path re-supplies the old one and the
// picker snaps back with nothing said. Each is rewritten instead — and what
// sits below the product in the address is dropped where it belongs to the
// product that was there: a branch is one product's, and so is a component.
const UNDER_PRODUCT: { shape: string; carries: "nothing" | "branch_or_tag" | "tail" }[] = [
  { shape: ROUTES.branchOrTag, carries: "branch_or_tag" },
  { shape: ROUTES.branchesAndTags, carries: "tail" },
  { shape: ROUTES.variants, carries: "tail" },
  { shape: ROUTES.comparison, carries: "tail" },
  { shape: ROUTES.inventoryComparison, carries: "tail" },
  { shape: ROUTES.vulnerabilityReports, carries: "tail" },
  { shape: ROUTES.vulnerabilityReport, carries: "nothing" },
  { shape: ROUTES.formerVulnerabilityReports, carries: "tail" },
  { shape: ROUTES.formerVulnerabilityReport, carries: "nothing" },
  { shape: ROUTES.codeFindings, carries: "tail" },
  { shape: ROUTES.suppressionRules, carries: "tail" },
  { shape: ROUTES.repositories, carries: "tail" },
  { shape: ROUTES.productComponent, carries: "nothing" },
  { shape: ROUTES.product, carries: "tail" },
];

// where a scope change should land, given where somebody already is.
//
// Staying put is the point: changing what you are looking at is a property of
// the screen rather than a journey to another one, so a build-scoped screen
// swaps its build and everything else stays exactly where it was.
//
// Null means stay exactly where you are, which is right for every address that
// names nothing that changed — the review queue is nobody's product, and
// rewriting it would turn a filter into a jump.
export function rescoped(pathname: string, to: Scoped): string | null {
  const build = matchPath(`${BUILD}/*`, pathname) ?? matchPath(BUILD, pathname);
  if (build) {
    // A build-scoped screen exists for one build and no other, so a partial
    // selection has nowhere to land. The picker disables those levels while
    // somebody stands on one, so this is the belt rather than the braces.
    if (!to.product || !to.branch_or_tag || !to.variant) return null;
    const whole = { product: to.product, branch_or_tag: to.branch_or_tag, variant: to.variant };
    // A run and an inventory are the old build's, and the new one has neither
    // under that number, so a change lands on the new build's uploads.
    if (matchPath(ROUTES.run, pathname) || matchPath(ROUTES.inventoryChanges, pathname)) {
      return uploadsAt(whole);
    }
    // Cut from the address as it stands rather than read from the match,
    // whose splat has an escaped slash turned back into a separator.
    const rest = pathname.slice(build.pathnameBase.length).replace(/^\//, "");
    return sameScreenAt(whole, rest);
  }
  // The wider list carries the whole selection in its own address.
  if (matchPath(LIST, pathname)) return findingsPath(to);
  // The security testing queue across products becomes the product's queue,
  // on the branch and variant picked, and the product's queue the one across
  // products where every product is chosen.
  if (matchPath(ROUTES.codeFindingsAcross, pathname)) {
    if (!to.product) return null;
    return codeFindingsAt(to.product, {
      branch_or_tag: to.branch_or_tag,
      variant: to.variant,
    });
  }
  if (!to.product && matchPath(ROUTES.codeFindings, pathname)) return codeFindingsAcrossAt();
  for (const { shape, carries } of UNDER_PRODUCT) {
    const hit = matchPath(shape, pathname);
    if (!hit) continue;
    // Every product, chosen from one product's screen, is the catalog.
    if (!to.product) return "/products";
    if (carries === "nothing") return productAt(to.product);
    if (carries === "tail") {
      const tail = shape.slice(ROUTES.product.length);
      return hit.params.product === to.product ? null : sameProductScreenAt(to.product, tail);
    }
    if (hit.params.product === to.product && hit.params.branch_or_tag === to.branch_or_tag)
      return null;
    return to.branch_or_tag
      ? branchOrTagAt(to.product, to.branch_or_tag)
      : branchesAndTagsAt(to.product);
  }
  return null;
}
