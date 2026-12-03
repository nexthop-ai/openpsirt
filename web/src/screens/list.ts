// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useRef } from "react";
import { useSearchParams } from "react-router-dom";

import type { Body } from "../api/client";
import { allFindingsAt, requeried } from "../app/routes";
import type { operations } from "../api/schema";

// The findings list, apart from the screen that draws it.
//
// Every filter lives in the address, which is what makes a list a link
// somebody can send. It is also what lets a finding walk the list it came
// from: the finding screen is handed the list's own address and asks
// the same question of the server, so the row before and the row after are the
// ones that were on screen — under the same filters, in the same order, and
// counted the same way. Two places building that query from the address is two
// places for it to drift, so it is built once, here.

export type Row = Body<"FindingBody">;

export const PAGES = [50, 100, 200] as const;
export const PAGE = PAGES[0];

// The most the server returns in one request. Named because walking off the
// end of a page asks for a row either side of it, and at the largest page
// there is no room to ask.
export const LIST_MOST = 200;

// The word the server takes for one order, read out of the generated client.
//
// The server derives its own enum from the one list that says which orders
// exist, so this is the authority arriving here rather than a copy of it: a
// word dropped there is a compile error at the header that offers it, instead
// of a column that quietly stops sorting when the request is refused.
export type SortWord = NonNullable<
  NonNullable<operations["list-findings"]["parameters"]["query"]>["sort"]
>;

// The orders this list offers as column headers, by the column they sit under.
//
// The orders with no column are in the order control above the list:
// `urgency` has no column because it is composed from four signals, and `age`
// has none because the table is already wider than a laptop.
export const SORTS = {
  Severity: "severity",
  EPSS: "epss",
  Covers: "occurrences",
  Due: "deadline",
  // eslint-disable-next-line no-restricted-syntax -- Keyed on this interface's own column headers.
} satisfies Record<string, SortWord>;

// Every order, by the word a reader picks it by.
//
// Every one, checked against the server's own enum: an order the server gains
// and this list does not offer is a compile error here rather than a word
// nobody can reach. The list is ordered by urgency when nothing is asked —
// the tool's own ranking, and what REQ-32 exists for — and it is named here
// so there is a way back to it once a column header has been clicked.
export const ORDERS = {
  urgency: "Urgency",
  severity: "Severity",
  epss: "EPSS",
  occurrences: "Covers",
  deadline: "Due",
  age: "Age",
} satisfies Record<SortWord, string>;

// A date this many days back, as the address carries one.
//
// Written as the date rather than as "yesterday": every filter lives in the
// address so that a list is a link somebody can send, and a relative word
// would mean something different whenever it was opened.
export function daysBack(days: number, from = new Date()): string {
  const then = new Date(from);
  then.setUTCDate(then.getUTCDate() - days);
  return then.toISOString().slice(0, 10);
}

// The order the list is in when the address asks for none.
export const BY_DEFAULT: SortWord = "urgency";

// The orders that mean "least first" on the first ask.
//
// Most of them are "most first": the worst severity, the highest likelihood,
// the widest reach. Due and Age open least first: the soonest deadline, since
// the furthest-away one first answers a question nobody asks, and the oldest
// finding, since Age is a question about what has sat here longest.
export const LEAST_FIRST: readonly SortWord[] = ["deadline", "age"];

// Work nobody holds and nobody has decided, as filters on this list.
//
// One spelling, because three places open it: the sidebar entry, the badge
// beside that entry, and the route the `/unassigned` address resolves through.
// It is the findings list, so it carries the deadline, the age, the filters and
// the sort a list running to thousands of rows needs.
export const UNOWNED = "assigned=nobody&state=undecided";
export const UNOWNED_LIST = allFindingsAt(new URLSearchParams(UNOWNED));

// The by-issue list's own default, where the address has not said: the work a
// promised upgrade already answers is out of view, because deciding it again
// one finding at a time is the thing the promise was made instead of.
//
// Written into the address rather than applied quietly on the way to the
// server, so it is a chip above the list like every other filter and can be
// removed by clicking it. A list that narrows itself and does not say so is
// how two people read one screen and disagree about what it holds. The
// by-component view is where an upgrade is managed, so it is untouched.
export function asAsked(params: URLSearchParams, view: string): URLSearchParams {
  const next = new URLSearchParams(params);
  if (view === "issues" && !params.has("planned")) next.set("planned", "unplanned");
  // The two questions about the release itself, on every view: no work lands
  // in a tag whatever anybody decides, and none lands in a release past
  // end-of-life either. Written into the address for the same reason the one
  // above is — a list that narrows itself and does not say so is how two
  // people read one screen and disagree about what it holds.
  if (!params.has("on")) next.set("on", "branch");
  if (!params.has("support")) next.set("support", "in-support");
  return next;
}

// The address the list is asking under, changed.
//
// Pure functions of the parameters, so they live beside the rest of what the
// address means rather than inside the screen that draws it. Every change
// drops the offset: a filter change lands somebody on page nine of a list with
// two pages, which draws as an empty list under a filter that matches plenty.

// The address a scope chip goes to when it is removed: the same list, one level
// wider, carrying every filter that was already on.
//
// The selection rides on the path rather than in the parameters, so widening is
// a move rather than a parameter change — and the filters have to be carried
// across by hand or removing the product chip would silently drop the narrowing
// somebody actually chose. `branch_or_tag` and `variant` are dropped from what is
// carried because the address being built owns those: it puts back whichever of
// them the new scope still has.
export function widened(path: string, params: URLSearchParams): string {
  const rest = new URLSearchParams(params);
  rest.delete("branch_or_tag");
  rest.delete("variant");
  // What is specific to a variant goes with the variant it was about. Left
  // standing, the chip says "only this variant" over a list narrowed by no
  // such thing, and the control offering it no longer has the value it holds.
  if (rest.get("variants") === "only") rest.delete("variants");
  // A subtree is a walk over one build, and the server refuses it over a
  // selection naming anything else, so it goes with the build.
  for (const part of SUBTREE) rest.delete(part);
  const cut = path.indexOf("?");
  const base = cut < 0 ? path : path.slice(0, cut);
  const own = cut < 0 ? "" : path.slice(cut + 1);
  for (const [key, value] of new URLSearchParams(own)) rest.append(key, value);
  return requeried(base, rest);
}

// What qualifies the component a subtree starts at. Each belongs to the name it
// qualifies: kept after that name changes, it asks for the new name at the old
// one's version.
const BENEATH_PARTS = ["beneath_version", "beneath_ecosystem", "beneath_namespace"] as const;

// Every parameter naming a subtree: either root, by name or by package
// identifier, and what qualifies the name. The server takes one root.
export const SUBTREE = ["beneath", "beneath_purl", ...BENEATH_PARTS] as const;

// The query without the named filters.
function omitting<Q extends object, K extends string>(query: Q, keys: readonly K[]): Omit<Q, K> {
  const dropped: readonly string[] = keys;
  return Object.fromEntries(
    Object.entries(query).filter(([key]) => !dropped.includes(key)),
  ) as Omit<Q, K>;
}

// withParam sets one value, or takes the key out where there is none.
export function withParam(params: URLSearchParams, key: string, value: string): URLSearchParams {
  return withEach(params, { [key]: value });
}

// withEach is several filters changed in one act.
//
// Two `withParam` calls in a row each build their change from the same
// parameters, so the second writes over the first: a box that also clears a
// shortcut is unticked in one act.
export function withEach(
  params: URLSearchParams,
  changes: Record<string, string>,
): URLSearchParams {
  const next = new URLSearchParams(params);
  for (const [key, value] of Object.entries(changes)) {
    if (value) next.set(key, value);
    else next.delete(key);
  }
  // A changed subtree root drops the other root and what qualified the old
  // one, unless this change names it too.
  if ("beneath" in changes || "beneath_purl" in changes) {
    for (const part of SUBTREE) if (!(part in changes)) next.delete(part);
  }
  return next;
}

// withParams is several values of one filter, which the address carries as the
// parameter repeated. Written whole rather than added to, so unticking the
// last one leaves no empty parameter behind.
export function withParams(
  params: URLSearchParams,
  key: string,
  values: string[],
): URLSearchParams {
  const next = new URLSearchParams(params);
  next.delete(key);
  for (const value of values) next.append(key, value);
  return next;
}

// hiding adds one component to what the list is asked to leave out.
export function hidden(params: URLSearchParams, component: string): URLSearchParams {
  const already = params.getAll("hide");
  return withParams(params, "hide", [...new Set([...already, component])]);
}

// The build the list is looking at. Either may be absent: the list is not
// one of the screens that needs a whole build.
export function where(params: URLSearchParams) {
  const branchOrTag = params.get("branch_or_tag") ?? "";
  const variant = params.get("variant") ?? "";
  return {
    ...(branchOrTag ? { branch_or_tag: branchOrTag } : {}),
    ...(variant ? { variant } : {}),
  };
}

// The rows a page holds, as the address says, refusing a size that is not
// offered — the number reaches the server as a limit and the screen as a page.
export function pageSize(params: URLSearchParams): number {
  const asked = Number(params.get("page"));
  return PAGES.includes(asked as (typeof PAGES)[number]) ? asked : PAGE;
}

// The list's query, as the generated client types it.
type Query = NonNullable<operations["list-findings"]["parameters"]["query"]>;

// One word a closed parameter takes, whether it takes one or several.
type Word<K extends keyof Query> = Extract<
  NonNullable<Query[K]> extends readonly (infer W)[] ? W : NonNullable<Query[K]>,
  string
>;

// Every word the server takes for each closed parameter, as a record so the
// compiler holds it to the generated client both ways: a word the server drops
// is an excess property here, and a word it gains is a missing one.
const WORDS: { [K in ClosedParameter]: Record<Word<K>, true> } = {
  severity: { low: true, medium: true, high: true, critical: true },
  on: { branch: true, tag: true },
  support: { "in-support": true, "past-eol": true },
  declared_as: {
    required: true,
    optional: true,
    excluded: true,
    build: true,
    design: true,
    development: true,
    other: true,
    runtime: true,
  },
  state: { undecided: true, waiting: true, agreed: true, lapsed: true },
  outcome: {
    affected: true,
    "not-applicable": true,
    mismatched: true,
    deferred: true,
    "wont-fix": true,
    "already-fixed": true,
    "upgrade-needed": true,
    "patch-needed": true,
  },
  assigned: { me: true, somebody: true, nobody: true },
  fix_state: { fixed: true, none: true, unscheduled: true, unknown: true, mixed: true },
  vex_status: { not_affected: true, affected: true, fixed: true, under_investigation: true },
  build_says: { not_affected: true, affected: true, under_investigation: true },
  origin: { scanner: true, manual: true },
  planned: { planned: true, unplanned: true, either: true },
  across_variants: { only: true, every: true },
  sort: { urgency: true, age: true, deadline: true, occurrences: true, epss: true, severity: true },
  decision_state: { proposed: true, approved: true, withdrawn: true, lapsed: true },
};

type ClosedParameter =
  | "severity"
  | "on"
  | "support"
  | "declared_as"
  | "state"
  | "outcome"
  | "assigned"
  | "fix_state"
  | "vex_status"
  | "build_says"
  | "origin"
  | "planned"
  | "across_variants"
  | "sort"
  | "decision_state";

// The words the address carries for one closed parameter that the server
// takes, in the order they came, and none of the others.
//
// A word the server does not have refuses the whole request, so one stale or
// mistyped word in a saved link would draw the list as a failure. Dropped here
// it widens the list by that one filter instead, and the chip above the list
// is dropped with it, through validFilter.
function pick<K extends ClosedParameter>(name: K, values: string[]): Word<K>[] {
  const allowed = WORDS[name] as Record<string, true>;
  return values.filter((value): value is Word<K> => Object.hasOwn(allowed, value));
}

// The same for a parameter that takes one word: the word, or nothing.
function one<K extends ClosedParameter>(name: K, value: string): Word<K> | undefined {
  return pick(name, [value])[0];
}

// A number the address carries, or nothing where it is not one.
//
// `Number("")` is 0 and `Number("soon")` is NaN: sent as they are, NaN
// reaches the server as the text "NaN" and 0 reaches a parameter whose
// minimum is 1. The address is somebody else's text like any other, and a
// value outside what the server takes is a parameter to leave off rather than
// one to send wrong.
function num(raw: string | null, least: number, most: number): number | undefined {
  if (raw === null || raw.trim() === "") return undefined;
  const asked = Number(raw);
  if (!Number.isFinite(asked) || asked < least || asked > most) return undefined;
  return asked;
}

// A day the address carries, or nothing where it is not one the server takes.
// The server reads YYYY-MM-DD and refuses the whole list over anything else,
// and a date that rolls over, such as 2026-02-30, is not a day either.
function day(raw: string | null): string | undefined {
  if (raw === null || !/^\d{4}-\d{2}-\d{2}$/.test(raw)) return undefined;
  const read = new Date(`${raw}T00:00:00Z`);
  if (Number.isNaN(read.getTime()) || read.toISOString().slice(0, 10) !== raw) return undefined;
  return raw;
}

// The address parameters whose value is checked before it is sent, by the
// rule listQuery reads them with.
// eslint-disable-next-line no-restricted-syntax -- Keyed on the address's own parameter names.
const CHECKED: Record<string, (value: string) => boolean> = {
  floor: (value) => one("severity", value) !== undefined,
  state: (value) => one("state", value) !== undefined,
  outcome: (value) => one("outcome", value) !== undefined,
  assigned: (value) => one("assigned", value) !== undefined,
  fix_state: (value) => one("fix_state", value) !== undefined,
  declared_as: (value) => one("declared_as", value) !== undefined,
  on: (value) => one("on", value) !== undefined,
  support: (value) => one("support", value) !== undefined,
  vex_status: (value) => one("vex_status", value) !== undefined,
  build_says: (value) => one("build_says", value) !== undefined,
  origin: (value) => one("origin", value) !== undefined,
  planned: (value) => one("planned", value) !== undefined,
  variants: (value) => one("across_variants", value) !== undefined,
  decision_state: (value) => one("decision_state", value) !== undefined,
  epss_at_least: (value) => likelihoodOf(value) !== undefined,
  open_for: (value) => num(value, 1, Number.MAX_SAFE_INTEGER) !== undefined,
  open_under: (value) => num(value, 1, Number.MAX_SAFE_INTEGER) !== undefined,
  opened_by_run: (value) => num(value, 1, Number.MAX_SAFE_INTEGER) !== undefined,
  decision: (value) => num(value, 1, Number.MAX_SAFE_INTEGER) !== undefined,
  running: (value) => value === "overdue" || num(value, 1, Number.MAX_SAFE_INTEGER) !== undefined,
  opened_after: (value) => day(value) !== undefined,
  opened_before: (value) => day(value) !== undefined,
  proposed_after: (value) => day(value) !== undefined,
  closed_after: (value) => day(value) !== undefined,
  open_on: (value) => day(value) !== undefined,
  hide: (value) => value.trim() !== "",
};

// Whether one value of one address parameter is one the list sends. A chip
// is drawn only for such a value, so the list never says it is narrowed by
// something the server is not asked.
export function validFilter(key: string, value: string): boolean {
  if (value === "") return false;
  return CHECKED[key]?.(value) ?? true;
}

// The address with every checked filter's value the list does not send taken
// out. Such a value narrows nothing and draws no chip, so nothing else
// removes it.
export function withoutInvalid(params: URLSearchParams): URLSearchParams {
  const next = new URLSearchParams(params);
  for (const key of Object.keys(CHECKED)) {
    const kept = next.getAll(key).filter((value) => validFilter(key, value));
    next.delete(key);
    for (const value of kept) next.append(key, value);
  }
  return next;
}

// An exploit likelihood the server takes: above nothing, at most certain.
function likelihoodOf(raw: string | null): number | undefined {
  const asked = num(raw, 0, 1);
  return asked !== undefined && asked > 0 ? asked : undefined;
}

// The components somebody has hidden from this page.
//
// Carried as the parameter repeated, like every other filter that takes a set,
// so the summary above the list can offer one chip each and take one back off.
function hiddenIn(params: URLSearchParams): string[] {
  return [
    ...new Set(
      params
        .getAll("hide")
        .map((each) => each.trim())
        .filter(Boolean),
    ),
  ];
}

// The filters, as the server takes them. Every value is narrowed to what the
// generated client will accept rather than asserted: a value the address
// carries is somebody else's text, and the client's types are the only place
// that says which words the server has.
export function listQuery(params: URLSearchParams) {
  const sort = one("sort", params.get("sort") ?? "");
  const running = params.get("running") ?? "";
  const hiding = hiddenIn(params);
  const floor = one("severity", params.get("floor") ?? "") ?? "low";
  // Exploited and fix-available are two flags, so both can be asked at once.
  const exploited = params.get("exploited") === "1";
  const fixable = params.get("fixable") === "1";
  // Repeated in the address rather than one value, because "undecided or
  // waiting" is a question a single value could not ask.
  const states = pick("state", params.getAll("state"));
  const outcomes = pick("outcome", params.getAll("outcome"));
  const assigned = pick("assigned", params.getAll("assigned"));
  const fixStates = pick("fix_state", params.getAll("fix_state"));
  const ecosystems = params.getAll("ecosystem").filter(Boolean);
  const declaredAs = pick("declared_as", params.getAll("declared_as"));
  // The sort of release, and its support. Two questions
  // rather than one: a tag can be in support and a branch can be past its
  // date.
  const releases = pick("on", params.getAll("on"));
  const support = pick("support", params.getAll("support"));
  const vexStatus = pick("vex_status", params.getAll("vex_status"));
  const buildSays = pick("build_says", params.getAll("build_says"));
  const origin = one("origin", params.get("origin") ?? "");
  const planned = one("planned", params.get("planned") ?? "");
  const variants = one("across_variants", params.get("variants") ?? "");
  // The four somebody types into. Each is a set for the same reason the
  // closed lists are: a family of packages, a couple of somebody's own words,
  // two publishers, the memory-safety weaknesses. Any of them rather than all
  // of them — one row has one component name, so "both" would be nothing.
  const components = params.getAll("component").filter(Boolean);
  const labels = params.getAll("label").filter(Boolean);
  const publishers = params.getAll("vex_publisher").filter(Boolean);
  const weaknesses = params.getAll("weakness").filter(Boolean);
  const likelihood = likelihoodOf(params.get("epss_at_least"));
  // Both are a count of days the server takes from one upward, so a word, an
  // empty box and a zero are all "do not ask about this" rather than values.
  const openFor = num(params.get("open_for"), 1, Number.MAX_SAFE_INTEGER);
  const openUnder = num(params.get("open_under"), 1, Number.MAX_SAFE_INTEGER);
  // The run that opened it, as the run screen links to. An identifier the
  // address carries is somebody else's text like any other, so a value that is
  // not a run number is a parameter to leave off rather than one to send wrong.
  const openedBy = num(params.get("opened_by_run"), 1, Number.MAX_SAFE_INTEGER);
  // The decision whose occurrences the list is narrowed to, as the decision page links to.
  // The states narrow its rows and are sent only with it.
  const decision = num(params.get("decision"), 1, Number.MAX_SAFE_INTEGER);
  const decisionStates = pick("decision_state", params.getAll("decision_state"));
  const dueWithin = running === "overdue" ? undefined : num(running, 1, Number.MAX_SAFE_INTEGER);
  const openedAfter = day(params.get("opened_after"));
  const openedBefore = day(params.get("opened_before"));
  const proposedAfter = day(params.get("proposed_after"));
  const closedAfter = day(params.get("closed_after"));
  const openOn = day(params.get("open_on"));
  return {
    limit: pageSize(params),
    offset: num(params.get("offset"), 0, Number.MAX_SAFE_INTEGER) ?? 0,
    ...(sort ? { sort } : {}),
    ...(sort && params.get("asc") === "yes" ? { asc: true } : {}),
    ...(floor !== "low" ? { severity: floor } : {}),
    ...(exploited ? { exploited: true } : {}),
    ...(fixable ? { fixable: true } : {}),
    ...(likelihood !== undefined ? { epss_at_least: likelihood } : {}),
    ...(openedAfter ? { opened_after: openedAfter } : {}),
    ...(openedBefore ? { opened_before: openedBefore } : {}),
    ...(openedBy !== undefined ? { opened_by_run: openedBy } : {}),
    ...(decision !== undefined ? { decision } : {}),
    ...(decision !== undefined && decisionStates.length > 0
      ? {
          decision_state: [...new Set(decisionStates)],
        }
      : {}),
    ...(proposedAfter ? { proposed_after: proposedAfter } : {}),
    ...(closedAfter ? { closed_after: closedAfter } : {}),
    ...(openOn ? { open_on: openOn } : {}),
    ...(params.get("q") ? { q: params.get("q") ?? "" } : {}),
    ...(ecosystems.length > 0 ? { ecosystem: ecosystems } : {}),
    ...(params.get("purl") ? { purl: params.get("purl") ?? "" } : {}),
    ...(releases.length > 0 ? { on: releases } : {}),
    ...(support.length > 0 ? { support } : {}),
    ...(declaredAs.length > 0 ? { declared_as: declaredAs } : {}),
    ...(params.get("under") ? { under: params.get("under") ?? "" } : {}),
    ...(params.get("beneath") ? { beneath: params.get("beneath") ?? "" } : {}),
    ...(params.get("beneath") && params.get("beneath_version")
      ? { beneath_version: params.get("beneath_version") ?? "" }
      : {}),
    ...(params.get("beneath") && params.get("beneath_ecosystem")
      ? { beneath_ecosystem: params.get("beneath_ecosystem") ?? "" }
      : {}),
    ...(params.get("beneath") && params.get("beneath_namespace")
      ? { beneath_namespace: params.get("beneath_namespace") ?? "" }
      : {}),
    // One root: the server refuses both, and a component names the narrower.
    ...(params.get("beneath_purl") && !params.get("beneath")
      ? { beneath_purl: params.get("beneath_purl") ?? "" }
      : {}),
    ...(params.get("under_build") === "yes" ? { under_build: true } : {}),
    ...(states.length > 0 ? { state: states } : {}),
    ...(outcomes.length > 0 ? { outcome: outcomes } : {}),
    ...(assigned.length > 0 ? { assigned } : {}),
    ...(params.get("reassessed") === "1" ? { reassessed: true } : {}),
    ...(params.get("unconfirmed") === "1" ? { unconfirmed: true } : {}),
    ...(fixStates.length > 0 ? { fix_state: fixStates } : {}),
    ...(weaknesses.length > 0 ? { weakness: weaknesses } : {}),
    ...(openFor !== undefined ? { open_for: openFor } : {}),
    ...(openUnder !== undefined ? { open_under: openUnder } : {}),
    ...(running === "overdue" ? { overdue: true } : {}),
    ...(dueWithin !== undefined ? { due_within: dueWithin } : {}),
    ...(params.get("sent_back") === "1" ? { sent_back: true } : {}),
    ...(params.get("differs") === "1" ? { differs: true } : {}),
    ...(variants ? { across_variants: variants } : {}),
    ...(publishers.length > 0 ? { vex_publisher: publishers } : {}),
    ...(vexStatus.length > 0 ? { vex_status: vexStatus } : {}),
    ...(buildSays.length > 0 ? { build_says: buildSays } : {}),
    ...(hiding.length > 0 ? { exclude: hiding } : {}),
    ...(components.length > 0 ? { component: components } : {}),
    ...(labels.length > 0 ? { label: labels } : {}),
    ...(origin ? { origin } : {}),
    ...(planned && planned !== "either" ? { planned } : {}),
    ...(params.get("below") === "yes" ? { below_minimum_severity: true } : {}),
  };
}

// The same filters, minus the two that are statements about one build. A
// subtree is a walk over one build's edges and "differs between builds" is a
// statement about a selection, so neither has any meaning spanning products —
// and the cross-product route does not take them. Dropped here rather than
// left in the address, so switching a product off does not silently narrow by
// something the reader can no longer see or clear.
export function acrossProducts(query: ReturnType<typeof listQuery>) {
  return omitting(query, [...SUBTREE, "differs", "across_variants"] as const);
}

// What is specific to a variant is a question about one of them, so the
// server refuses it where the selection names none. Dropped here for the
// same reason the two above are: a filter left in the address after the
// variant it was about is widened away narrows nothing and refuses the list.
export function withinVariant(query: ReturnType<typeof listQuery>, named: boolean) {
  if (named || query.across_variants !== "only") return query;
  return omitting(query, ["across_variants"] as const);
}

// A subtree is a walk over one build's edges, and the server refuses it over a
// selection naming anything else. Dropped where the selection is not one
// build, for the reason the variant's filter is dropped above.
export function withinBuild(query: ReturnType<typeof listQuery>, oneBuild: boolean) {
  return oneBuild ? query : omitting(query, SUBTREE);
}

// Where a list is asked: the product, branch and variant its selection names,
// each empty where it names none.
export type ListScope = { product: string; branch_or_tag: string; variant: string };

// The request a list sends for an address, as its selection shapes it: a
// subtree only over one build, what is specific to a variant only where one
// is named, and neither those nor what differs between builds across
// products.
export function sentFor(params: URLSearchParams, scope: ListScope) {
  const oneBuild = Boolean(scope.branch_or_tag && scope.variant);
  const query = withinBuild(withinVariant(listQuery(params), Boolean(scope.variant)), oneBuild);
  return scope.product ? query : acrossProducts(query);
}

// A row's own identity, for finding it again in a list read afresh, and the
// key a selection, a preview and the list's own elements are held by. It is
// the grain the server groups the list by: one issue at one fold, in one
// product on the list that spans products.
export function identityOf(row: Row): string {
  return `${row.product ?? ""} ${row.vulnerability} ${row.fold}`;
}

// The mark a finding's `from` carries where the list it was opened from spans
// every product. The list's own query never reads it, so it reaches no server.
export const ACROSS = "across";

// withoutAcross is a carried list's address with that mark taken off, for the
// list's own address.
export function withoutAcross(from: string): string {
  const next = new URLSearchParams(from);
  next.delete(ACROSS);
  return next.toString();
}

// The key the findings list caches a page of rows under. A finding opened from
// the list reads its neighbors from that page where it can, so both sides name
// the page through this one key.
export function findingsPageKey(
  product: string,
  branchOrTag: string,
  variant: string,
  query: ReturnType<typeof withinVariant>,
) {
  return ["findings", product, branchOrTag, variant, query] as const;
}

// The window a finding asks for to know its neighbors: the page the list was
// showing, widened by one row at each end. Widening is what makes the walk
// continuous — the row before a page and the row after it are on other pages,
// and a reader who did not choose the page boundary should not stop at it.
//
// At the largest page there is no room to widen, because the server returns at
// most that many in one request. The walk then ends at the page edge rather
// than asking twice, which is the honest outcome: one request answers, or it
// does not — and the window is the page itself, unmoved. The finding screen
// locates itself in the window by identity, so the last row of the page has
// to stay inside it, which widening backward alone would shift it out of.
export function windowFor(offset: number, limit: number): { offset: number; limit: number } {
  if (limit >= LIST_MOST) return { offset, limit: LIST_MOST };
  const start = Math.max(0, offset - 1);
  return { offset: start, limit: Math.min(LIST_MOST, limit + (offset - start) + 1) };
}

// The list's address as the neighbor should carry it: the same filters, at
// the page that neighbor sits on. Walking forward off the end of a page
// therefore leaves the list where the reader now is, rather than where they
// started.
export function fromAt(from: string, absolute: number, limit: number): string {
  const next = new URLSearchParams(from);
  const page = Math.floor(absolute / limit) * limit;
  if (page === 0) next.delete("offset");
  else next.set("offset", String(page));
  return next.toString();
}

// The page a list is on, kept in its address.
//
// The offset lives in the address for the reason every filter does: a page
// somebody sends is the page they were looking at. One copy, because the rule
// that keeps a first page's address clean — deleting rather than setting zero
// — is a chance at every copy to write `?offset=0` into a link. A screen
// paging two lists apart names the second one's parameter.
//
// Paging brings the list that paged to its top. The pager sits under the rows,
// so the next page drawn there opens at its foot, on rows the reader has to
// scroll up to reach. The list's top is the element given `top`, its heading
// where a screen holds it below other things or beside another list; with
// none given the list is the page, and its top is the window's.
//
// Scrolled once the new offset is committed, never as the button is pressed:
// the position is recorded per address as somebody scrolls, and a scroll made
// under the old address would record the top as where the old page was read.
// A filter, a sort or Back moves the offset without paging, and leaves the
// page where it is.
export function usePaging(key = "offset"): {
  offset: number;
  go: (to: number) => void;
  top: (element: HTMLElement | null) => void;
} {
  const [params, setParams] = useSearchParams();
  const offset = num(params.get(key), 0, Number.MAX_SAFE_INTEGER) ?? 0;
  const head = useRef<HTMLElement | null>(null);
  const paged = useRef(false);
  useEffect(() => {
    if (!paged.current) return;
    paged.current = false;
    if (head.current) head.current.scrollIntoView({ block: "start" });
    else window.scrollTo({ top: 0 });
  }, [offset]);
  const top = useCallback((element: HTMLElement | null) => {
    head.current = element;
  }, []);
  return {
    offset,
    go(to: number) {
      const next = new URLSearchParams(params);
      if (to <= 0) next.delete(key);
      else next.set(key, String(to));
      // An offset the address already holds commits nothing, and a flag left
      // standing would scroll on the next filter change.
      paged.current = Math.max(0, to) !== offset;
      setParams(next);
    },
    top,
  };
}
