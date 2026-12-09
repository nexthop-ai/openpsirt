// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { FLOORS } from "../ui/severities";
import { labeled } from "../ui/Outcome";
import type { VulnerabilityOutcome } from "../ui/outcomes";
import { notACredential } from "../ui/noautofill";
import { Choices } from "../ui/Choices";
import { Words } from "../ui/Words";
import { ecosystemCalled } from "../ui/ecosystems";
import { Unread } from "../ui/Reading";
import type { Readable } from "../ui/Count";
import { called, identifiersIn, useWeaknessNames, useWeaknessSearch, type Named } from "../ui/cwe";
import { useMemo, useState } from "react";
import { SUBTREE, sentFor, validFilter, withoutInvalid, type ListScope } from "./list";
import { BUMP_FILTERS } from "./FindingsViews";
// The findings list's filters, apart from the list itself.
//
// Everything the server can narrow by is here, named for what it asks, each
// with a label. A filter nobody can find is a filter that is not there: a word
// in an unlabeled dropdown or a value read as a phrase is not found by
// somebody looking straight at it.
//
// A label says what it asks; a value says what it is. "Upstream fix: not
// scheduled" rather than "Upstream: has scheduled no fix". The words are the ones the
// domain uses, because somebody scanning for theirs has to find it in a
// second and a paraphrase that avoids naming the thing reads as a riddle.
//
// The active filters are visible without opening anything. Each is a
// chip above the list saying which filter and which value, and removing one is
// clicking it — which is the other half of the discoverability problem: a
// narrowed list that looks unnarrowed is how two people read the same screen
// and disagree about what it says.

// The groups, in the order somebody works through them: what it is, what
// upstream did, where we are with it, where it came from, what it sits in,
// and when.

// A floor is picked by asking "at least this bad", so the words run least
// first — which is what FLOORS is. Derived rather than listed here, so a rung
// added to the ladder is one this filter can be set to.
//
// The label says what picking it means rather than naming the word again: the
// least of them is every finding there is, and the worst of them is only that
// one.
const SEVERITIES = FLOORS.map((word, i) => [
  word,
  i === 0 ? "Any" : i === FLOORS.length - 1 ? "Critical only" : titled(word) + " and above",
]) as unknown as readonly (readonly [string, string])[];

// titled is a word as a label opens it.
function titled(word: string): string {
  return word.charAt(0).toUpperCase() + word.slice(1);
}

const FIX_STATES = [
  ["", "Any"],
  ["fixed", "Fixed upstream"],
  ["none", "No fix released"],
  ["unscheduled", "Not scheduled"],
  ["unknown", "Not stated"],
  ["mixed", "Differs between builds"],
  ["awaiting_package", "Waiting on its package"],
  ["at_package", "Counted at its package"],
] as const;

// How a group is spread over the variants of a branch. "Only this variant"
// is offered where one is named, because it is a question about that one.
const SPREADS = [
  ["", "Any"],
  ["only", "Only this variant"],
  ["every", "Every variant"],
] as const;

export const STATES = [
  ["", "Any"],
  ["undecided", "Undecided"],
  ["waiting", "Pending approval"],
  ["agreed", "Decided"],
  ["lapsed", "Lapsed"],
] as const;

// The outcomes this filter offers, labeled from the one map rather than
// beside the tokens here: a second spelling of a word somebody picks and then
// reads back is how the two stop agreeing. Keyed by every outcome the server
// records, so one it adds or drops is a compile error here.
const OFFERED: Record<VulnerabilityOutcome, true> = {
  affected: true,
  "not-applicable": true,
  mismatched: true,
  "wont-fix": true,
  deferred: true,
  "already-fixed": true,
  "upgrade-needed": true,
  "patch-needed": true,
};
const OUTCOMES: readonly (readonly [string, string])[] = [
  ["", "Any"],
  ...(Object.keys(OFFERED) as VulnerabilityOutcome[]).map((each) => [each, labeled(each)] as const),
];

export const ASSIGNED = [
  ["", "Any"],
  ["me", "Me or my team"],
  ["somebody", "Someone"],
  ["nobody", "No one"],
] as const;

const PLANNED = [
  ["either", "Covered or not"],
  ["unplanned", "Not covered by a planned upgrade"],
  ["planned", "Covered by a planned upgrade"],
] as const;

// The sort of release, and its support. Two questions
// kept apart because they are two: a tag can be in support and a branch can be
// past its date.
const RELEASES = [
  ["branch", "Branches"],
  ["tag", "Tags"],
] as const;

const SUPPORT = [
  ["in-support", "In support"],
  ["past-eol", "Past end-of-life"],
] as const;

const ORIGINS = [
  ["", "Any"],
  ["scanner", "Scanner"],
  ["manual", "Entered by hand"],
] as const;

const VEX_STATUS = [
  ["", "Any"],
  ["not_affected", "Not affected"],
  ["affected", "Affected"],
  ["fixed", "Fixed"],
  ["under_investigation", "Under investigation"],
] as const;

// What the build's own claims say about an open finding. A fixed claim closes
// what it covers, so it is never offered here.
const BUILD_SAYS = [
  ["", "Any"],
  ["not_affected", "Not affected"],
  ["affected", "Affected"],
  ["under_investigation", "Under investigation"],
] as const;

// The distance ahead "soon" looks. A fortnight is the window the deadline list
// itself defaults to, and it is about as far out as somebody can act on: a
// quarter ahead is a plan rather than a week's work. The front page's "due
// soon" tile navigates with it.
export const SOON_DAYS = 14;

export const DEADLINES = [
  ["", "Any"],
  ["overdue", "Overdue"],
  ["7", "Due within 7 days"],
  // Every value an address can carry is offered, so a filter in force is one
  // the reader can see and turn off.
  [String(SOON_DAYS), `Due within ${SOON_DAYS} days`],
  ["30", "Due within 30 days"],
  ["90", "Due within 90 days"],
] as const;

// One kind the server reports present, and how many rows it would ask for.
// Which kinds are offered is the server's answer about the scope on screen,
// counted over what the reader may see.
type KindPresent = { kind: string; open: number };

// The kinds the filter offers: every kind the server reports, with its count,
// then whatever is already chosen and not reported, so a kind in force is one
// the reader can see and untick.
export function kindsOffered(present: readonly KindPresent[], chosen: readonly string[]): Pairs {
  const out: [string, string][] = present.map(({ kind, open }) => [
    kind,
    `${ecosystemCalled(kind)} · ${open.toLocaleString("en-US")}`,
  ]);
  for (const kind of chosen) {
    if (!present.some((each) => each.kind === kind)) out.push([kind, ecosystemCalled(kind)]);
  }
  return out;
}

// The scopes a producer may state for a dependency, in the two formats' own
// words.
//
// Two vocabularies rather than one, and they are not folded together: a
// CycloneDX component scope and an SPDX lifecycle scope say related things in
// different words, and a label claiming they are the same word would be a
// reading the tool deliberately does not make. The label says which format the
// word comes from for the same reason.
const DECLARED_AS = [
  ["required", "required (CycloneDX)"],
  ["optional", "optional (CycloneDX or SPDX)"],
  ["excluded", "excluded (CycloneDX)"],
  ["runtime", "runtime (SPDX)"],
  ["build", "build (SPDX)"],
  ["development", "development (SPDX)"],
  ["design", "design (SPDX)"],
  ["other", "other (SPDX)"],
] as const;

type Pairs = readonly (readonly [string, string])[];

function said(pairs: Pairs, value: string): string {
  return pairs.find(([each]) => each === value)?.[1] ?? value;
}

// One active filter, for the summary above the list: which filter, what it is
// set to, and what removing it means.
//
// A filter that takes several values is several of these, one per value, so
// removing one leaves the rest — which is the whole point of asking for two.
// The pairs say what to remove: a key with an empty word is the whole filter,
// a key with a word is that one value of it.
export type Active = {
  key: string;
  label: string;
  value: string;
  clears: [string, string][];
  // The words for a default, rather than silence. A filter the list applies
  // unless told otherwise cannot be turned off by deleting it — deleting it is
  // how the address asks for the default — so removing that chip writes the
  // word that means "ask for everything".
  then?: [string, string[]][];
  // The value in full, on hover, where the chip shows a shorter name.
  title?: string;
};

// The filters narrowing the list right now. Read from the address rather than
// from the controls, so a filter set by a link somebody was sent shows up
// exactly like one set by clicking.
export function activeFilters(
  params: URLSearchParams,
  // The names of the weaknesses the address asks for, where they have been
  // read.
  weaknesses?: Map<string, Named>,
  // Where the list is asked. Given, a chip is drawn only where removing it
  // changes the request the list sends there.
  scope?: ListScope,
): Active[] {
  const out: Active[] = [];
  // A value the list does not send draws no chip: it narrows nothing.
  const at = (key: string) => {
    const value = params.get(key) ?? "";
    return validFilter(key, value) ? value : "";
  };
  const all = (key: string) => params.getAll(key).filter((value) => validFilter(key, value));
  const add = (key: string, label: string, value: string, clears?: [string, string][]) => {
    if (value) out.push({ key, label, value, clears: clears ?? [[key, ""]] });
  };

  add("q", "Text", at("q"));
  if (at("floor") && at("floor") !== "low") {
    add("floor", "Severity", said(SEVERITIES, at("floor")));
  }
  // Every one below reads the raw value first. `said` answers "Any" for an
  // empty one, which is a label rather than a value, so it is never the test
  // for whether a filter narrows the list.
  const pick = (key: string, label: string, pairs: Pairs) => {
    if (at(key)) add(key, label, said(pairs, at(key)));
  };
  if (at("below") === "yes") add("below", "Below minimum severity", "included");
  if (at("exploited") === "1") add("exploited", "Known exploited", "only");
  if (at("fixable") === "1") add("fixable", "Fix version known", "only");
  add(
    "epss_at_least",
    "Exploit likelihood",
    at("epss_at_least") && `at least ${at("epss_at_least")}`,
  );
  // The four that take several values, one chip each. Chipped by value rather
  // than as "3 chosen", because a summary somebody cannot act on sends them
  // back into the panel to find out what it means.
  const each = (key: string, label: string, pairs: Pairs) => {
    for (const value of all(key)) {
      out.push({ key, label, value: said(pairs, value), clears: [[key, value]] });
    }
  };
  each("fix_state", "Upstream fix", FIX_STATES);
  each("state", "Decision state", STATES);
  each("outcome", "Decision outcome", OUTCOMES);
  if (at("sent_back") === "1") add("sent_back", "Sent back to its author", "only");
  if (at("planned") && at("planned") !== "either") {
    out.push({
      key: "planned",
      label: "Planned upgrade",
      value: said(PLANNED, at("planned")),
      clears: [["planned", ""]],
      then: [["planned", ["either"]]],
    });
  }
  // Drawn whenever the answer is one of the two rather than both, which
  // includes the default — a default that narrows silently makes the count
  // something other than the whole count with nothing saying so. Removing the
  // chip widens to both rather than deleting the parameter, because deleting
  // it is how the address asks for the default back.
  const oneOf = (key: string, label: string, pairs: Pairs, both: string[]) => {
    const chosen = all(key);
    if (chosen.length !== 1) return;
    out.push({
      key,
      label,
      value: said(pairs, chosen[0] ?? ""),
      clears: [[key, ""]],
      then: [[key, both]],
    });
  };
  oneOf("on", "Release", RELEASES, ["branch", "tag"]);
  oneOf("support", "Support", SUPPORT, ["in-support", "past-eol"]);
  each("assigned", "Assigned to", ASSIGNED);
  if (at("reassessed") === "1") add("reassessed", "Rated differently here", "only");
  // Not oneOf: `on` and `support` are read off the address with getAll, so
  // naming both values means both, and origin is a single enum the reader
  // takes with get, which reads both values as the first alone. Leaving the
  // parameter out already means both, on the wire and here.
  pick("origin", "Origin", ORIGINS);
  if (at("unconfirmed") === "1") add("unconfirmed", "Not confirmed by a packager", "only");
  each("vex_publisher", "VEX publisher", []);
  each("vex_status", "VEX status", VEX_STATUS);
  each("build_says", "Build says", BUILD_SAYS);
  each("component", "Component", []);
  for (const kind of all("ecosystem")) {
    out.push({
      key: "ecosystem",
      label: "Package type",
      value: ecosystemCalled(kind),
      clears: [["ecosystem", kind]],
    });
  }
  add("purl", "Package", at("purl"));
  each("declared_as", "Producer said", DECLARED_AS);
  add("under", "Inside container", at("under"));
  // With what qualifies it, and any other root, which go when the chip does.
  add(
    "beneath",
    "At or under",
    at("beneath") && [at("beneath"), at("beneath_version")].filter(Boolean).join(" "),
    SUBTREE.map((part): [string, string] => [part, ""]),
  );
  // One root is sent, and a component names the narrower.
  if (!at("beneath")) add("beneath_purl", "At or under", at("beneath_purl"));
  if (at("under_build") === "yes") add("under_build", "Held directly by the build", "only");
  // One chip per component hidden, and the page has no second list of them:
  // hiding drew its own row saying the same names the summary already said,
  // so removing one was two controls doing one thing in two places.
  each("hide", "Excluding", []);
  pick("running", "Deadline", DEADLINES);
  add("open_for", "Open for", at("open_for") && `${at("open_for")} days or more`);
  add("open_under", "Open for", at("open_under") && `under ${at("open_under")} days`);
  add("opened_after", "First seen after", at("opened_after"));
  add("opened_before", "First seen before", at("opened_before"));
  add("open_on", "Open on", at("open_on"));
  // A chip rather than a control in the panel: nobody types a run identifier,
  // and what puts it in the address is a link from the run that reports it.
  // It removes itself like every other chip, which is how somebody arriving
  // from that link widens back out to the whole build.
  add("opened_by_run", "Opened by run", at("opened_by_run"));
  // The same for a decision: the decision page links to where its rows sat. One
  // chip for the decision and the states together, because the states mean
  // nothing without it.
  const decisionStates = all("decision_state");
  add(
    "decision",
    "Where decision",
    at("decision") &&
      `#${at("decision")}${decisionStates.length > 0 ? ` was ${decisionStates.join(" or ")}` : ""}`,
    [
      ["decision", ""],
      ["decision_state", ""],
    ],
  );
  add("proposed_after", "Decided after", at("proposed_after"));
  add("closed_after", "Closed after", at("closed_after"));
  add("closed_before", "Closed before", at("closed_before"));
  for (const id of all("weakness")) {
    const named = weaknesses?.get(id);
    out.push({
      key: "weakness",
      label: "Weakness",
      value: called(named) ? `${id} ${called(named)}` : id,
      clears: [["weakness", id]],
      ...(named?.name ? { title: named.name } : {}),
    });
  }
  each("label", "Label", []);
  if (at("differs") === "1") add("differs", "Differs between builds", "only");
  add(
    "variants",
    "Across variants",
    SPREADS.find(([word]) => word !== "" && word === at("variants"))?.[1].toLowerCase() ?? "",
  );
  if (!scope) return out;
  const sent = JSON.stringify(sentFor(params, scope));
  return out.filter((chip) => JSON.stringify(sentFor(without(params, chip), scope)) !== sent);
}

// The address with one chip's filter removed. A pair naming a word removes
// that word alone, because a filter asked for twice is two chips and clicking
// one of them must leave the other standing.
export function without(params: URLSearchParams, chip: Active): URLSearchParams {
  const next = new URLSearchParams(params);
  for (const [key, value] of chip.clears) {
    if (!value) {
      next.delete(key);
      continue;
    }
    const left = next.getAll(key).filter((each) => each !== value);
    next.delete(key);
    for (const each of left) next.append(key, each);
  }
  for (const [key, values] of chip.then ?? []) {
    next.delete(key);
    for (const value of values) next.append(key, value);
  }
  return next;
}

// The address with every filter removed, which is every chip's own removal
// applied in turn — so a filter the summary does not name is not silently
// cleared by "clear all" either.
export function withoutAny(params: URLSearchParams): URLSearchParams {
  let next = withoutInvalid(params);
  for (const each of activeFilters(params)) next = without(next, each);
  return next;
}

// A labeled control. Every filter has one, because a filter identified only
// by its values is invisible to somebody looking straight at it.
function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: React.ReactNode;
}) {
  return (
    <label className="field" title={hint}>
      <span>{label}</span>
      {children}
    </label>
  );
}

function Pick({
  label,
  hint,
  value,
  options,
  onChange,
  disabled,
}: {
  label: string;
  hint?: string;
  value: string;
  options: Pairs;
  onChange: (value: string) => void;
  disabled?: boolean;
}) {
  return (
    <Field label={label} hint={hint}>
      <select value={value} disabled={disabled} onChange={(event) => onChange(event.target.value)}>
        {options.map(([each, says]) => (
          <option key={each} value={each}>
            {says}
          </option>
        ))}
      </select>
    </Field>
  );
}

function Flag({
  label,
  hint,
  on,
  onChange,
  disabled,
}: {
  label: string;
  hint?: string;
  on: boolean;
  onChange: (on: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <label className="check" title={hint}>
      <input
        type="checkbox"
        checked={on}
        disabled={disabled}
        onChange={(event) => onChange(event.target.checked)}
      />
      <span>{label}</span>
    </label>
  );
}

function Group({ legend, children }: { legend: string; children: React.ReactNode }) {
  return (
    <fieldset className="filtergroup">
      <legend>{legend}</legend>
      <div className="filterset">{children}</div>
    </fieldset>
  );
}

// The whole panel, less the four filters the bar above the list sets itself:
// decision state, severity, who holds it and its deadline. What it can offer
// depends on where it is: a subtree and
// "differs between builds" are statements about one build's edges and one
// selection, so they are absent rather than dead where there is no build to
// walk, and a VEX publisher or a label is a per-product list.
export function Filters({
  params,
  set,
  setMany,
  labels,
  kinds,
  kindsRead,
  oneBuild,
  spanning,
  variantNamed,
}: {
  params: URLSearchParams;
  set: (key: string, value: string) => void;
  // The filters that take several values at once. Separate from `set` rather
  // than a set taking an array, because the address carries them as a repeated
  // parameter and replacing one word is not the same act as replacing all of
  // them.
  setMany: (key: string, values: string[]) => void;
  labels: string[];
  // The package kinds the server reports present in the scope on screen.
  kinds: readonly KindPresent[];
  // The read the kinds come from. The picker offers nothing else, so a
  // failure is said beside it.
  kindsRead: Readable;
  oneBuild: boolean;
  spanning: boolean;
  // Whether the selection names a variant, which is what "only this
  // variant" is about.
  variantNamed: boolean;
}) {
  const at = (key: string) => params.get(key) ?? "";
  const all = (key: string) => params.getAll(key).filter(Boolean);
  const flag = (key: string, on: boolean) => set(key, on ? "1" : "");
  // The weaknesses offered while one is typed, searched by number or by name,
  // and the names of the ones chosen.
  const [weaknessTyped, setWeaknessTyped] = useState("");
  // silent-read: a suggestion list; a weakness not offered can still be typed.
  const weaknessOffers = useWeaknessSearch(weaknessTyped).data ?? [];
  const weaknessNames = useWeaknessNames(all("weakness"));
  const weaknessNamed = (word: string) => {
    const named = weaknessNames.get(word) ?? weaknessOffers.find((each) => each.id === word);
    return named && called(named) ? { called: called(named), full: named.name } : undefined;
  };

  return (
    <div className="filterpanel">
      <Group legend="Severity and risk">
        <Field label="Exploit likelihood at least" hint="The published EPSS estimate, 0 to 1">
          <input
            {...notACredential}
            type="number"
            min={0}
            max={1}
            step={0.05}
            value={at("epss_at_least")}
            onChange={(event) => set("epss_at_least", event.target.value)}
          />
        </Field>
        <Flag
          label="Known exploited"
          hint="Somebody is known to be exploiting this"
          on={at("exploited") === "1"}
          onChange={(on) => flag("exploited", on)}
        />
        <Flag
          label="Include below minimum severity"
          hint="Always recorded and counted"
          on={at("below") === "yes"}
          onChange={(on) => set("below", on ? "yes" : "")}
        />
      </Group>

      <Group legend="Upstream fix">
        <Choices
          label="Fix status"
          hint="Upstream's own answer"
          chosen={all("fix_state")}
          options={FIX_STATES}
          onChange={(chosen) => setMany("fix_state", chosen)}
        />
        <Flag
          label="Fix version known"
          hint="An upstream fixed version is recorded"
          on={at("fixable") === "1"}
          onChange={(on) => flag("fixable", on)}
        />
        <Flag
          label="Not confirmed by a packager"
          hint="Matched on a version range, not a packager advisory"
          on={at("unconfirmed") === "1"}
          onChange={(on) => flag("unconfirmed", on)}
        />
      </Group>

      <Group legend="Triage">
        <Choices
          label="Decision outcome"
          hint="The outcome that stands"
          chosen={all("outcome")}
          options={OUTCOMES}
          onChange={(chosen) => setMany("outcome", chosen)}
        />
        <Flag
          label="Sent back to its author"
          on={at("sent_back") === "1"}
          onChange={(on) => flag("sent_back", on)}
        />
        {/* Derived from the decisions rather than stored, so withdrawing a
            promise puts what it covered back with nothing to clean up. */}
        <Pick
          label="Planned upgrade"
          hint="Findings a promised upgrade already covers"
          value={at("planned") || "either"}
          options={PLANNED}
          onChange={(value) => set("planned", value)}
        />
        <Flag
          label="Rated differently here than by the world"
          on={at("reassessed") === "1"}
          onChange={(on) => flag("reassessed", on)}
        />
      </Group>

      <Group legend="Origin">
        <Pick
          label="Recorded by"
          hint="Only manually entered flaws can be closed by hand"
          value={at("origin")}
          options={ORIGINS}
          onChange={(value) => set("origin", value)}
        />
        <Words
          label="VEX publisher"
          hint="Publisher of the VEX document. Enter adds one"
          placeholder="debian"
          words={all("vex_publisher")}
          onChange={(words) => setMany("vex_publisher", words)}
        />
        <Choices
          label="VEX status"
          hint="VEX status. With a publisher, both must match"
          chosen={all("vex_status")}
          options={VEX_STATUS}
          onChange={(chosen) => setMany("vex_status", chosen)}
        />
        <Choices
          label="Build says"
          hint="What the build's own VEX says. Affected finds the workarounds"
          chosen={all("build_says")}
          options={BUILD_SAYS}
          onChange={(chosen) => setMany("build_says", chosen)}
        />
      </Group>

      {/* What the list is a work list of. No work lands in a tag whatever
          anybody decides about it, and none lands in a release past
          end-of-life either — so both default to the working population and
          both say so in a chip above the list. Two controls rather than one,
          because a tag can be in support and a branch can be past its date. */}
      {/* Cleared means the key goes, not both values written in.
          Both of these default to the working population when the address is
          silent, and the default is applied only where the key is absent — so
          writing "branch and tag" to mean "I have not narrowed this" makes the
          address say something, suppresses the default and widens the list
          past the number that opened it. */}
      <Group legend="Release">
        <Choices
          label="Release kind"
          hint="Tags are built once, so no work lands in them"
          anything="Branches and tags"
          chosen={all("on")}
          options={RELEASES}
          onChange={(chosen) => setMany("on", chosen)}
        />
        <Choices
          label="Support"
          hint="End-of-life date, from the release or the product"
          anything="Whatever its support"
          chosen={all("support")}
          options={SUPPORT}
          onChange={(chosen) => setMany("support", chosen)}
        />
      </Group>

      <Group legend="Component">
        <Words
          label="Component name"
          hint="Exact package name, any version. Enter adds one"
          placeholder="openssl"
          words={all("component")}
          onChange={(words) => setMany("component", words)}
        />
        <Choices
          label="Package type"
          chosen={all("ecosystem")}
          options={kindsOffered(kinds, all("ecosystem"))}
          onChange={(chosen) => setMany("ecosystem", chosen)}
        />
        <Unread of={kindsRead} what="The package types could not be read." />
        <Choices
          label="Producer said"
          hint="What the inventory called the dependency. Nothing here ranks or decides by it"
          chosen={all("declared_as")}
          options={DECLARED_AS}
          onChange={(chosen) => setMany("declared_as", chosen)}
        />
        <Field label="Inside container">
          <input
            {...notACredential}
            type="text"
            value={at("under")}
            disabled={at("under_build") === "yes"}
            placeholder="a container, by name"
            onChange={(event) => set("under", event.target.value)}
          />
        </Field>
        <Flag
          label="Held directly by the build"
          hint="Components with no container above them"
          on={at("under_build") === "yes"}
          onChange={(on) => set("under_build", on ? "yes" : "")}
        />
        {oneBuild && (
          <Field label="At or under" hint="The component and everything beneath it">
            <input
              {...notACredential}
              type="text"
              value={at("beneath")}
              placeholder="a component, by name"
              onChange={(event) => set("beneath", event.target.value)}
            />
          </Field>
        )}
      </Group>

      <Group legend="Timing">
        <Field label="Open for at least" hint="Days since first seen">
          <input
            {...notACredential}
            type="number"
            min={1}
            value={at("open_for")}
            onChange={(event) => set("open_for", event.target.value)}
          />
        </Field>
        <Field label="First seen after">
          <input
            type="date"
            value={at("opened_after")}
            onChange={(event) => set("opened_after", event.target.value)}
          />
        </Field>
        <Field label="Open on" hint="Closed since or not; decisions as they stand now">
          <input
            type="date"
            value={at("open_on")}
            onChange={(event) => set("open_on", event.target.value)}
          />
        </Field>
        {at("open_on") && (
          <>
            <Field label="Closed after" hint="Of what was open that day">
              <input
                type="date"
                value={at("closed_after")}
                onChange={(event) => set("closed_after", event.target.value)}
              />
            </Field>
            <Field label="Closed before" hint="Every occurrence closed; the day itself left out">
              <input
                type="date"
                value={at("closed_before")}
                onChange={(event) => set("closed_before", event.target.value)}
              />
            </Field>
          </>
        )}
        <Field label="Decided after">
          <input
            type="date"
            value={at("proposed_after")}
            onChange={(event) => set("proposed_after", event.target.value)}
          />
        </Field>
      </Group>

      <Group legend="Other">
        <Words
          label="Weakness"
          hint="Kinds of flaw, by CWE number or name. A class is usually several"
          placeholder="CWE-79, or words to search"
          words={all("weakness")}
          onChange={(words) => setMany("weakness", identifiersIn(words))}
          offered={weaknessOffers.map((each) => each.id)}
          listId="findings-weaknesses"
          named={weaknessNamed}
          onTyping={setWeaknessTyped}
        />
        <Words
          label="Label"
          hint="Labels somebody put on findings here. Any of them"
          words={all("label")}
          onChange={(words) => setMany("label", words)}
          offered={labels}
          listId="findings-labels"
        />
        {!spanning && !oneBuild && (
          <Flag
            label="Differs between builds"
            hint="Open in some builds of this selection and not others"
            on={at("differs") === "1"}
            onChange={(on) => flag("differs", on)}
          />
        )}
        {!spanning && (
          <Pick
            label="Across variants"
            hint={
              variantNamed
                ? "What no other variant on the same branch has, or what every variant has"
                : "What every variant on the branch has. Pick a variant to ask what is specific to it"
            }
            value={at("variants")}
            options={variantNamed ? SPREADS : SPREADS.filter(([word]) => word !== "only")}
            onChange={(value) => set("variants", value)}
          />
        )}
      </Group>
    </div>
  );
}

// The filters narrowing the list, above the list, whether or not the panel is
// open. Each says which filter and what it is set to, and clicking one removes
// it — so what is on can be read and undone without opening anything.
export function Narrowed({
  params,
  scope,
  widen,
  clear,
  clearAll,
  weaknesses,
}: {
  params: URLSearchParams;
  weaknesses?: Map<string, Named>;
  // The narrowing the selection puts on this list, which is a filter like any
  // other and says so. It rides on the path rather than in the parameters, so
  // it draws a chip of its own: a list that narrows itself and does not say so
  // is how two people read one screen and disagree about what it holds.
  scope: { product: string; branch_or_tag: string; variant: string };
  // Widening by a level. Removing a scope chip only ever widens, like every
  // other chip here.
  widen: (to: { product: string; branch_or_tag: string; variant: string }) => void;
  clear: (chip: Active) => void;
  clearAll: () => void;
}) {
  const { product, branch_or_tag: branchOrTag, variant } = scope;
  // Each chip asks whether removing it changes the request, so they are worked
  // out once per question.
  const active = useMemo(
    () => activeFilters(params, weaknesses, { product, branch_or_tag: branchOrTag, variant }),
    [params, weaknesses, product, branchOrTag, variant],
  );
  const where: { label: string; value: string; to: typeof scope }[] = [];
  if (scope.product) {
    where.push({
      label: "Product",
      value: scope.product,
      to: { product: "", branch_or_tag: "", variant: "" },
    });
    if (scope.branch_or_tag) {
      where.push({
        label: "Branch or tag",
        value: scope.branch_or_tag,
        to: { product: scope.product, branch_or_tag: "", variant: "" },
      });
    }
    if (scope.variant) {
      where.push({
        label: "Variant",
        value: scope.variant,
        to: { product: scope.product, branch_or_tag: scope.branch_or_tag, variant: "" },
      });
    }
  }
  if (active.length === 0 && where.length === 0) return null;
  return (
    <div className="narrowed">
      <span className="hint">Narrowed by</span>
      {/* First, because it is the widest of them: everything after it is
          narrowing what this one already chose. */}
      {where.map((each) => (
        <button
          key={`scope ${each.label}`}
          type="button"
          className="chip"
          aria-pressed
          title="Widen to everything under this"
          onClick={() => widen(each.to)}
        >
          <span className="l">{each.label}:</span> {each.value}
          <span aria-hidden>&times;</span>
        </button>
      ))}
      {active.map((each) => (
        <button
          // The key and the value, because a multi-valued filter puts one
          // entry here per value and they all carry the filter's key; keyed
          // on the key alone, removing one value redraws the survivor as the
          // one that went.
          key={`${each.key} ${each.value}`}
          type="button"
          className="chip"
          aria-pressed
          title={each.title ? `${each.title}. Remove this filter` : "Remove this filter"}
          onClick={() => clear(each)}
        >
          <span className="l">{each.label}:</span> {each.value}
          <span aria-hidden>&times;</span>
        </button>
      ))}
      {active.length > 1 && (
        <button type="button" className="linkish" onClick={clearAll}>
          Clear all {active.length} filters
        </button>
      )}
    </div>
  );
}

// The filters the by-bump view can apply, by the key their chip carries.
const BUMPABLE = new Set<string>(Object.keys(BUMP_FILTERS));

// The filters in force that the by-bump view cannot apply, as their chips name
// them. A bump has no occurrence, no deadline and no assignee, so a filter
// asking about one has no row there to narrow. The filters it does take take
// one value each, the first the list sends, so every later value is named with
// its filter. A filter the selection drops is in force nowhere and is not
// named.
export function unbumped(asked: URLSearchParams, scope: ListScope): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const each of activeFilters(asked, undefined, scope)) {
    if (!BUMPABLE.has(each.key)) out.push(each.label);
    else if (seen.has(each.key)) out.push(`${each.label}: ${each.value}`);
    seen.add(each.key);
  }
  return out;
}
