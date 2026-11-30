// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useAfterDecision } from "../api/decisions";
import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, type Body } from "../api/client";
import { unwrap, whichOf } from "../api/queries";
import { Editor, forget, mentioning } from "./Editor";
import { Failed } from "./Failed";
import { labeled, reasonOffered, reasonsFor, type Justification } from "./Outcome";
import { Covering, consumersOf, namedOccurrences, type Sitting } from "./Covering";
import { waitingFor } from "./awaiting";
import { nothingToReview } from "./reach";
import { Review, type Other, type Plan } from "./Review";
import { useWho } from "../app/session";
import { useOutcomes, type Classes } from "./outcomes";
import { DECIDE_KEPT, keep, keepAnswer, ownsSession, restoreAnswer } from "../app/drafts";
import { DAY_MS } from "./when";

// One decision about this finding. Outcome, the justification where it does
// not apply, a date where it is deferred, the reasoning, which occurrences it
// covers, and — on submit — a guided review of where it applies beyond this
// build.
//
// The finding screen carries it and so does a row opened in the findings list,
// which is the same form in both: what a decision requires and what it writes do
// not change with where it is typed.

export type At = {
  product: string;
  branch_or_tag: string;
  variant: string;
  vulnerability: string;
  component: string;
  version: string;
  // The rest of what picks the component, where a build holds its name at
  // one version as two.
  ecosystem?: string;
  namespace?: string;
};

// The outcomes that may carry advice for a holder, and the ones that must.
//
// Two of them carry a mitigation and they ask for it differently. A decision that
// something already stops it *is* the mitigation, so it is required there. A
// decision that something will not be fixed is a standing property of a shipped
// feature — a protocol that cannot change without breaking what it is
// compatible with — and there is often a real answer and often none, so it is
// offered and optional.
//
// The second is what puts an affected statement in the published document,
// which is the only way such a flaw ever reaches a customer: no scan closes one
// and no advisory is issued about one. This form is how a screen reaches that
// field.
export function mustMitigate(outcome: string, justification: string): boolean {
  return outcome === "not-applicable" && justification === "inline_mitigations_already_exist";
}

export function mayMitigate(outcome: string, justification: string): boolean {
  return mustMitigate(outcome, justification) || outcome === "wont-fix";
}

// The place the reasoning typed about one thing is kept.
//
// Every part of what is being decided, the version included. A build ships one
// name at more than one version often enough that leaving it out shares a
// draft between two of them: a justification typed about one version came back
// pre-filled against the other, which is different code at a different number
// of occurrences — on the text a second person has to approve. The ecosystem and
// namespace are added only where the address has them, so a draft kept for a
// component named without them is still found.
export function draftKeyFor(at: At): string {
  const kind = at.ecosystem || at.namespace ? `:${at.ecosystem ?? ""}/${at.namespace ?? ""}` : "";
  return (
    `decide:${at.product}:${at.branch_or_tag}:${at.variant}:` +
    `${at.vulnerability}:${at.component}:${at.version}${kind}`
  );
}

// An outcome's name in a sentence about what happens next.
//
// A deferral and a dismissal both wait for a second person and are not the
// same act: one says "later" and the other says "no", and calling both a
// dismissal in the confirmation told somebody they had done a thing they had
// not.
export function said(outcome: string): string {
  switch (outcome) {
    case "deferred":
      return "deferral";
    case "affected":
      return "decision";
    case "already-fixed":
      return "decision that it is already fixed";
    case "patch-needed":
      return "promise to backport a fix";
    case "upgrade-needed":
      return "promise to upgrade the package";
    default:
      return "dismissal";
  }
}

// One finding's address as a request carries it: the build, the issue and
// the component in the path, and the rest of what picks the component in the
// query.
export function whereOf(at: At) {
  return {
    path: {
      product: at.product,
      branch_or_tag: at.branch_or_tag,
      variant: at.variant,
      issue: at.vulnerability,
      component: at.component,
    },
    query: whichOf(at),
  };
}

export type Recorded = {
  decisionId: number;
  recorded: number;
  covered: number;
  left: number;
  needsApproval: boolean;
  // The other builds the same decision covered. Named rather than reported
  // on: it is one transaction, so there is no per-build outcome to have.
  applied: string[];
  matching: number;
  // The outcome recorded, so a confirmation can name it rather than call every
  // outcome that waits for a second person a dismissal: a deferral is not
  // one — it says "later", not "no".
  outcome: string;
};

// The outcomes this form offers, which are not all of them: upgrading answers a
// component and everything open on it, so it is recorded from the component's
// own screen. The words come from the one map rather than being written here,
// so the word somebody picks is the word every screen shows back.
//
// "patch-needed" is the answer a version comparison cannot see: the fix is
// carried in and the version stays where it was, so unless somebody can say so
// the row sits open with nothing true to say about it.
//
// Driven off the generated request type rather than retyped: the server
// generates these words from the domain vocabulary, and a copy here would be a
// second list to keep in step. Written as a record so
// the check runs both ways — a word the domain gains and this does not is a
// missing key, and a word this keeps after the domain drops it is an excess
// one. Both are compile errors rather than a screen offering something the
// route refuses.
type OneAtATime = Body<"FindingDecisionBody">["outcome"];
type Scope = NonNullable<Body<"FindingDecisionBody">["scope"]>;

const OFFERS: Record<OneAtATime, true> = {
  affected: true,
  "not-applicable": true,
  mismatched: true,
  deferred: true,
  "wont-fix": true,
  "already-fixed": true,
  "patch-needed": true,
};

// The order they are drawn in is this object's, which is its declaration
// order: what a person reads first is a decision about the screen rather than
// about the vocabulary.
const OFFERED = Object.keys(OFFERS) as OneAtATime[];

// The last pair somebody chose, for the session they are in.
//
// Offered, never applied. Somebody deciding a hundred findings in a day
// answers the same way for runs of them, and retyping the pair is the cost the
// review measured. But a decision prefilled with the last one made is a record
// that can say something nobody meant — and this is the one form where that
// matters, since a dismissal hides risk and carries a name. So it is a button
// saying what it will fill in, and the fill is somebody's own click.
//
// Per session rather than remembered: what somebody was doing this morning is
// not what they are doing now, and a default that survives a night is a
// default nobody chose.
//
// The place the tab remembers the last decision, to offer back. Named beside
// the sign-out clear that takes it away, so the two cannot drift apart.
const LAST = DECIDE_KEPT;

type Same = { outcome: string; justification: string };

// Nothing where the decision was somebody else's, whose reasoning is not the
// person here's to be offered.
function lastUsed(): Same | null {
  if (!ownsSession()) return null;
  try {
    const kept = window.sessionStorage.getItem(LAST);
    if (!kept) return null;
    const said = JSON.parse(kept) as Same;
    return said.outcome ? said : null;
  } catch {
    return null;
  }
}

function rememberUsed(said: Same) {
  try {
    window.sessionStorage.setItem(LAST, JSON.stringify(said));
  } catch {
    // A browser that refuses storage loses a shortcut and nothing else.
  }
}

// The distance from now to the start of a date, in days and parts of a day.
// Exact rather than rounded, because the server measures a deferral from its
// own clock to that moment and compares the sum with the threshold as a
// duration: a date thirty days out, asked after midnight, is short of thirty.
function deferredDays(until: string): number {
  const then = Date.parse(until + "T00:00:00Z");
  if (Number.isNaN(then)) return 0;
  return Math.max(0, (then - Date.now()) / DAY_MS);
}

// Whether a decision stands on its own or waits for a second person, said before
// it is sent and in the terms the server decides it in.
//
// What an outcome says comes from the classes the server publishes: one that
// hides no risk needs nobody, and one that hides risk and stores no date always
// waits for a second person. Of the dated ones, a deferral is measured with
// what the occurrence was already put off for, and a promise to act by a date
// against the earliest deadline it covers. One function for the aside and the
// field beside the date, so the two cannot come to say different things about
// one decision. Nothing is said before the classes have arrived.
export function forecast(
  outcome: string,
  classes: Classes,
  threshold: number | null,
  until: string,
  soFar = 0,
): string {
  if (!classes.known || outcome === "") return "";
  if (!classes.hidesRisk(outcome)) return "No approval needed. Goes to remediation.";
  if (!classes.dated(outcome)) {
    return `A ${said(outcome)} takes effect only after a second person approves.`;
  }
  if (outcome === "deferred") {
    const before =
      soFar > 0 ? ` Already put off ${Math.floor(soFar)} days, which counts toward it.` : "";
    if (threshold === null || until === "") {
      return `Under the threshold this stands alone. Over it, a second person.${before}`;
    }
    const total = deferredDays(until) + soFar;
    // Said in whole days, rounded down, so a total short of the threshold
    // never reads as reaching it.
    const whole = Math.floor(total);
    const counted = soFar > 0 ? `${whole} days with what was put off before` : `${whole} days`;
    return total >= threshold
      ? `${counted} reaches the ${threshold}-day threshold, so a second person has to agree.`
      : `${counted} is inside the ${threshold}-day threshold, so this stands on its own.`;
  }
  return "By the earliest deadline it covers, this stands on its own. Later, a second person.";
}

export function Decide({
  at,
  occurrences,
  onDone,
  extending,
  prefill,
  undisclosed,
  assigning,
}: {
  at: At;
  occurrences: Sitting[];
  // The person dealing with it, drawn at the head of the same pane. Triage is
  // both questions: who is on it, and what was decided.
  assigning?: ReactNode;
  // The finding's disclosure, which decides who may be offered
  // after an @ in the reasoning: naming somebody who cannot read it calls them
  // to something they will be refused.
  undisclosed?: boolean;
  // Opened inside the findings list, where the keys are live and there is a
  // next row to go to.
  onDone: (recorded: Recorded) => void;
  // An approved decision this extends, where the backend offers one.
  extending?: { decisionId: number; decisionOccurrenceId: number } | null;
  prefill?: {
    outcome?: string;
    justification?: string;
    reasoning?: string;
    // The length of the deferral it prepares, counted from whenever somebody
    // submits it. A saved rule means "put this off for a quarter" rather than
    // "until 3 March", so a date would be wrong the week after it was saved
    // and the days are turned into one here.
    deferDays?: number;
    // The VEX statement this was started from, cited so that a later revision
    // to it raises an alert. Never what the decision rests on.
    fromStatement?: number;
  } | null;
}) {
  // Read once, as the form is built. Every prefill is a fresh start rather than
  // a value merged into what is on screen — "start from this" means this and
  // not what somebody had half written — so the screen that offers one mounts
  // the form again, and the fields below seed themselves from it.
  const after = useAfterDecision();
  const draftKey = draftKeyFor(at);
  // The draft chosen here and not sent, read once as the form is built.
  //
  // A prefill wins over it, because a prefill is somebody pressing "start
  // from this" and a draft is what they left behind — an explicit choice beats
  // an interrupted one. Read once, like the prefill beside it: a value that
  // changed under somebody mid-decision is not the one they were answering.
  const [kept] = useState(() => (prefill ? {} : restoreAnswer(draftKey)));
  // Nothing chosen until somebody chooses. A form opening on "not applicable"
  // with a justification already selected puts every finding one click from a
  // dismissal — the outcome that hides risk and needs a second person,
  // offered as the default for the ordinary case.
  const [outcome, setOutcome] = useState(prefill?.outcome ?? kept.outcome ?? "");
  const [fixedVersion, setFixedVersion] = useState(kept.fixedVersion ?? "");
  // Likewise unchosen. A justification is a statement about our build that a
  // reader is entitled to take literally, so the first one in the list is not
  // an answer — it is whichever happened to be written first.
  const [justification, setJustification] = useState<Justification | "">(
    (prefill?.justification as Justification | undefined) ??
      (kept.justification as Justification | undefined) ??
      "",
  );
  const [mitigation, setMitigation] = useState(kept.mitigation ?? "");
  // Whom a published statement made from this holds for, where somebody says.
  // Unchosen lets the reason decide, which is the ordinary case.
  const [scope, setScope] = useState<Scope | "">((kept.scope as Scope | undefined) ?? "");
  // Counted from now rather than from when the rule was saved, which is the
  // whole reason a prepared deferral is kept as a number of days. A prepared
  // deferral opens the form with its date as well as its outcome, since an
  // outcome with no date cannot be submitted.
  const [until, setUntil] = useState(() => {
    if (!prefill?.deferDays) return kept.until ?? "";
    const day = new Date();
    day.setUTCDate(day.getUTCDate() + prefill.deferDays);
    return day.toISOString().slice(0, 10);
  });
  const [lands, setLands] = useState(kept.lands ?? "");
  // The deployment's deferral threshold, so the form can say which side of it
  // a date falls on while it is being chosen.
  const days = useWho().data?.deferral_days ?? null;
  // Read once when the form opens: it is a shortcut offered, and one that
  // changed under somebody mid-decision would be a different shortcut from
  // the one they read.
  const [same] = useState(lastUsed);
  const [reasoning, setReasoning] = useState(prefill?.reasoning ?? "");
  const [excluded, setExcluded] = useState<Set<string>>(() => new Set());
  const [reviewing, setReviewing] = useState(false);

  // Written as it is chosen, beside the prose the editor is already keeping.
  // A draft that keeps three paragraphs and loses what they argued for is one
  // somebody has to read to find out what they meant.
  //
  // A prefill is kept by neither half until something in the form changes,
  // and then by both: it is gone on a reload, the editor keeps only typed
  // prose, and an answer restored without its reasoning reads as a decision.
  const filled = JSON.stringify({
    outcome,
    justification,
    until,
    fixedVersion,
    mitigation,
    lands,
    scope,
    reasoning,
  });
  const started = useRef(prefill ? filled : null);
  useEffect(() => {
    if (started.current !== null) {
      if (started.current === filled) return;
      started.current = null;
      keep(draftKey, reasoning);
    }
    keepAnswer(draftKey, { outcome, justification, until, fixedVersion, mitigation, lands, scope });
  }, [
    draftKey,
    filled,
    outcome,
    justification,
    until,
    fixedVersion,
    mitigation,
    lands,
    scope,
    reasoning,
  ]);

  const open = useMemo(
    () => occurrences.filter((p) => p.decision_occurrence == null),
    [occurrences],
  );
  const answered = occurrences.length - open.length;
  const covering = open.filter((p) => !excluded.has(p.occurrence ?? ""));
  // What the most put-off occurrence this covers was put off for before. The server
  // measures each occurrence's deferral with its own, and one occurrence over the
  // threshold sends the decision to a second person.
  const soFar = Math.max(0, ...covering.map((p) => p.deferred_days ?? 0));
  const classes = useOutcomes();
  const needsJustification = classes.needsJustification(outcome);
  // A correction carries past every version bump, so the reasons it may state
  // are the two that say something is not there. The other three are about how
  // code is reached or what stops it, which a bump changes — and one chosen
  // under another outcome is clamped rather than carried into a refusal.
  const reasons = reasonsFor(outcome);
  const reason = reasonOffered(outcome, justification) as Justification | "";
  const needsDate = outcome === "deferred";
  // A deferral says nothing a reader could take, so it states nobody it holds
  // for, and the server refuses one that does.
  const offerScope = outcome !== "" && outcome !== "deferred";
  // A decision that the fix is already here is a fact somebody can check against
  // whoever packages the component, and it is required for that reason. The
  // server refuses it empty; asking here means the person finds out while they
  // are still looking at the tracker.
  const needsFixedVersion = outcome === "already-fixed";
  // A promise with no date is what leaving the finding alone already says, so
  // the date is what makes it a decision at all.
  const needsLanding = outcome === "patch-needed";
  // Ctrl or ⌘ with Enter, from inside the form. Only when it is ready, so the
  // shortcut cannot submit something the button would refuse. Not from outside
  // it: a comment box on the same screen takes the same keys for its own.
  //
  // Through refs rather than by re-binding on every keystroke: the listener is
  // one, and what it reads is whatever the form says at the moment it fires.
  const readyRef = useRef(false);
  const startRef = useRef(() => {});
  const rootRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    function pressed(event: KeyboardEvent) {
      if (event.key !== "Enter" || !(event.ctrlKey || event.metaKey)) return;
      if (!(event.target instanceof Node) || !rootRef.current?.contains(event.target)) return;
      if (!readyRef.current) return;
      event.preventDefault();
      startRef.current();
    }
    document.addEventListener("keydown", pressed);
    return () => document.removeEventListener("keydown", pressed);
  }, []);

  const needsMitigation = mustMitigate(outcome, reason);
  const offerMitigation = mayMitigate(outcome, reason);

  // A decision's reach beyond this build, answered whole by the
  // server rather than sampled here.
  //
  // Asked per occurrence and sampled — a kernel flaw sits at sixty occurrences, and
  // that is sixty requests from one screen — the answer is not only shown:
  // the builds at differing versions become the ones offered to include, and
  // what is offered is what gets written. A build reachable only from an occurrence
  // past the sample is then never offered and the decision silently does not
  // travel there, which is a cost control on the interface turned into a rule
  // about what a decision covers.
  const reach = useQuery({
    queryKey: [
      "reach",
      at.product,
      at.branch_or_tag,
      at.variant,
      at.vulnerability,
      at.component,
      at.version ?? "",
      at.ecosystem ?? "",
      at.namespace ?? "",
    ],
    queryFn: async () =>
      unwrap(
        await api.GET(
          "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/findings/{issue}/components/{component}/reach",
          {
            params: whereOf(at),
          },
        ),
      ),
    staleTime: 60_000,
  });

  // One spelling for both halves of the map, because a build differing is taken
  // off the automatic half by the same string.
  const shown = (m: {
    branch_or_tag?: string;
    branch_or_tag_name?: string;
    variant?: string;
    variant_name?: string;
  }) => `${m.branch_or_tag_name || m.branch_or_tag} · ${m.variant_name || m.variant}`;
  const { matching, offered } = useMemo(() => {
    const auto = new Map<string, true>();
    const diff = new Map<string, Other>();
    const differing = new Set<string>();
    {
      // silent-read: handed whole to Covering, which draws its failure.
      for (const m of reach.data?.automatic ?? []) auto.set(shown(m), true);
      // silent-read: handed whole to Covering, which draws its failure.
      for (const m of reach.data?.differing ?? []) {
        // Its occurrence, said as an aside. The subject of the question is the
        // version — a build at matching versions never reaches this list — so
        // "this build" is the honest label for another version sitting beside
        // the one in hand, rather than the build's own name repeated back.
        const build = m.here ? "this build" : shown(m);
        // One question per version, not one per build: a build carrying the
        // component at four versions is four decisions about different code, and
        // each is posted with its own version.
        const key = `${build} @ ${m.version ?? ""}`;
        const had = diff.get(key);
        differing.add(build);
        diff.set(key, {
          key,
          build,
          branch_or_tag: m.branch_or_tag ?? "",
          variant: m.variant ?? "",
          version: m.version ?? "",
          occurrences: (had?.occurrences ?? 0) + (m.occurrences ?? 0),
        });
      }
    }
    for (const build of differing) auto.delete(build);
    return {
      matching: [...auto.keys()].sort(),
      offered: [...diff.values()].sort((a, b) => a.key.localeCompare(b.key)),
    };
  }, [reach.data]);

  // The answers still missing, which are both what the form says and what
  // stops it being submitted. Two lists of the same conditions is how one of
  // them comes to hold a question the other does not.
  const waiting = waitingFor({
    outcome,
    needsJustification,
    justification: reason,
    needsMitigation,
    mitigation,
    needsFixedVersion,
    fixedVersion,
    needsLanding,
    lands,
    needsDate,
    until,
    reasoning,
    covering: covering.length,
  });
  const ready = waiting === null;

  function body() {
    const named = namedOccurrences(open, excluded);
    return {
      outcome: outcome as OneAtATime,
      // Narrowed rather than asserted: submit is disabled until one is
      // chosen, so the empty case cannot reach here.
      ...(needsJustification && reason !== "" ? { justification: reason } : {}),
      ...(offerMitigation && mitigation.trim() !== "" ? { mitigation } : {}),
      ...(offerScope && scope !== "" ? { scope } : {}),
      ...(needsDate ? { deferred_until: until } : {}),
      ...(needsFixedVersion ? { fixed_version: fixedVersion.trim() } : {}),
      ...(needsLanding ? { committed_to: lands } : {}),
      reasoning,
      ...(named ? { occurrences: named } : {}),
      ...(extending ? { extends: extending.decisionId } : {}),
      ...(prefill?.fromStatement ? { from_statement: prefill.fromStatement } : {}),
    };
  }

  const submit = useMutation({
    mutationFn: async (applied: Other[]): Promise<Recorded> => {
      // One request and one transaction, however many builds it reaches. Sent
      // a build at a time, a refusal part-way would leave the decision
      // recorded in some releases and not others, an act nobody performed.
      const here = unwrap(
        await api.POST(
          "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/findings/{issue}/components/{component}/decision",
          {
            params: whereOf(at),
            body: {
              ...body(),
              // The version the reach named, because the other build may ship
              // this component at several and a name alone is a refusal there.
              ...(applied.length > 0
                ? {
                    also: applied.map((other) => ({
                      branch_or_tag: other.branch_or_tag,
                      variant: other.variant,
                      ...(other.version ? { version: other.version } : {}),
                    })),
                  }
                : {}),
            },
          },
        ),
      );
      return {
        decisionId: here.decision_id,
        recorded: here.recorded,
        covered: here.covered,
        left: here.left,
        needsApproval: here.needs_approval,
        applied: applied.map((other) =>
          other.version ? `${other.build} at ${other.version}` : other.build,
        ),
        matching: matching.length,
        outcome,
      };
    },
    onSuccess: (recorded) => {
      // The choice, kept for the next one — offered there and never applied.
      rememberUsed({ outcome, justification: reason });
      forget(draftKey);
      setReviewing(false);
      after();
      onDone(recorded);
    },
  });

  // The button's own test, pending submit included, so a second press of the
  // shortcut cannot post the decision twice.
  readyRef.current = ready && !submit.isPending && !reviewing;
  startRef.current = start;

  function start() {
    // With the reach known and empty the sheet asks nothing, so the
    // decision goes straight through. What it would have said is still said
    // afterwards: the confirmation names the builds reached by lookup and the
    // occurrences written.
    if (nothingToReview(reach, offered)) {
      submit.mutate([]);
      return;
    }
    setReviewing(true);
  }

  if (open.length === 0) {
    return (
      <div className="card">
        <div>
          <h3 style={{ margin: "0 0 6px" }}>Decision</h3>
          <p className="reading">
            Every occurrence has been decided. Revise from the decision itself.
          </p>
        </div>
      </div>
    );
  }

  const form = (
    <div>
      {answered > 0 && (
        <p className="hint" style={{ margin: "-4px 0 12px" }}>
          {answered} of {occurrences.length} occurrences already decided. This covers what is left.
        </p>
      )}
      {extending && (
        <div className="alert info" style={{ marginBottom: 12 }}>
          <strong>Extends decision #{extending.decisionId}</strong>
          <span>The same argument, already read. Still needs a second person.</span>
        </div>
      )}

      <div className="field">
        <label>Outcome</label>
        <div className="outcomes">
          {OFFERED.map((each) => (
            <button
              key={each}
              type="button"
              className="outcome"
              aria-pressed={outcome === each}
              onClick={() => setOutcome(each)}
            >
              {labeled(each)}
            </button>
          ))}
        </div>
        {/* The pair last recorded in this session, offered as a click rather
            than filled in. Somebody deciding a hundred findings answers the
            same way for runs of them, and retyping the pair is the cost; but
            a decision prefilled with the last one made is a record that can
            say what nobody meant, and this is the form where that matters. */}
        {same && same.outcome !== outcome && (
          <p className="hint" style={{ marginTop: 6 }}>
            <button
              type="button"
              className="linkish"
              onClick={() => {
                setOutcome(same.outcome);
                setJustification((same.justification || "") as Justification | "");
              }}
            >
              Same as last time
            </button>{" "}
            — {labeled(same.outcome)}
            {same.justification ? ` · ${same.justification.replaceAll("_", " ")}` : ""}
          </p>
        )}
      </div>

      {needsJustification && (
        <div className="field">
          <label htmlFor={`${draftKey}-just`}>Justification</label>
          <select
            id={`${draftKey}-just`}
            value={reason}
            onChange={(event) => setJustification(event.target.value as Justification)}
          >
            {/* An unchosen state, so the first justification in the list is
                not offered as an answer. Each is a statement about our build that
                a reader takes literally, and which one was written first says
                nothing about which is true here. */}
            <option value="">Say which…</option>
            {/* The label and what it says, because the choice made here is
                what ships to a customer as our statement about their exposure.
                The token itself is on the title, for whoever is checking what
                will be exported. */}
            {reasons.map((each) => (
              <option key={each.value} value={each.value} title={each.value}>
                {each.label} — {each.means}
              </option>
            ))}
          </select>
        </div>
      )}

      {offerMitigation && (
        <div className="field">
          <label htmlFor={`${draftKey}-mit`}>
            {needsMitigation ? "The mitigation" : "Advice for customers"}
          </label>
          <input
            id={`${draftKey}-mit`}
            type="text"
            value={mitigation}
            placeholder={
              needsMitigation
                ? "the firewall rule, the setting, the service that is not exposed"
                : "use SSH, or reach it from the management VLAN only"
            }
            onChange={(event) => setMitigation(event.target.value)}
          />
          <span className="hint">
            {needsMitigation
              ? "Won't lapse if the mitigation is removed. Say what to check."
              : "Optional. If given, customers are told what they can do about it."}
          </span>
        </div>
      )}

      {offerScope && (
        <div className="field">
          <label htmlFor={`${draftKey}-scope`}>Published as holding for</label>
          <select
            id={`${draftKey}-scope`}
            value={scope}
            title="Code or a component that isn't there, or a wrong match, holds for anyone shipping it. Anything else holds for this build."
            onChange={(event) => setScope(event.target.value as Scope | "")}
          >
            <option value="">What the reason says</option>
            <option value="portable">Anyone shipping this version</option>
            <option value="build">This build only</option>
          </select>
        </div>
      )}

      {needsFixedVersion && (
        <div className="field">
          <label htmlFor={`${draftKey}-fixed`}>Fixed in</label>
          <input
            id={`${draftKey}-fixed`}
            type="text"
            value={fixedVersion}
            placeholder="the package version the fix arrived in, as the packager writes it"
            onChange={(event) => setFixedVersion(event.target.value)}
          />
          <span className="hint">
            For backports. Recorded, not compared against the shipped version.
          </span>
        </div>
      )}

      {needsLanding && (
        <div className="field">
          <label htmlFor={`${draftKey}-lands`}>Lands on</label>
          <input
            id={`${draftKey}-lands`}
            type="date"
            value={lands}
            style={{ width: 180 }}
            onChange={(event) => setLands(event.target.value)}
          />
          <span className="hint">
            When the patch lands. On or before the earliest deadline this covers, nobody else is
            needed.
          </span>
        </div>
      )}

      {needsDate && (
        <div className="field">
          <label htmlFor={`${draftKey}-until`}>Until</label>
          <input
            id={`${draftKey}-until`}
            type="date"
            value={until}
            style={{ width: 180 }}
            onChange={(event) => setUntil(event.target.value)}
          />
          {/* The threshold as a number, before the date is written rather
              than after it is submitted. Which side of it a date falls on
              changes what somebody is about to do, and reading it off the
              response is reading it too late. */}
          <span className="hint">
            {days !== null && until === "" && soFar === 0
              ? `Up to ${days} days needs nobody; longer waits for a second person.`
              : forecast("deferred", classes, days, until, soFar)}
          </span>
        </div>
      )}

      <div className="field" style={{ margin: 0 }}>
        <label>Reasoning</label>
        <Editor
          value={reasoning}
          onChange={setReasoning}
          draftKey={draftKey}
          label="Reasoning"
          mentions={mentioning(at.product, undisclosed)}
          attachTo={{ product: at.product, vulnerability: at.vulnerability }}
          placeholder="The reasoning this decision holds on, and what to re-check later."
        />
      </div>

      {submit.error != null && <Failed error={submit.error} what="That could not be recorded." />}

      <div className="actions" style={{ marginTop: 12 }}>
        <button type="button" className="btn" disabled={!ready || submit.isPending} onClick={start}>
          Submit decision
        </button>
        {/* What it is waiting for, beside the control that is waiting. A
            disabled button says that something is missing and never which,
            and the shortcut below it does nothing at all until the same
            question is answered. */}
        {waiting ? (
          <span className="hint" role="status">
            {waiting}
          </span>
        ) : (
          <span className="hint">
            {/* Advertised rather than left to be discovered. Somebody doing a
                hundred of these a day is the person it is for, and a shortcut
                nobody knows about is a shortcut nobody has. */}
            or press <kbd>Ctrl</kbd>+<kbd>Enter</kbd>
          </span>
        )}
      </div>
    </div>
  );

  const plan: Plan = {
    build: `${at.product} · ${at.branch_or_tag} · ${at.variant}`,
    covered: covering.length,
    total: open.length,
    consumers: consumersOf(covering),
    consumersTotal: consumersOf(open),
    matching,
    offered,
    reasoning,
    versionHere: at.version,
  };

  const aside = (
    <aside style={{ alignSelf: "start", display: "flex", flexDirection: "column", gap: 10 }}>
      <Covering
        occurrences={open}
        excluded={excluded}
        onChange={setExcluded}
        matching={matching.length}
        differing={offered.length}
        reach={reach}
      />
      <div className="tier auto" style={{ margin: 0 }}>
        <p className="said">{forecast(outcome, classes, days, until, soFar)}</p>
      </div>
    </aside>
  );

  return (
    <>
      {
        <div className="card">
          <h3>Triage</h3>
          {assigning}
          {/* The pane is named for both questions, so the box somebody types
              a decision into carries its own name. */}
          <h4 className="deciding-head">Decision</h4>
          <div className="writing" ref={rootRef}>
            {form}
            {aside}
          </div>
        </div>
      }
      <Review
        open={reviewing}
        plan={plan}
        busy={submit.isPending}
        error={submit.error}
        onCancel={() => setReviewing(false)}
        onConfirm={(applied) => submit.mutate(applied)}
      />
    </>
  );
}
