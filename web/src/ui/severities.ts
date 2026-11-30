// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// The severity ladder, in one place. A copy of an ordering is a chance for a
// word added to one to be missing from another, which reads as a rating that
// sorts one way and filters another.

// BANDS is the four rated words, worst first: the order a report reads in and
// the order somebody looks for.
export const BANDS = ["critical", "high", "medium", "low"] as const;

// ROLLED is what a count over a set of findings comes back as: the four, plus
// the one word everything nobody rated folds into. The server rolls a
// subtree's or a component's issues up through the list that says which words
// are real, so "unrated" is a band on the wire and has to be one here — a
// screen drawing only the four shows a split that does not sum to the count
// printed beside it, which is the one thing a split must do.
export const ROLLED = [...BANDS, "unrated"] as const;

// FLOORS is the same four least-first, which is how a threshold is offered —
// a floor is picked by asking "at least this bad", and a list running downward
// asks it backwards.
export const FLOORS: readonly Band[] = [...BANDS].reverse();

// BELOW_LOW is the two words a scanner reports that rank beneath every band
// and are still a rating: somebody looked and said it is not worth much. The
// server puts both in the low band — `rating.Fold` says so, and the query and
// the score read through it — so this says the same rather than a second
// thing.
export const BELOW_LOW = ["negligible", "none"] as const;

// RECORDABLE is every word somebody may type when they record a flaw by hand.
// Wider than the bands by the two a scanner reports and nobody ranks: those
// are answers, and they rank below every band, so they survive no floor at
// all.
export const RECORDABLE = [...BANDS, ...BELOW_LOW] as const;

// MINIMUM_SEVERITIES is what a minimum severity may be set to: the four, least
// first, with "everything" in front for the deployment that keeps all of it.
// The word is not a severity — it is the absence of a minimum — which is why it
// lives here rather than in the ladder above.
export const MINIMUM_SEVERITIES = ["everything", ...FLOORS] as const;

type Band = (typeof BANDS)[number];

// COLORS is the token each band is drawn in.
//
// Written out rather than composed from the word. A name built at run time is
// one no check can follow — the token gate reads `var(--name)` literally, and
// `var(--sev-${band})` is a reference it cannot put to the set of definitions,
// so a renamed token would be dropped by CSS in silence.
//
// Keyed on Band, so a rung added above with no color here does not compile.
// That is a stronger guarantee than the gate: it is the compiler rather than a
// script somebody has to run.
export const COLORS: Record<Band, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
};

// The name each band is written by in a chart's legend and hover readout.
export const BAND_WORDS: Record<Band, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

// isBand reports whether a word is one of the four, which is what decides
// whether it gets a color of its own.
export function isBand(word: string): word is Band {
  return (BANDS as readonly string[]).includes(word);
}

// bandOf is the band a rating is drawn in: one of the four, or "unrated".
//
// One answer for the badge, the card and the tree strip, so a finding whose
// vulnerability carries no severity is unrated on all three. The chart folds
// it into medium, the way the server ranks it.
//
// Rated negligible is not unrated: the server ranks both of the words below
// low inside the low band, and "unrated" would tell a reader nobody had looked
// at a finding somebody looked at and dismissed.
export function bandOf(word: string | null | undefined): string {
  if (isBand(word ?? "")) return word as string;
  if ((BELOW_LOW as readonly string[]).includes(word ?? "")) return "low";
  return "unrated";
}

// ratedAs is the word a row says, which is what was rated rather than the band
// it falls in. They differ for exactly the two words below low: those draw in
// the low band, because that is where everything that sorts and filters puts
// them, and they say what somebody actually said.
export function ratedAs(word: string | null | undefined): string {
  const said = word ?? "";
  if (isBand(said) || (BELOW_LOW as readonly string[]).includes(said)) return said;
  return "unrated";
}

// The four bands, folded the way the server folds them.
//
// The server ranks, filters and clocks on four bands and reports the trend in
// the six words a feed uses. Folded here the way the server folds, because a
// rating with no word is treated as a medium rather than dismissed as a low,
// and the screen has no business disagreeing with what the deadline is set
// from: counted as low, one real deployment read 1,415 low on the front page
// where the list agreed on 38.
//
// Seeded from the ladder, so every band the chart draws a series for is a key
// of every row, and a split always sums to its count. The words are the
// ladder's own: a band stays, the words beneath low are low, and every other
// word is medium.
export function folded(by: Record<string, number>): Record<string, number> {
  const out: Record<string, number> = Object.fromEntries(BANDS.map((band) => [band, 0]));
  for (const [word, count] of Object.entries(by)) {
    const band = rungs.has(word) ? word : beneath.has(word) ? "low" : "medium";
    out[band] = (out[band] ?? 0) + count;
  }
  return out;
}

const rungs = new Set<string>(BANDS);
const beneath = new Set<string>(BELOW_LOW);
