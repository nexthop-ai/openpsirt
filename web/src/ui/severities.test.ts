// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { BANDS, BELOW_LOW, ROLLED, bandOf, folded, isBand, ratedAs } from "./severities";

// One nothing, drawn one way. A finding whose vulnerability carries no
// severity is drawn as unrated by the chart, the badge, the card and the tree
// strip, because four answers about the same row on the same screen are none.
describe("what an unrated finding is drawn as", () => {
  it("keeps the four that are rated", () => {
    for (const band of BANDS) expect(bandOf(band)).toBe(band);
  });

  it("gives every unrated shape the one word the split counts under", () => {
    // The server rolls what nobody rated into "unrated" on the wire, so a
    // screen drawing anything else shows a split that does not sum to the
    // count printed beside it.
    expect(bandOf(undefined)).toBe("unrated");
    expect(bandOf(null)).toBe("unrated");
    expect(bandOf("")).toBe("unrated");
    expect(bandOf("unknown")).toBe("unrated");
    expect(bandOf("whatever a producer invented")).toBe("unrated");
  });

  it("puts a rating below low in the low band, because the server does", () => {
    // Somebody looked and said it is not worth much, which is not the same
    // statement as nobody having looked. `rating.BandExpr` puts both of these
    // words in the low band and `SeverityScore` gives them a low's score, so
    // a row drawn as unrated here would disagree with everything that sorted
    // it.
    for (const word of BELOW_LOW) expect(bandOf(word)).toBe("low");
  });

  it("says what was rated, which is not always the band", () => {
    for (const band of BANDS) expect(ratedAs(band)).toBe(band);
    for (const word of BELOW_LOW) expect(ratedAs(word)).toBe(word);
    for (const nothing of ["", "unknown", undefined, null]) {
      expect(ratedAs(nothing)).toBe("unrated");
    }
  });

  it("answers with a word the roll-up has a place for", () => {
    for (const word of ["", "unknown", "negligible", ...BANDS]) {
      expect(ROLLED as readonly string[]).toContain(bandOf(word));
    }
  });

  it("is the test the class name is chosen by, not a second one", () => {
    // `isBand` is false for "unrated", so a badge asking it a second time
    // would draw the class of a low while reading "Unrated".
    expect(isBand("unrated")).toBe(false);
    expect(bandOf("unrated")).toBe("unrated");
  });
});

// The four bands, folded the way the server folds them.
//
// This is a second copy of a rule the server owns — the same CASE the severity
// filter, the minimum severity, the order and the deadline are all worked out
// from. "unknown" is a medium everywhere the server looks at it; counted here
// as a low, one real deployment read 1,415 low on the front page where the
// list agreed on 38.
//
// A second copy cannot be removed — the server does not send the folding, it
// sends the words — so what it gets instead is a test at every boundary.
describe("folding a severity the way the server folds it", () => {
  it("keeps the two bands that are their own word", () => {
    expect(folded({ critical: 3, high: 5 })).toEqual({
      critical: 3,
      high: 5,
      medium: 0,
      low: 0,
    });
  });

  it("folds the three words below the line into one", () => {
    // Three words the server treats alike, and a screen that split them would
    // show three small numbers where the list shows one.
    expect(folded({ low: 1, negligible: 2, none: 4 })).toEqual({
      critical: 0,
      high: 0,
      medium: 0,
      low: 7,
    });
  });

  it("treats a rating with no word as a medium rather than dismissing it", () => {
    // The disagreement that cost 1,377 findings their band. A rating nobody
    // has scored is a medium everywhere the server looks at it, because a
    // deadline is set from it and dismissing it as a low sets the wrong one.
    expect(folded({ medium: 1, unknown: 2, "": 3, whatever: 4 })).toEqual({
      critical: 0,
      high: 0,
      medium: 10,
      low: 0,
    });
  });

  it("names all four bands even where nothing is in them", () => {
    // A chart with a missing key draws a gap rather than a zero, and a band
    // with nothing in it is a fact worth drawing.
    expect(folded({})).toEqual({ critical: 0, high: 0, medium: 0, low: 0 });
  });

  it("names every band on the ladder, so a series drawn for a band has a value", () => {
    expect(Object.keys(folded({ critical: 1 }))).toEqual([...BANDS]);
  });
});
