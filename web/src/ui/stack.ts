// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { BANDS, BAND_WORDS, COLORS } from "./severities";

// One part of a stacked chart: the key each row counts it under, the words
// the legend and hover name it by, and the token it is drawn in.
export type StackPart = { key: string; label: string; color: string };

// The severity bands as parts, in the ladder's order and tokens.
export const SEVERITY_PARTS: StackPart[] = BANDS.map((band) => ({
  key: band,
  label: BAND_WORDS[band],
  color: COLORS[band],
}));
