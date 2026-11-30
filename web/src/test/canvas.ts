// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { beforeEach, vi } from "vitest";

// Answers that there is no canvas, in every test, since a screen drawing a
// chart draws it with ECharts.
//
// jsdom has none and reports the lookup as unimplemented, which fails the
// test. The library measures text on a canvas where it finds one and
// otherwise estimates the width itself, as it does on a server.
beforeEach(() => {
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
});
