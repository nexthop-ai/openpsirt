// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { beforeEach, vi } from "vitest";

// Answers that there is no canvas, for a test drawing a chart with ECharts.
//
// jsdom has none and reports the lookup as unimplemented, which fails the
// test. The library measures text on a canvas where it finds one and
// otherwise estimates the width itself, as it does on a server. Installs its
// own beforeEach, so a test file or a describe block calls it once.
export function withoutCanvas() {
  beforeEach(() => {
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
  });
}
