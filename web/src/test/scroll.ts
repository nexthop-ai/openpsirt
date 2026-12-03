// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { beforeEach, vi } from "vitest";

// Scrolls the window nowhere, in every test, since paging a list brings the
// window to the list's top.
//
// jsdom draws no layout and reports the call as unimplemented, which fails
// the test. A test asking where the window went spies on it again.
beforeEach(() => {
  vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
});
