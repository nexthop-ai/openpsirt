// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { ecosystemCalled } from "./ecosystems";

// A package's type beside its name, in plain words, with the type the package
// identifier spells on hover. Nothing where the identifier names no type.
export function Ecosystem({ type }: { type: string | null | undefined }) {
  const called = ecosystemCalled(type);
  if (!called) return null;
  return (
    <span className="hint" title={type ?? undefined}>
      {called}
    </span>
  );
}
