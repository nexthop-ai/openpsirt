// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { ABSENT, type LabelAbsence } from "./labels";

// Where a vendor or a license would be. One the SBOM leaves out and one not
// read yet are different answers, so each says which it is.
export function LabelAbsent({
  why = "not-stated",
  stated,
}: {
  why?: LabelAbsence;
  stated?: string;
}) {
  const { called, title } = ABSENT[why];
  return (
    <span className="hint absent" title={why === "not-stated" && stated ? stated : title}>
      {called}
    </span>
  );
}
