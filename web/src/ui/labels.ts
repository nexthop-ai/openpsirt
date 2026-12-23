// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Body } from "../api/client";

// Why a component shows no vendor or no license, as the server says it.
export type LabelAbsence = NonNullable<Body<"FoldPackageBody">["license_absent"]>;

export const ABSENT: Record<LabelAbsence, { called: string; title: string }> = {
  "not-stated": { called: "not stated", title: "This build's SBOM does not say" },
  "not-recorded": {
    called: "not recorded",
    title: "Known once a newer SBOM for this build is read",
  },
};
