// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { Body } from "../api/client";

// Why a component shows no vendor, no license or no SPDX license, as the server
// says it.
export type LabelAbsence = NonNullable<Body<"FoldPackageBody">["spdx_license_absent"]>;

export const ABSENT: Record<LabelAbsence, { called: string; title: string }> = {
  "not-stated": { called: "not stated", title: "This build's SBOM does not say" },
  "not-recorded": {
    called: "not recorded",
    title: "Known once a newer SBOM for this build is read",
  },
  "no-spdx-name": {
    called: "no SPDX name",
    title: "The SPDX License List has no one license for what the SBOM says",
  },
};

// The names in a license the SPDX License List does not know.
export const unlistedSaid = (unlisted: readonly string[]) =>
  `Not on the SPDX License List: ${unlisted.join(", ")}`;
