// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { LabelAbsent } from "./LabelAbsent";
import { type LabelAbsence, unlistedSaid } from "./labels";

// A license as the SPDX License List names it, saying where part of it is
// still in the SBOM's own words.
export function SpdxLicense({
  license,
  absent,
  unlisted,
}: {
  license?: string;
  absent?: LabelAbsence;
  unlisted?: string[] | null;
}) {
  if (!license) return <LabelAbsent why={absent} />;
  return (
    <>
      {license}
      {unlisted && unlisted.length > 0 && (
        <>
          {" "}
          <span className="hint absent" title={unlistedSaid(unlisted)}>
            partly SPDX
          </span>
        </>
      )}
    </>
  );
}
