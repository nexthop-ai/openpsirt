// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";

import { api } from "../api/client";
import { unwrap } from "../api/queries";
import { useReseed } from "../ui/reseed";
import { CorrectionForm } from "./CorrectionForm";

// A match made only under other names the vulnerability database files the
// component's product under, and the form for turning a wrong name off.
//
// Offered where one name alone matched. A correction answers what is matched
// under its name and no other, so none of several answers this finding.
export function NameMatch({
  product,
  vulnerability,
  component,
  names,
  mayTriage,
}: {
  product: string;
  vulnerability: string;
  component: string;
  names?: string[] | null;
  mayTriage: boolean;
}) {
  const [open, setOpen] = useState(false);
  useReseed(`${product}|${vulnerability}|${component}`, () => setOpen(false));
  const under = names ?? [];
  const only = under.length === 1 ? under[0] : undefined;
  if (under.length === 0) return null;
  return (
    <div className="evblock">
      <h4>Matched under another name</h4>
      <p title="The vulnerability database files one product under several names, and this issue is not under the component's own">
        {under.map((name, i) => (
          <span key={name}>
            {i > 0 && ", "}
            <span className="id">{name}</span>
          </span>
        ))}
      </p>
      {mayTriage &&
        only !== undefined &&
        (open ? (
          <CorrectionForm
            hint={`Not affected by anything matched only as ${only}.`}
            reach={`Every issue in ${component} matched only as ${only}, in this product, at every version`}
            example={`How you know ${component} is not ${only}`}
            propose={async (argued) =>
              unwrap(
                await api.POST("/v1/products/{product}/name-corrections", {
                  params: { path: { product } },
                  body: { component, name: only, ...argued },
                }),
              )
            }
            onClose={() => setOpen(false)}
          />
        ) : (
          <button
            type="button"
            className="linkish"
            title={`Not affected for every issue ${component} is matched for only as ${only}`}
            onClick={() => setOpen(true)}
          >
            Different product
          </button>
        ))}
    </div>
  );
}
