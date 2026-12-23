// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { Fragment } from "react";

type Format = "csv" | "json" | "xlsx";

const CALLED: Record<Format, string> = { csv: "CSV", json: "JSON", xlsx: "Excel" };

const BOTH: readonly Format[] = ["csv", "json"];

// The links a report offers its rows through as a file. A link somebody
// follows rather than a request the page makes, so the browser fetches it
// with the session it already has. Inline, they sit in a sentence of prose;
// otherwise each is a quiet button in a toolbar.
//
// CSV and JSON unless the report says it offers more.
export function Downloads<F extends Format = "csv" | "json">({
  href,
  formats = BOTH as readonly F[],
  inline = false,
}: {
  href: (format: F) => string;
  formats?: readonly F[];
  inline?: boolean;
}) {
  return (
    <>
      {formats.map((format, i) => (
        <Fragment key={format}>
          {i > 0 && (inline ? " · " : " ")}
          <a className={inline ? undefined : "btn quiet"} href={href(format)}>
            {CALLED[format]}
          </a>
        </Fragment>
      ))}
    </>
  );
}
