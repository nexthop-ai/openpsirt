// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { codeReleasesChart } from "../../ui/chart/builtins";
import { Charted, DefinedChart, useAnswers } from "../../ui/chart/Chart";
import { OpenInBuilder } from "../../ui/OpenInBuilder";
import { whereOf } from "../../ui/trendSteps";
import { Empty } from "../../ui/Empty";
import { Failed } from "../../ui/Failed";
import { Loading } from "../../ui/Loading";
import { Sheet } from "./Sheet";
import { Gate, useFigureAsked } from "./securityTesting";
import { Downloads } from "../../ui/Downloads";
import { textFile } from "../../api/chartQuery";

// Whether a release shipped fewer code findings than the one before: what is
// not fixed on each tagged release now, release over release. A release is a
// frozen point, so these are bars in the order they went out, never a line.
export function CodeFindingsByRelease() {
  // Every tag is read, so the heading names no branch.
  const { product, asked, code, reads, of } = useFigureAsked({ branchless: true });
  const narrowed = {
    variant: asked.variant,
    series: asked.series,
    method: asked.method,
    component: asked.component,
    component_version: asked.component_version,
  };
  const where = whereOf({ product, ...narrowed });
  const bars = codeReleasesChart(where, false);
  const table = codeReleasesChart(where, true);
  const released = useAnswers(bars, !!product && reads);
  const releases = released.answers?.[0]?.rows ?? [];
  return (
    <Sheet
      settled={!product || !reads || !!released.answers}
      name="Code findings by release"
      answers="whether a release shipped fewer code findings than the one before."
      of={of}
      asked="release over release"
    >
      <div className="controls">
        {product && reads && (
          <span style={{ marginLeft: "auto" }} className="noprint">
            <Downloads
              href={(format: "csv" | "json") => textFile(table.layers[0]?.q ?? "", format)}
            />
          </span>
        )}
      </div>
      <Gate product={product} code={code}>
        {released.isPending ? (
          <Loading />
        ) : released.error ? (
          <Failed error={released.error} what="The code findings by release could not be read." />
        ) : releases.length === 0 ? (
          <section className="panel">
            <Empty
              title="No release analyzed."
              detail="No analyzer run was applied to a tag here."
            />
          </section>
        ) : (
          <>
            <section className="panel">
              <header>
                <h3>Not fixed in each release</h3>
                <span style={{ marginLeft: "auto" }}>
                  <OpenInBuilder definition={bars} />
                </span>
              </header>
              <DefinedChart definition={bars} answers={released.answers ?? []} />
              <p className="hint">Counted now, once per code finding. Only a fix takes one off.</p>
            </section>
            <section className="panel">
              <header>
                <h3>Release by release</h3>
                <span style={{ marginLeft: "auto" }}>
                  <OpenInBuilder definition={table} />
                </span>
              </header>
              <Charted
                definition={table}
                what="The code findings by release could not be read."
                table="Release by release"
              />
            </section>
          </>
        )}
      </Gate>
    </Sheet>
  );
}
