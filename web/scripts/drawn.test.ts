// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
// @ts-expect-error - a gate script, which is plain ESM with no types of its own
import { webSources } from "./exported.mjs";

// The files that make up the one renderer: the ECharts mount, the option
// types, and the component drawing a definition's answers through them.
const RENDERER = new Set(["src/ui/EChart.tsx", "src/ui/chartbase.ts", "src/ui/chart/Chart.tsx"]);

// Every source file outside the renderer that mounts a chart itself, by
// importing the ECharts mount or ECharts, and how many files were read.
function drawnOutside(sources: Record<string, string>): { found: string[]; examined: number } {
  const files = Object.entries(sources).filter(
    ([file]) =>
      file.startsWith("src/") && !file.startsWith("src/test/") && !/\.test\.tsx?$/.test(file),
  );
  const found = files
    .filter(([file]) => !RENDERER.has(file))
    .filter(([, text]) => /from "(?:[./]*|[./]*ui\/)EChart"|from "echarts(?:\/[\w-]+)?"/.test(text))
    .map(([file]) => file);
  return { found, examined: files.length };
}

describe("a chart on a screen", () => {
  it("is drawn from a definition through the one renderer", () => {
    const { found, examined } = drawnOutside(webSources() as Record<string, string>);
    if (examined === 0) throw new Error("no sources were read, so this checked nothing");
    expect(found).toEqual([]);
  });

  it("is reported where a screen mounts a chart of its own", () => {
    const { found } = drawnOutside({
      "src/screens/Own.tsx": 'import { EChart } from "../ui/EChart";\n',
      "src/screens/Raw.tsx": 'import { init } from "echarts/core";\n',
      "src/screens/Defined.tsx": 'import { Charted } from "../ui/chart/Chart";\n',
      "src/ui/chart/Chart.tsx": 'import { EChart } from "../EChart";\n',
    });
    expect(found).toEqual(["src/screens/Own.tsx", "src/screens/Raw.tsx"]);
  });
});
