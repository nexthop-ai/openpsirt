// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// A list that pages without being brought to its top. The pager sits under the
// rows, so a page moved any other way opens at its foot. A pager's move is
// made only by `usePage` or `usePaging`; this reports what would get round
// that: a move built where the pager is drawn, a state setter handed over
// as one, a file drawing a pager with no move of either kind, and Previous or
// Next drawn outside the two pagers.

import path from "node:path";
import ts from "typescript";
import { SRC, interfaceSources, isMain, parse } from "./parsed.mjs";

// The two pagers, as paths under the source directory: the only places a
// Previous or Next button belongs.
const PAGERS = new Set([path.join("ui", "Paged.tsx"), path.join("screens", "FindingsViews.tsx")]);

// A file holding a move: one of the hooks that make one, or the type a prop
// carrying one is declared with.
const HOLDS_A_MOVE = /\b(usePage|usePaging|usePageMove)\(|\bPageMove\b/;

const tagOf = (node) => node.tagName.getText();

// Every pager in one file that pages without the scroll, as "file:line: why",
// and how many paging pagers and buttons it examined.
export function unscrolledPagers(file, text, source = parse(text, file)) {
  const found = [];
  let examined = 0;
  const at = (node) =>
    `${file}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}`;
  const holds = HOLDS_A_MOVE.test(text);
  const pager = PAGERS.has(path.relative(SRC, file)) || PAGERS.has(file);

  const visit = (node) => {
    if (ts.isJsxSelfClosingElement(node) || ts.isJsxOpeningElement(node)) {
      const tag = tagOf(node);
      if (tag === "Paged" || tag === "Pager") {
        const onGo = node.attributes.properties.find(
          (each) => ts.isJsxAttribute(each) && each.name.getText() === "onGo",
        );
        if (onGo) {
          examined++;
          const value =
            onGo.initializer && ts.isJsxExpression(onGo.initializer)
              ? onGo.initializer.expression
              : undefined;
          const name = value && (ts.isPropertyAccessExpression(value) ? value.name : value);
          if (!value) found.push(`${at(node)}: a pager with an empty move`);
          else if (ts.isArrowFunction(value) || ts.isFunctionExpression(value))
            found.push(`${at(node)}: a move built where the pager is drawn`);
          else if (name && ts.isIdentifier(name) && /^set[A-Z]/.test(name.text))
            found.push(`${at(node)}: a state setter handed to a pager`);
          else if (!holds) found.push(`${at(node)}: a pager in a file holding no page move`);
        }
      }
    }
    if (ts.isJsxElement(node) && tagOf(node.openingElement) === "button") {
      const said = node.children
        .map((child) => (ts.isJsxText(child) ? child.text : ""))
        .join("")
        .trim();
      if (said === "Next" || said === "Previous") {
        examined++;
        if (!pager) found.push(`${at(node)}: ${said} drawn outside the pagers`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return { examined, found };
}

// Every pager under src that pages without the scroll, and how many files and
// pagers were examined.
export function sweep() {
  const sources = interfaceSources();
  let examined = 0;
  const found = [];
  for (const { file, text, source } of sources) {
    const one = unscrolledPagers(file, text, source);
    examined += one.examined;
    found.push(...one.found);
  }
  return { files: sources.length, examined, found };
}

if (isMain(import.meta)) {
  const { files, examined, found } = sweep();
  if (files === 0 || examined === 0) {
    console.error("page-top: no pagers were found in the source, so this checked nothing");
    process.exit(1);
  }
  for (const each of found) console.error(each);
  if (found.length > 0) {
    console.error(`page-top: ${found.length} pager(s) page without bringing the list to its top`);
    process.exit(1);
  }
  console.log(`page-top: ${examined} pagers in ${files} files, each bringing its list to its top`);
}
