// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// What a package identifier's type is called on screen, where the word it
// spells is not the one somebody looks for: Rust is cargo and Python is pypi,
// and somebody looking for one of those searches for the language. A type this
// does not name is called by its own word, and no type is called nothing.
//
// The one place a type is named: the findings list, the by-package view, the
// component heading and the package type filter all read it.
// eslint-disable-next-line no-restricted-syntax -- A package type is whatever a package identifier spells.
const CALLED: Record<string, string> = {
  pypi: "Python",
  golang: "Go",
  cargo: "Rust",
  npm: "npm",
  deb: "Debian",
  rpm: "RPM",
  apk: "Alpine",
  maven: "Java",
  gem: "Ruby",
  nuget: ".NET",
};

export function ecosystemCalled(type: string | null | undefined): string {
  if (!type) return "";
  return Object.hasOwn(CALLED, type) ? (CALLED[type] ?? type) : type;
}
