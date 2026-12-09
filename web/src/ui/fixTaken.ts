// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// The fix a finding names, as a person reads it: the version, after the
// operating system package it is a version of where the fix to take is a newer
// version of the package that installed the component.
export function fixTaken(fixedIn?: string, fixedPackage?: string): string {
  if (!fixedIn) return "";
  return fixedPackage ? `${fixedPackage} ${fixedIn}` : fixedIn;
}
