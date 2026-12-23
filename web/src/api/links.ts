// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import type { paths } from "./schema";

// An address a browser fetches directly: a file to download, a document to
// open, an attachment to show. Built from the generated paths rather than
// written out, so a route the server renames or reshapes is a compile error
// here instead of a link that answers 404.

// The names a path's placeholders take, read out of the path itself.
type Placeholders<S extends string> = S extends `${string}{${infer Name}}${infer Rest}`
  ? Name | Placeholders<Rest>
  : never;

// What a link asks, as the screen holds it. A string is a query already
// encoded, without its leading `?`. A key whose value is undefined is left
// off.
type Asked = URLSearchParams | string | Record<string, string | readonly string[] | undefined>;

// The values for a path's placeholders, required exactly where it has some.
type Filled<Names extends string> = [Names] extends [never]
  ? { path?: undefined; query?: Asked }
  : { path: Record<Names, string | number>; query?: Asked };

// A route the server answers as a file.
type FileRoute = Extract<keyof paths, `${string}.{format}`>;

// The query a link carries, encoded, or the empty string.
function encoded(query: Asked | undefined): string {
  if (query === undefined) return "";
  if (typeof query === "string") return query;
  if (query instanceof URLSearchParams) return query.toString();
  const out = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined) continue;
    if (typeof value === "string") out.append(key, value);
    else for (const each of value) out.append(key, each);
  }
  return out.toString();
}

// Whether a value is a dot segment once it is a path segment.
//
// A browser resolves "." and ".." before the request is sent, percent-encoded
// or not, so no escaping reaches the thing named and the address lands on the
// one above it.
export function dotSegment(value: string | number): boolean {
  return value === "." || value === "..";
}

// A pattern with each placeholder the expression finds replaced by its value,
// escaped as one path segment, or nothing where any value is a dot segment,
// which no escaping keeps.
export function filledIn(
  pattern: string,
  placeholder: RegExp,
  value: (name: string) => string | number,
): string | undefined {
  let climbs = false;
  const filled = pattern.replace(placeholder, (_, name: string) => {
    const part = value(name);
    if (dotSegment(part)) climbs = true;
    return encodeURIComponent(String(part));
  });
  return climbs ? undefined : filled;
}

// The address one route answers at, each placeholder filled and escaped for a
// path segment. A placeholder left without a value is refused rather than sent
// as its own name. A value that is a dot segment yields the front page, as
// the server's notification links do: anywhere else is a different page.
export function linkTo<P extends keyof paths & string>(
  path: P,
  ...[given]: [Placeholders<P>] extends [never] ? [Filled<never>?] : [Filled<Placeholders<P>>]
): string {
  const values: Record<string, string | number> = given?.path ?? {};
  const filled = filledIn(path, /\{([^}]+)\}/g, (name) => {
    if (!Object.hasOwn(values, name)) {
      throw new Error(`${path} needs a value for {${name}}`);
    }
    return values[name] as string | number;
  });
  if (filled === undefined) return "/";
  const query = encoded(given?.query);
  return query ? filled + "?" + query : filled;
}

// The formats a route answers as a file. Every one offers CSV and JSON, and a
// few more than those.
type FileFormat<P extends FileRoute> = paths[P] extends {
  get: { parameters: { path: { format: infer Format extends string } } };
}
  ? Format
  : never;

// The address a report's file is fetched from, in the format asked for, with
// the same question the screen asked.
export function fileAt<P extends FileRoute>(
  path: P,
  format: FileFormat<P>,
  ...[given]: [Exclude<Placeholders<P>, "format">] extends [never]
    ? [Filled<never>?]
    : [Filled<Exclude<Placeholders<P>, "format">>]
): string {
  const route = path as keyof paths & string;
  return (linkTo as (path: string, given: Filled<string>) => string)(route, {
    path: { ...(given?.path ?? {}), format },
    query: given?.query,
  });
}

// The question a screen asked, as a file asks it: every filter, each value of
// a list as its own repetition of the key, and never the paging, since a file
// is the whole of a narrowing rather than the page in front of somebody. A
// filter left unset or empty is left off.
export function exportQuery(query: Record<string, unknown>): URLSearchParams {
  const asked = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (key === "limit" || key === "offset" || value === undefined || value === "") continue;
    if (Array.isArray(value)) {
      for (const each of value) asked.append(key, String(each));
    } else {
      asked.append(key, String(value));
    }
  }
  return asked;
}
