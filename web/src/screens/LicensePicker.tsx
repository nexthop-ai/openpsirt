// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useRef, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import { unwrap } from "../api/queries";
import type { Build } from "../app/routes";
import { useClickAway } from "../ui/away";
import { summary } from "../ui/choices";
import { Failed } from "../ui/Failed";
import { Loading } from "../ui/Loading";
import { notACredential } from "../ui/noautofill";
import { chipsOf, FIELDS, type Field, isTicked, othersOf, saidOf, ticked } from "./licenseFilters";

const OFFERED = 100;

// A filter on one field, offering the values the build holds with how many
// components carry each, to keep or to leave out. Read when it is opened.
export function LicensePicker({
  build,
  field,
  params,
  onChange,
}: {
  build: Build;
  field: Field;
  params: URLSearchParams;
  onChange: (next: URLSearchParams) => void;
}) {
  const label = FIELDS[field];
  const mine = chipsOf(params).filter((chip) => chip.key.includes(field));
  const [open, setOpen] = useState(false);
  const [exclude, setExclude] = useState(false);
  const [typed, setTyped] = useState("");
  const box = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  useClickAway(box, open, () => setOpen(false), true);

  const others = othersOf(params, field);
  const search = typed.trim();
  const groups = useQuery({
    queryKey: ["component-license-groups", "picker", build, field, others, search],
    enabled: open,
    placeholderData: keepPreviousData,
    queryFn: async () =>
      unwrap(
        await api.GET(
          "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/component-license-groups",
          {
            params: {
              path: build,
              query: { ...others, by: field, limit: OFFERED, ...(search ? { search } : {}) },
            },
          },
        ),
      ),
  });
  const offered = groups.data?.items ?? [];
  const total = groups.data?.total ?? 0;

  return (
    <div className="filtermenu" ref={box}>
      <button
        ref={trigger}
        type="button"
        className="filterbtn"
        data-on={mine.length > 0 ? "yes" : undefined}
        aria-expanded={open}
        aria-haspopup="true"
        onClick={() => {
          // Opened on the half that is in force.
          if (!open)
            setExclude(mine.length > 0 && mine.every((chip) => chip.key.startsWith("exclude_")));
          setOpen(!open);
        }}
      >
        <span className="k">{label}</span>
        <span className="v">
          {summary(
            mine.map((chip) => [
              chip.value,
              chip.key.startsWith("exclude_") ? `not ${chip.says}` : chip.says,
            ]),
            "Any",
          )}
        </span>
        <span aria-hidden className="caret">
          ▾
        </span>
      </button>
      {open && (
        <div className="choicelist valuepicker" role="group" aria-label={label}>
          <div className="seg" role="group" aria-label={`${label} filter`}>
            <button type="button" aria-pressed={!exclude} onClick={() => setExclude(false)}>
              Include
            </button>
            <button type="button" aria-pressed={exclude} onClick={() => setExclude(true)}>
              Exclude
            </button>
          </div>
          <input
            {...notACredential}
            type="search"
            autoFocus
            aria-label={`Search ${label.toLowerCase()}`}
            placeholder="Search"
            value={typed}
            maxLength={191}
            onChange={(event) => setTyped(event.target.value)}
          />
          {groups.isPending ? (
            <Loading />
          ) : groups.isError ? (
            <Failed error={groups.error} what="The values could not be read." />
          ) : offered.length === 0 ? (
            <span className="hint">Nothing matches</span>
          ) : (
            offered.map((group) => (
              <label key={`${group.absent ?? ""} ${group.value ?? ""}`} className="check">
                <input
                  type="checkbox"
                  checked={isTicked(params, field, exclude, group)}
                  onChange={(event) =>
                    onChange(ticked(params, field, exclude, group, event.target.checked))
                  }
                />
                <span className={group.absent ? "hint" : undefined} title={group.value}>
                  {saidOf(field, group)}
                </span>
                <span className="n">{group.components.toLocaleString()}</span>
              </label>
            ))
          )}
          {total > offered.length && (
            <span className="hint">
              {(total - offered.length).toLocaleString()} more. Search to find them
            </span>
          )}
        </div>
      )}
    </div>
  );
}
