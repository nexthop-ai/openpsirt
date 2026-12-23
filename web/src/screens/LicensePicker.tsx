// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useRef, useState, type FocusEvent, type KeyboardEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import { keptWithin, unwrap } from "../api/queries";
import type { Build } from "../app/routes";
import { useClickAway } from "../ui/away";
import { moved, summary } from "../ui/choices";
import { Failed } from "../ui/Failed";
import { Loading } from "../ui/Loading";
import { notACredential } from "../ui/noautofill";
import {
  chipsOf,
  fieldOf,
  FIELDS,
  type Field,
  isTicked,
  othersOf,
  saidOf,
  ticked,
} from "./licenseFilters";

const OFFERED = 100;
// Every type a build holds, asked for at once: one is searched for by what it
// is called here, which the server does not know.
const TYPES = 500;

// A filter on one field, offering the values the build holds with how many
// components carry each, to keep or to leave out. Read when it is opened.
//
// An arrow key on the control opens it, on its search box. From there the
// arrows reach the values, and move between them with Home and End; Escape
// closes it and returns to the control. The values are one stop for Tab, which
// closes the list as focus moves past it.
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
  const mine = chipsOf(params).filter((chip) => fieldOf(chip.key) === field);
  const [open, setOpen] = useState(false);
  const [exclude, setExclude] = useState(false);
  const [typed, setTyped] = useState("");
  const box = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const boxes = useRef<(HTMLInputElement | null)[]>([]);
  const [active, setActive] = useState(0);
  useClickAway(box, open, () => setOpen(false), false);

  const others = othersOf(params, field);
  const typedHere = typed.trim();
  const byName = field === "ecosystem";
  const search = byName ? "" : typedHere;
  const groups = useQuery({
    queryKey: ["component-license-groups", "picker", build, field, others, search],
    enabled: open,
    placeholderData: keptWithin(build),
    queryFn: async () =>
      unwrap(
        await api.GET(
          "/v1/products/{product}/branches-and-tags/{branch_or_tag}/variants/{variant}/component-license-groups",
          {
            params: {
              path: build,
              query: {
                ...others,
                by: field,
                limit: byName ? TYPES : OFFERED,
                ...(search ? { search } : {}),
              },
            },
          },
        ),
      ),
  });
  const held = groups.data?.items ?? [];
  const wanted = typedHere.toLowerCase();
  const offered = byName
    ? held.filter((group) =>
        [saidOf(field, group), group.value ?? ""].some((said) =>
          said.toLowerCase().includes(wanted),
        ),
      )
    : held;
  const left = (groups.data?.total ?? 0) - held.length;
  // The value Tab lands on, which a search can leave past the end.
  const stop = Math.min(active, offered.length - 1);

  const show = () => {
    // Opened on the half that is in force.
    setExclude(mine.length > 0 && mine.every((chip) => chip.key.startsWith("exclude_")));
    setActive(0);
    setOpen(true);
  };
  const onListKey = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      event.preventDefault();
      setOpen(false);
      trigger.current?.focus();
      return;
    }
    const at = boxes.current.findIndex((each) => each !== null && each === event.target);
    // Outside the values, Home, End and the arrows of a button are its own.
    if (at < 0 && !(event.target instanceof HTMLInputElement && event.key.startsWith("Arrow")))
      return;
    const next = moved(event.key, at, offered.length);
    if (next === undefined) return;
    event.preventDefault();
    boxes.current[next]?.focus();
  };
  const onLeave = (event: FocusEvent<HTMLDivElement>) => {
    const to = event.relatedTarget;
    if (to instanceof Node && !event.currentTarget.contains(to)) setOpen(false);
  };

  return (
    <div className="filtermenu" ref={box} onBlur={onLeave}>
      <button
        ref={trigger}
        type="button"
        className="filterbtn"
        data-on={mine.length > 0 ? "yes" : undefined}
        aria-expanded={open}
        aria-haspopup="true"
        onClick={() => (open ? setOpen(false) : show())}
        onKeyDown={(event) => {
          if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
          event.preventDefault();
          show();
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
        <div
          className="choicelist valuepicker"
          role="group"
          aria-label={label}
          onKeyDown={onListKey}
        >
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
            aria-label={`Search ${label.replace(/^[A-Z](?=[a-z])/, (first) => first.toLowerCase())}`}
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
            offered.map((group, i) => (
              <label key={`${group.absent ?? ""} ${group.value ?? ""}`} className="check">
                <input
                  ref={(node) => {
                    boxes.current[i] = node;
                  }}
                  type="checkbox"
                  tabIndex={i === stop ? 0 : -1}
                  onFocus={() => setActive(i)}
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
          {left > 0 && (
            <span className="hint">
              {left.toLocaleString()} more{byName ? "" : ". Search to find them"}
            </span>
          )}
        </div>
      )}
    </div>
  );
}
