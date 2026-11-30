// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { notACredential } from "./noautofill";
import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import { unwrap } from "../api/queries";
import { Markdown } from "./Markdown";
import { keep, restore } from "../app/drafts";
import { Icon } from "./Icons";
import { mentionOf } from "./mention";

// Write and Preview over a plain textarea, with a formatting toolbar. Not a
// rich-text editor: what is stored is markdown, and an editor that hides that
// eventually disagrees with what gets published.
//
// Preview goes through the same renderer as published text, so the two cannot
// disagree — there is no second implementation to drift.

type Mark = { label: string; title: string; wrap: [string, string]; icon?: string };

// Enough to write a justification with, and no more. Each has to be reachable
// on a phone, so they are buttons rather than keyboard shortcuts.
//
// A mark is drawn as the character it inserts where the bundled font has one,
// and as an icon where it does not. Nothing here may fall back to a glyph
// somebody's system supplies: the fonts ride in the bundle so that an
// air-gapped install looks like any other, and a control that needs an emoji
// font is a control that is an empty box on a machine without one.
const MARKS: Mark[] = [
  { label: "B", title: "Bold", wrap: ["**", "**"] },
  { label: "I", title: "Italic", wrap: ["_", "_"] },
  { label: "`", title: "Code", wrap: ["`", "`"] },
  { label: "{ }", title: "Code block", wrap: ["```\n", "\n```"] },
  { label: "•", title: "List item", wrap: ["- ", ""] },
  { label: "", title: "Quote", wrap: ["> ", ""], icon: "quote" },
  { label: "", title: "Link", wrap: ["[", "](https://)"], icon: "link" },
];

// The people who may be offered after an @, as the editor takes them.
//
// The question is about what is being discussed rather than about who is
// asking: the endpoint answers with the people who can already read findings
// of that visibility in that product, so asking as though an undisclosed
// finding were public offers colleagues who cannot open what they are being
// called to. Written once so every screen asks the same visibility. A decision
// about a code finding is about security testing material until its flaw is
// disclosed, and the server tells a mention at that visibility.
export function mentioning(
  product?: string,
  undisclosed?: boolean,
  securityTesting?: boolean,
): { product: string; visibility: Visibility } | undefined {
  if (!product) return undefined;
  return {
    product,
    visibility: securityTesting ? "security-testing" : undisclosed ? "private" : "public",
  };
}

// The visibility of what a piece of text is about, as the mention picker
// asks it.
type Visibility = "public" | "private" | "security-testing";

// What a file is attached to: an issue, or a vulnerability report. A report's
// files are held on the report the moment they arrive, and read under its
// rule.
export type Attaching =
  { product: string; vulnerability: string } | { product: string; reference: string };

export function Editor({
  value,
  onChange,
  draftKey,
  rows = 8,
  placeholder,
  label,
  mentions,
  attachTo,
}: {
  value: string;
  onChange: (next: string) => void;
  // The place an unsent draft is kept. Text somebody typed is theirs, and
  // losing it to a failed request, an expired session or a closed tab is the
  // thing that teaches people to write less.
  draftKey?: string;
  rows?: number;
  placeholder?: string;
  label?: string;
  // The product mentions are offered from. Omitted where there is none in
  // hand, in which case nothing is offered rather than everybody.
  mentions?: { product: string; visibility?: Visibility };
  // The issue or the vulnerability report a file would be attached to.
  // Omitted where there is none in hand, and then no attach control is
  // offered — a control that could not say what it was attaching to would be
  // one that guessed.
  attachTo?: Attaching;
}) {
  const [showing, setShowing] = useState<"write" | "preview">("write");
  const [typing, setTyping] = useState<string | null>(null);
  const [attaching, setAttaching] = useState(false);
  const [refused, setRefused] = useState<string | null>(null);
  const box = useRef<HTMLTextAreaElement>(null);
  const chooser = useRef<HTMLInputElement>(null);

  // Only people who can already read what this text is about. An autocomplete
  // listing everybody teaches somebody to name a colleague who then cannot
  // open what they were called to — and on an undisclosed finding the mention
  // itself would say a finding exists.
  //
  // Narrowed by what is typed, in the server, which is where the whole list
  // is and which matches names as well as identities. A list capped before it
  // is filtered leaves out the person somebody typed.
  const offerable = useQuery({
    queryKey: ["mentionable", mentions?.product, mentions?.visibility, typing ?? ""],
    enabled: typing !== null && !!mentions?.product,
    staleTime: 5 * 60_000,
    placeholderData: (previous) => previous,
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/products/{product}/mentionable", {
          params: {
            path: { product: mentions?.product ?? "" },
            query: {
              visibility: mentions?.visibility ?? "public",
              limit: 25,
              ...(typing ? { q: typing } : {}),
            },
          },
        }),
      ),
  });

  // silent-read: suggestions after an @; a name not offered can still be typed.
  const candidates = offerable.data?.items ?? [];

  // The text typed after an @, if any. Read from the text before the
  // cursor rather than tracked as state, so it stays right however somebody
  // edits — pasting, deleting, clicking elsewhere in the line.
  function partial(field: HTMLTextAreaElement): string | null {
    const upto = field.value.slice(0, field.selectionStart);
    const match = /(?:^|\s)@([A-Za-z0-9._-]*)$/.exec(upto);
    return match ? (match[1] ?? "") : null;
  }

  function complete(identity: string) {
    const field = box.current;
    if (!field) return;
    const upto = value.slice(0, field.selectionStart);
    const start = upto.lastIndexOf("@");
    if (start < 0) return;
    const written = mentionOf(identity);
    const next = value.slice(0, start) + written + " " + value.slice(field.selectionStart);
    edit(next);
    setTyping(null);
    queueMicrotask(() => {
      field.focus();
      const at = start + written.length + 1;
      field.setSelectionRange(at, at);
    });
  }

  // Restore whatever was left behind, once per draft, and only over an empty
  // field — a draft must never overwrite something the caller supplied.
  //
  // Once per draft rather than once per mount, because the key changes under a
  // mounted editor whenever what it is about changes. A key first seen with
  // text in the field is settled then, so emptying the field later never puts
  // an older draft back over what somebody just deleted.
  const restored = useRef<string | undefined>(undefined);

  // Whether somebody changed the text under this key. Only that is kept: text
  // a caller filled in can be filled in again, and kept as a draft it would be
  // restored over a newer version of what it was filled from.
  const typed = useRef(false);
  function edit(next: string) {
    typed.current = true;
    onChange(next);
  }
  useEffect(() => {
    if (restored.current === draftKey || !draftKey) return;
    restored.current = draftKey;
    if (value !== "") return;
    const kept = restore(draftKey);
    if (kept) onChange(kept);
  }, [draftKey, value, onChange]);

  // The text on screen is stored under the key it was typed under, never under
  // a key that arrived after it. This effect runs on a change of either, so
  // the first run after the key moves carries the old text, and is skipped
  // rather than write one thing's draft into another's.
  const writtenUnder = useRef(draftKey);
  useEffect(() => {
    if (writtenUnder.current !== draftKey) {
      writtenUnder.current = draftKey;
      typed.current = false;
      return;
    }
    if (typed.current) keep(draftKey, value);
  }, [draftKey, value]);

  function surround(mark: Mark) {
    const field = box.current;
    if (!field) return;
    const [before, after] = mark.wrap;
    const start = field.selectionStart;
    const end = field.selectionEnd;
    const chosen = value.slice(start, end);
    const next = value.slice(0, start) + before + chosen + after + value.slice(end);
    edit(next);
    // Put the cursor where somebody would carry on typing, which is inside
    // the marks when nothing was selected and after them when something was.
    queueMicrotask(() => {
      field.focus();
      const at = start + before.length + chosen.length;
      field.setSelectionRange(chosen ? at + after.length : at, chosen ? at + after.length : at);
    });
  }

  // The text as last drawn, for a write that lands after an await.
  const latest = useRef(value);
  useEffect(() => {
    latest.current = value;
  });

  // Puts one file against the issue and writes the reference where the cursor
  // is. An image goes in as one, and everything else as a link: what decides
  // that is the type the server chose from the bytes, not the file's name.
  async function attach(file: File) {
    if (!attachTo) return;
    setAttaching(true);
    setRefused(null);
    try {
      const form = new FormData();
      form.append("file", file);
      const stored =
        "reference" in attachTo
          ? unwrap(
              await api.POST("/v1/products/{product}/reports/{reference}/attachments", {
                params: { path: attachTo },
                body: form as never,
                bodySerializer: (body: unknown) => body as FormData,
              }),
            )
          : unwrap(
              await api.POST("/v1/products/{product}/issues/{issue}/attachments", {
                params: { path: { product: attachTo.product, issue: attachTo.vulnerability } },
                body: form as never,
                bodySerializer: (body: unknown) => body as FormData,
              }),
            );
      const label = labelOf(stored.filename ?? "");
      const written = stored.inline
        ? `![${label}](${stored.reference})`
        : `[${label}](${stored.reference})`;
      // Written into the text as it is now. The field stays editable while
      // the upload runs, so the value this call began with has gone stale.
      const field = box.current;
      const live = field ? field.value : latest.current;
      const at = field ? field.selectionStart : live.length;
      edit(live.slice(0, at) + written + live.slice(at));
      queueMicrotask(() => field?.focus());
    } catch (error) {
      // Said here rather than thrown away. The two refusals somebody can act
      // on are a file too large and a deployment with no room, and both are
      // invisible if the control simply does nothing.
      setRefused(error instanceof Error ? error.message : "That file could not be attached.");
    } finally {
      setAttaching(false);
      if (chooser.current) chooser.current.value = "";
    }
  }

  return (
    <div className="rounded-lg border border-[var(--line)] bg-[var(--surface)]">
      <div className="flex flex-wrap items-center gap-1 border-b border-[var(--line)] px-2 py-1.5">
        {MARKS.map((mark) => (
          <button
            key={mark.title}
            type="button"
            title={mark.title}
            aria-label={mark.title}
            onClick={() => surround(mark)}
            className="inline-flex min-h-8 min-w-8 items-center justify-center rounded px-2 text-sm text-[var(--muted)] hover:bg-[var(--raised)] hover:text-[var(--ink)]"
          >
            {mark.icon ? <Icon name={mark.icon} size={16} /> : mark.label}
          </button>
        ))}
        {attachTo && (
          <>
            <input
              ref={chooser}
              type="file"
              hidden
              onChange={(event) => {
                const file = event.target.files?.[0];
                if (file) void attach(file);
              }}
            />
            <button
              type="button"
              title="Attach a file"
              aria-label="Attach a file"
              disabled={attaching}
              onClick={() => chooser.current?.click()}
              className="inline-flex min-h-8 min-w-8 items-center justify-center rounded px-2 text-sm text-[var(--muted)] hover:bg-[var(--raised)] hover:text-[var(--ink)] disabled:opacity-[var(--dim)]"
            >
              {attaching ? "…" : <Icon name="paperclip" size={16} />}
            </button>
          </>
        )}
        <div className="ml-auto flex gap-1">
          {(["write", "preview"] as const).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => setShowing(tab)}
              aria-pressed={showing === tab}
              className={`min-h-8 rounded px-2 text-sm ${
                showing === tab
                  ? "bg-[var(--raised)] text-[var(--ink)]"
                  : "text-[var(--muted)] hover:text-[var(--ink)]"
              }`}
            >
              {tab === "write" ? "Write" : "Preview"}
            </button>
          ))}
        </div>
      </div>

      {refused && (
        <p className="mx-3 mt-2 rounded border border-[var(--line)] bg-[var(--raised)] px-3 py-2 text-sm text-[var(--sev-critical)]">
          {refused}
        </p>
      )}

      {showing === "write" && typing !== null && candidates.length > 0 && (
        <ul className="mx-3 mt-1 max-h-40 overflow-y-auto rounded border border-[var(--line)] bg-[var(--raised)] text-sm">
          {candidates.map((each) => (
            <li key={each.identity}>
              <button
                type="button"
                onMouseDown={(event) => event.preventDefault()}
                onClick={() => complete(each.identity ?? "")}
                className="block w-full px-3 py-1.5 text-left hover:bg-[var(--surface)]"
              >
                <span className="font-medium">@{each.identity}</span>
                {each.name && each.name !== each.identity && (
                  <span className="ml-2 text-[var(--muted)]">{each.name}</span>
                )}
              </button>
            </li>
          ))}
        </ul>
      )}

      {showing === "write" ? (
        <textarea
          {...notACredential}
          ref={box}
          value={value}
          rows={rows}
          aria-label={label ?? "Markdown"}
          placeholder={placeholder}
          onChange={(event) => {
            edit(event.target.value);
            setTyping(mentions?.product ? partial(event.target) : null);
          }}
          onKeyUp={(event) => setTyping(mentions?.product ? partial(event.currentTarget) : null)}
          onBlur={() => {
            // Left open, a list floating over the next control is worse than
            // no list. Delayed so a click on an entry still lands.
            window.setTimeout(() => setTyping(null), 150);
          }}
          className="w-full resize-y bg-transparent px-3 py-2 font-mono text-sm outline-none"
        />
      ) : (
        <div className="px-3 py-2 text-sm">
          {value ? (
            <Markdown source={value} />
          ) : (
            <p className="text-[var(--muted)]">Nothing written yet.</p>
          )}
        </div>
      )}
    </div>
  );
}

// labelOf is a file's name as link text. A stored name keeps brackets, angle
// brackets and emphasis marks, which would end the link early or read as
// markup the server refuses, so each is escaped and a line break is a space.
function labelOf(name: string): string {
  return name.replace(/[\r\n]+/g, " ").replace(/[\\[\]<>*_`]/g, (each) => `\\${each}`);
}

// forget clears a draft once its text has actually been accepted, re-exported
// here because that is where every caller already looks for it. Where a draft
// is kept, and under whose name, is decided in one place (`app/drafts`).
export { forget } from "../app/drafts";
