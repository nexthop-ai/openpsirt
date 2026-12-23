// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

import { useState, type ReactNode } from "react";
import { useMutation } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { decisionAt } from "../app/routes";
import { Failed } from "../ui/Failed";
import { JUSTIFICATIONS_CORRECTING } from "../ui/Outcome";

// A reason saying something is not there, the two a correction takes.
type Correcting = "component_not_present" | "vulnerable_code_not_present";

// What every standing correction is argued with.
type Argued = { justification: Correcting; reasoning: string };

// The form proposing a standing correction: what it covers is the caller's, and
// the reason, the reasoning and the answer are the same for each.
export function CorrectionForm({
  hint,
  reach,
  example,
  ready = true,
  propose,
  onClose,
  children,
}: {
  hint: string;
  reach: string;
  example: string;
  ready?: boolean;
  propose: (argued: Argued) => Promise<{ decision_id: number; answered: number }>;
  onClose: () => void;
  children?: ReactNode;
}) {
  const [justification, setJustification] = useState<Correcting>("vulnerable_code_not_present");
  const [reasoning, setReasoning] = useState("");
  const sending = useMutation({ mutationFn: () => propose({ justification, reasoning }) });

  if (sending.data) {
    return (
      <p className="alert info" role="status">
        <span>
          Answers {sending.data.answered.toLocaleString()} now, and later issues as scans find them.
          Waits for a second person.{" "}
          <Link className="linkish" to={decisionAt(sending.data.decision_id)}>
            Open the decision →
          </Link>
        </span>
      </p>
    );
  }

  return (
    <div className="rating">
      {sending.error != null && (
        <Failed error={sending.error} what="That correction could not be recorded." />
      )}
      <p className="hint" style={{ margin: "0 0 8px" }} title={reach}>
        {hint}
      </p>
      {children}
      <div className="field" style={{ marginBottom: 8 }}>
        <label htmlFor="correctionreason">Reason</label>
        <select
          id="correctionreason"
          style={{ width: "auto" }}
          value={justification}
          onChange={(event) => setJustification(event.target.value as Correcting)}
        >
          {JUSTIFICATIONS_CORRECTING.map((each) => (
            <option key={each.value} value={each.value} title={`${each.value}: ${each.means}`}>
              {each.label}
            </option>
          ))}
        </select>
      </div>
      <div className="field" style={{ marginBottom: 8, maxWidth: "78ch" }}>
        <label htmlFor="correctionreasoning">Reasoning</label>
        <textarea
          id="correctionreasoning"
          style={{ minHeight: 64 }}
          value={reasoning}
          placeholder={example}
          onChange={(event) => setReasoning(event.target.value)}
        />
      </div>
      <div className="actions">
        <button
          type="button"
          className="btn"
          disabled={!ready || reasoning.trim() === "" || sending.isPending}
          onClick={() => sending.mutate()}
        >
          Propose
        </button>
        <button type="button" className="btn quiet" onClick={onClose}>
          Cancel
        </button>
      </div>
    </div>
  );
}
