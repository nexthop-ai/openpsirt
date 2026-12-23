// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package triage

// A correction by name: one wrong match answering every issue a component is
// matched for only under another name of its product, where that name is another
// product's (REQ-94). It stands, answers later scans and is withdrawn as a
// correction by source paths is (source.go).

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/nexthop-ai/openpsirt/internal/access"
	"github.com/nexthop-ai/openpsirt/internal/database"
	"github.com/nexthop-ai/openpsirt/internal/finding"
	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/refusal"
)

// NameDecision is a correction by name: a wrong match answering every issue a
// component is matched for only under one other name.
const NameDecision DecisionKind = finding.CorrectionByName

// Standing reports whether a decision is one rule answering what later scans
// report.
func (k DecisionKind) Standing() bool { return k == SourceDecision || k == NameDecision }

// NameProposal is somebody proposing a correction by name.
type NameProposal struct {
	ProductID int64
	// Component is the component answered, by the name a finding shows;
	// Name is the other name it is matched under, a CPE's vendor and product
	// as a finding states them.
	Component     string
	Name          string
	Justification Justification
	Reasoning     string
	By            int64
}

// ErrNothingMatchedUnder is returned when a correction by name proposed now
// would answer nothing.
var ErrNothingMatchedUnder = refusal.New("nothing open and unanswered in this product is matched only under that name")

// normalized is a proposal with its names folded, or the refusal saying what is
// wrong with it.
func (p NameProposal) normalized() (NameProposal, error) {
	p.Component = graph.Folded(p.Component)
	p.Name = strings.ToLower(strings.TrimSpace(p.Name))
	switch {
	case p.Component == "":
		return p, refusal.New("a correction by name names the component it answers")
	case p.Name == "":
		return p, refusal.New("a correction by name names the other name the component is matched under")
	case strings.Contains(p.Name, "\n"):
		return p, refusal.New("a correction by name names one other name")
	case utf8.RuneCountInString(p.Component) > database.NameWidth || utf8.RuneCountInString(p.Name) > database.NameWidth:
		return p, refusal.Errorf("a name is at most %d characters", database.NameWidth)
	}
	return p, nil
}

// ProposeByName records a correction by name and answers every occurrence in
// the product it already covers. It waits for a second person like any
// correction, and answers nothing until one agrees.
//
// Refused where it answers nothing now, because a correction nothing stands
// under is one no reviewer can see the reach of.
func (s *Store) ProposeByName(ctx context.Context, subject access.Subject, p NameProposal) (*SourceProposed, error) {
	p, err := p.normalized()
	if err != nil {
		return nil, err
	}
	if p.By != subject.ID {
		return nil, refusal.Errorf("a decision is recorded as made by whoever made it")
	}
	if !mayDecide(subject, p.ProductID, access.Public) {
		return nil, ErrNotTheirs
	}
	argument := Proposal{
		Outcome: Mismatched, Justification: p.Justification,
		Reasoning: p.Reasoning, By: p.By, NeedsApproval: true,
	}
	if err := argument.valid(s.now()); err != nil {
		return nil, err
	}
	return s.proposeStanding(ctx, argument, SourceCorrection{
		ProductID: p.ProductID, Kind: NameDecision, Package: p.Component, Source: p.Name,
	}, ErrNothingMatchedUnder)
}
