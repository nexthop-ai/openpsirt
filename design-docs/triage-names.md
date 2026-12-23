# Corrections by name

One correction answering every issue a component is matched for only under
another name of its product, where that name is a different product's.

Satisfies REQ-94.

## Contents

- [The name rule](#the-name-rule)
- [Occurrences a name answers](#occurrences-a-name-answers)
- [Standing and ending](#standing-and-ending)
- [Readback by name](#readback-by-name)
- [Limits](#limits)

## The name rule

A component is matched under every other name its product has in the National
Vulnerability Database, read from its source repository and from the names the
database replaced (`design-docs/ingest-scanner.md` § Other names of a product).
One repository can hold separate products, such as a client and its server, and
the sources can be wrong; each name then brings the other product's issues.

A correction by name (REQ-94) names a component and one other name it is matched
under. It is a correction (`design-docs/triage.md` § Corrections): a wrong
match, keyed without versions, answering at every version.

| Part | Rule |
|---|---|
| Product | One; it answers in that product's builds only |
| Component | Named as a finding shows it, without regard to capitals, and held by its identifying name in lower case (`design-docs/data-model-components.md` § The identifying name), so a name holding its own version answers at every version; a name several components of different identifying names are shown under answers nothing |
| Name | One, as a finding states it: a CPE's vendor and product, with the part in front where the two are the component's own; in lower case; a line break is refused |
| Reason | One of the two saying something is not there |
| Reasoning | Required, and holds for every issue it answers |
| Kind | `name`, beside the decision kinds in `design-docs/triage-decisions.md` § Decisions |

Proposing takes the same rights as any decision in the product, and is refused
where nothing it would answer is open and undecided now.

## Occurrences a name answers

An occurrence is answered when every condition holds.

| Condition | Reason |
|---|---|
| An open finding of a published issue, at the component, in the product | |
| Matched under that name and no other, the component's own included | An issue also filed under the component's own name is about the component |
| No open finding of the issue at the occurrence, in any build of the product, is matched another way, a flaw recorded by hand among them (`design-docs/triage-source-paths.md` § Withdrawn answers) | The next pass would withdraw the answer |
| Public, with no incident standing, held by no live decision, never set aside from the correction, and never withdrawn from it by an incident | As for a correction by source paths (`design-docs/triage-source-paths.md` § Answered occurrences) |

A CVE record's files are not asked for: the correction is about the name, which
no file bears on.

## Standing and ending

It is agreed to, answers later scans, is withdrawn, revised and re-affirmed by
the rules of `design-docs/triage-source-paths.md` § Agreement and ending and
§ Answers on later scans, and both kinds are examined in one pass.

| Rule | Reason |
|---|---|
| A second person agrees, always, to the rule over whatever it reaches | It hides risk with nothing scheduled to look again |
| It is not bounded: no cap on how many occurrences it answers | The reviewer reads one rule, and each scan re-checks every answer; 90,000 occurrences are proposed in 3.5 s on SQLite, 13.5 s on PostgreSQL, 6.2 s on MySQL and 4.7 s on MariaDB, and a steady pass takes 1.9 to 5.0 s |
| An answer is withdrawn where an open finding of the issue at the occurrence, in any build of the product, is matched under the component's own name or a further one | The issue is then filed under a name the correction does not speak of |
| An answer is withdrawn where an incident is recorded through the issue in the product | An attack outranks a rule about names |
| A merge of two issues, a recorded flaw made to affect another build, approval and re-affirmation follow `design-docs/triage-source-paths.md` § Withdrawn answers | One rule for both kinds |
| A record that moves withdraws nothing | The answer rests on no record |

## Readback by name

| Surface | Carries |
|---|---|
| A finding's evidence | The other names it was matched under |
| The decision, the review queue and the proposer's own decisions | The component, with `*` where its name holds its own version, and the name, in place of the one issue it is stored against |
| A decision occurrence | Where the answer was withdrawn, and why; no files |
| The queue's file and the reader's own decisions file | The component matched as the name; the issue, build and component left empty |
| The finding screen | The names under the match evidence, and the form where one name alone matched |

## Limits

| Limit | Detail |
|---|---|
| An issue matched under two other names is answered by a correction of neither | Each correction speaks of one name; a person decides |
| A correction naming a name the component is no longer matched under answers nothing | The list of names moves with a release |
