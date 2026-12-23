# OpenPSIRT — Requirements

## Contents

- [1. Purpose](#1-purpose)
- [2. The product](#2-the-product)
- [3. Requirements](#3-requirements)
  - [3.1 Product and delivery](#31-product-and-delivery)
  - [3.2 Ingest](#32-ingest)
  - [3.3 Vulnerability scanning](#33-vulnerability-scanning)
  - [3.4 The tracked unit](#34-the-tracked-unit)
  - [3.5 State and history](#35-state-and-history)
  - [3.6 Triage](#36-triage)
  - [3.7 Ranking and deadlines](#37-ranking-and-deadlines)
  - [3.8 Remediation](#38-remediation)
  - [3.9 Disclosure and publication](#39-disclosure-and-publication)
  - [3.10 Access and permissions](#310-access-and-permissions)
  - [3.11 Notifications](#311-notifications)
  - [3.12 Reporting](#312-reporting)
  - [3.13 Interface](#313-interface)
  - [3.14 API](#314-api)
  - [3.15 Security](#315-security)
  - [3.16 Data and operations](#316-data-and-operations)
- [4. Out of scope](#4-out-of-scope)
- [5. Rejected](#5-rejected)

---

## 1. Purpose

What OpenPSIRT must cover. Not how it covers it — that is in the `design-docs/*.md`
documents, which name the requirements they satisfy. What is left to build is
in `TODO.md`.

Identifiers are permanent. A requirement that is dropped is removed, and its
number is never reused.

---

## 2. The product

A tool that takes in the inventory a build produced, scans it for known
vulnerabilities here rather than in the build, tracks what changes release to
release, and lets people triage what it finds.

| | |
|---|---|
| **Input** | Inventories pushed by build pipelines, roughly nightly, with the suppressions the build carries patches for |
| **Users** | Staff, signed in through an OpenID Connect provider, GitHub, or a trusted proxy |
| **Output** | A triage queue, reports, advisories, and a record of what was decided and why |
| **Shipping as** | Open source, installed and run by others |

The hard parts, in order: the dependency graph, tracking change over time,
making triage decisions survive re-scans, and coping with the size range of the
inputs.

---

## 3. Requirements

### 3.1 Product and delivery

| # | Requirement | Why |
|---|---|---|
| REQ-01 | Open source under Apache 2.0, installed and run by people we never meet. Everything shipped is permissively licensed | The patent grant is what vendor legal teams look for. Self-hosting decides packaging, configuration and secret handling |
| REQ-02 | Ships as a container image and a Helm chart. A configuration that cannot work is refused at install time, naming what is missing | A pod that crash-loops is found in minutes; mail configured halfway is found when somebody asks why they were never told |
| REQ-03 | Runs as any number of replicas — no leader, no shared filesystem, no state in one process that decides anything | Scaling should be adding a node. The alternative is discovered the first time two replicas run, under load |
| REQ-04 | Publishes an inventory of itself, of the binary and of the image, and scans itself with them | A tool whose subject is knowing what is inside what you ship has to know what is inside what it ships |
| REQ-76 | A major version of 0 is alpha. Nothing about the API or the schema is promised, an upgrade may require recreating the database, and compatibility begins at 1.0 | The version is what an operator reads before upgrading, so that is where "nothing is promised yet" belongs. A suffix on every tag says it somewhere nobody looks twice, and costs the publication path a distinction it then cannot make: with `0.1.0-rc.4` the newest thing anybody is meant to run is reachable under no moving name at all |
| REQ-83 | A deployment is configured by environment variables or by a configuration file, never both. Setting any of the deployment's own environment variables alongside a configuration file is refused at startup, naming them | One source per deployment means a setting's value is never a question of which source won |

### 3.2 Ingest

| # | Requirement | Why |
|---|---|---|
| REQ-05 | Takes in inventories pushed by build pipelines, one adapter per producer. A vulnerability report or a third party's VEX document may be uploaded alongside. CycloneDX is read encoded as JSON or XML, and SPDX 2.x and SPDX 3.x as JSON | Both reference producers emit CycloneDX, so it was written first. An adapter per producer keeps one internal model, which is the seam the other two arrived through — and it held: nothing downstream of the reader knows which format a build sent, or which encoding |
| REQ-06 | An upload is accepted, queued and answered later. A scan applies whole or changes nothing, and only a scan newer than the state it replaces is accepted | A 46 MB file with 56,600 components cannot be parsed on the request, a half-applied scan looks like real change, and a badly-set build clock would otherwise rewrite current state with stale data |
| REQ-07 | Branches, tags and variants are declared before a scan may name one. A scan naming something undeclared is rejected, saying what is missing | A misspelled branch or tag is indistinguishable from a real one |
| REQ-08 | Identity is derived from content. Nothing a scan file supplies is trusted to be stable between builds or consistent between producers. A container image's version is one such value: an image is identified by its name, the version each build states is recorded against that build, and two images of one name in one build stay apart by version | Producers reuse, renumber and reformat their own identifiers, and restamp every image they rebuild |
| REQ-09 | Sized and tested against the largest real input, never the average. Nightly branch scans are transient; tagged releases are retained and can be fetched back | One pipeline spans a thousandfold in input size, and storing every nightly scan in full is 200 million to a billion rows a year |
| REQ-89 | A package whose name contains its own version is identified by its name without that version, so an upgrade that renames it continues the same component (REQ-08) | otherwise every such upgrade discards the triage of every finding still open against it |

### 3.3 Vulnerability scanning

| # | Requirement | Why |
|---|---|---|
| REQ-10 | The deployment runs the vulnerability scan, on a schedule, for everything it tracks. The component list always comes from the build — we re-scan, we do not discover | A producer-run scanner measures each product by whatever version its own pipeline installed, so nothing is comparable. The build knows what it shipped |
| REQ-11 | A build's own suppressions are applied and never re-decided | The build's own decision about the patches it carries is the one nobody here can improve on |
| REQ-12 | The scanner, its vulnerability database and the exploitation feeds all work with no network | A scan has to be reproducible, and one that reaches out is a scan whose answer depends on what somebody else served that minute. It also keeps every content network out of the path a scan is available through, which is the half that fails at the worst moment. Air-gapped operation falls out of both and was never the goal |
| REQ-13 | Every finding records what produced it — which scanner, which version, which database, and how the match was made | "Why is this here" is unanswerable afterwards otherwise, and a scanner upgrade changes results |
| REQ-14 | A finding has a kind, and each kind declares what arrives, what its issue is, how it is identified and carried across builds, what absence means and which consumers include it. Static analysis results from our own builds are a kind, visible only to those granted security testing until a person judges them. Fuzzing findings are intended scope. Fuzzing **not built** | The finding model carries a kind from the start, so a second kind needs no rewrite |
| REQ-78 | Where an issue links to a patch that is a commit in a git repository, the deployment keeps a copy of that repository's history and looks up which branches contain the commit, and labels the patch link with them. It runs in the background, highest-severity issues first, is off unless the deployment turns it on, and never fetches from an address inside this network or a host an administrator excluded | One fix is backported as a separate commit to each maintained branch, and a report lists those commits without saying which is which |
| REQ-82 | Each issue's published and last-modified dates, and its links to the change that fixes it, are read from a public vulnerability database, asked about each issue in the background, since the scanner supplies neither | Time to fix measured from public disclosure is what a customer or an auditor asks for, and the date the scanner first saw an issue in a build is not that figure |
| REQ-88 | A branch inventory a later one replaced is checked against issues published while it was current, so an exposure fixed before any scan saw it is still recorded | A patch landed the day an issue is published otherwise leaves neither the exposure nor the fix on record |

### 3.4 The tracked unit

| # | Requirement | Why |
|---|---|---|
| REQ-15 | The tracked unit is a product, a branch or tag, and a variant. A branch or tag carries a reversible end-of-life date, past which nothing is deleted or hidden | Multi-variant products are the interesting case, and auditors ask about releases long after they stop being supported |
| REQ-16 | The dependency graph is kept as nodes and edges and walked when asked, never flattened | A flattened path restates one fact once per route: 49,170 occurrences for one shared library against 48 direct consumers |
| REQ-17 | A finding is one component at one occurrence in one build. Twelve occurrences are twelve findings, and grouping is presentation only | A dismissal that is true where a library is used one way is not true where it is used another |
| REQ-18 | An issue is one issue across every name it goes by, and everything a report says about it is kept | The same vulnerability arrives as a CVE identifier in one report and an advisory-database identifier in another, and a later report knowing more must not erase what an earlier one knew |
| REQ-19 | A flaw in our own product is recorded by hand, under an identifier this deployment mints, against every build that ships it | Nothing scans for it, and it is the class the disclosure process exists for |
| REQ-85 | A vulnerability report is worked as a case: its reported problem is edited while it is open with every version kept, its correspondence with the reporter is recorded rather than sent, and the first message sent is its acknowledgement | A reported problem that cannot be corrected, discussed or answered on the record leaves the evidence of how it was handled outside the system |

### 3.5 State and history

| # | Requirement | Why |
|---|---|---|
| REQ-20 | Change over time is a primary query, not an audit log read backwards | "What is new since the last release" is the question the tool exists to answer |
| REQ-21 | Findings open and close themselves as scans change, every closure records why, and a disappearance nobody can explain is flagged at any volume | Nobody closes 441,108 findings by hand, and a silent disappearance is either a producer bug or a scanner regression |
| REQ-22 | Triage history is append-only: the application writes records and never edits or removes them, and the record is written in the same transaction as the act it describes. The database is trusted; nothing defends against somebody editing rows directly. Administrative changes record who and what changed from what, and what a scan observed is never merged with what a person declared | The record is what an auditor reads. Observed state is rewritten nightly; declared state is somebody's word |

### 3.6 Triage

| # | Requirement | Why |
|---|---|---|
| REQ-23 | Every finding takes one outcome from a fixed set: affected, not applicable, deferred, will not fix, already fixed here, a wrong match, and the two that promise work | A free-text disposition cannot be counted, exported or turned into a VEX statement |
| REQ-24 | Dismissing something needs a written explanation and a **second person's approval**. The proposer and approver are never the same person, with no override. A short deferral is exempt at a threshold the deployment sets, applied to cumulative deferred time | Hiding risk needs agreement; re-exposing it does not. Every deferral needing a second person makes triage unaffordable, and unlimited deferral makes approval meaningless |
| REQ-25 | A decision survives re-scans and carries automatically to other branches, tags and variants whose chains already match, and whose versions match where the decision is about them. A decision about risk lapses when the software changes, and when the issue is rated worse, where the decision is one a severity bears on. A decision that the scanner matched something that is not there does not lapse and is not matched on a version, because it is a decision about identity | A decision that lapsed nightly would be re-made nightly, and the same finding across a dozen builds is one decision. No version makes a wrong match right, so a decision about identity that expired on one would be answered again at every release. A decision that something does not matter much is not a decision about what it has become |
| REQ-26 | One decision covers every occurrence a finding sits at by default; narrowing it is deliberate | The default has to be the honest answer, because it is the one people take |
| REQ-27 | One action may record the same decision against many issues at one component, recording how the set was chosen. A new bulk decision is bounded by how many issues a reviewer is asked to read, and by a larger ceiling on the occurrences it writes. Re-affirming or carrying a decision that was already agreed to, and needs nobody to agree again, is bounded more generously, because the reviewer has nothing new to read. A bulk promise to upgrade is not bounded, because the next scan re-checks every row it names. A correction by source paths is not bounded, because the reviewer reads one rule and the rule answers every issue it covers | A kernel carries 5,088 issues at 45 occurrences each, and a bulk write with no cap is a denial of service somebody triggers by accident. That reasons from the dismissal, which nothing re-checks, so one sentence answering a thousand findings has to stay a size a reviewer can follow. A reviewer reads issues rather than occurrences: counted in occurrences, a limit of 2,000 meant 44 kernel issues, and 805 candidates on one real image became eighteen separate decisions. A promise is the one bulk write that verifies itself, and narrowing one makes the record false, because the upgrade closes what it closes: one kernel bump reaches 44,016 occurrences against a shipped cap of 2,000. |
| REQ-28 | An approver works at the unit the proposer acted at, and can approve, send back or undo a batch as one act. An approval points at one revision of the justification, and editing the text withdraws it | An approver facing one row per occurrence is given "select all", which is not review. Otherwise the text somebody agreed to can be changed afterwards, silently |
| REQ-29 | What is recorded against an issue — a rating that disagrees with the published one, or a note for whoever decides — belongs to one product, applies to every build of it, and does not lapse when a version moves. Two products may record different things about the same issue | A rating is a judgment about how something is used, and two products do not use a component the same way. A single rating let somebody holding one product set the deadline and the minimum severity in a product they cannot see, and refused a second team any opinion at all. A note is read by the same people under the same rule, so it is scoped the same way rather than by a second rule nobody could derive |
| REQ-30 | A deployment says what it considers worth triaging, and a product may say something narrower. Below its minimum severity a finding is still recorded, counted and reportable, and any list that hides something says how much | Nothing is hidden from a count by preference. A number that depends on who is looking lets a metric improve by editing a filter |
| REQ-31 | A statement made elsewhere about a vulnerability is applied to exactly what it speaks for, and only narrows a finding, never widens one. A record of which upstream versions an issue affects closes a match against versions it excludes, whatever source made the match, and a supplier's statement about its own product closes the finding at the occurrences that product occupies. A supplier's document is replaced only by a later revision of the same document, never by another document from the same supplier. A distribution's or vendor's statement about its own build is never read as one about the upstream project or about another build of the same source, except a statement an upstream publishes as holding for anybody shipping the component (REQ-84), or one about a build that another distribution reproduces exactly, which holds for that reproduction too, and a statement that something will not be fixed is not a statement that it is unaffected. A component installed by a package built elsewhere is judged through that package: where the package's distributor reports the issue against the package, that finding is the one counted and the same issue on the component is not counted again; otherwise the component's finding stands until the distributor's record says the installed version is fixed or unaffected, and it has a fix to take only where a newer version of that package than the one installed exists. | A statement is wrong only when it is applied beyond what it was about |
| REQ-84 | A product may name an upstream whose published statements it trusts. A statement that holds for anybody shipping the component applies to the same component and version here by itself, only narrows, and is withdrawn with the statement or when the upstream stops being trusted. A statement that depends on the upstream's own build, configuration or patches is offered for review, never applied by itself | Forks of one project differ in a few places and share the rest, and reviewing a statement that holds everywhere again in every fork is work that changes nothing |
| REQ-90 | A correction may name a package, the source it was matched through, and the source paths the package is built from, and then answers every issue matched that way whose record lists only files outside those paths, including issues published later | A binary built from a large source such as the kernel inherits every issue the source collects; the files an issue's record names are what separate a fault in the binary from one elsewhere in the source |
| REQ-93 | A component matched by its name in the National Vulnerability Database is also matched, without anybody configuring it, under every other name there that shares its source repository, or that the database records as mostly replaced by it or as having mostly replaced it, and a finding states the name it was matched under | The database files one product under several names, and a component matched under one misses the issues filed only under another, with nothing to say so: 35 of curl's are filed only under libcurl |
| REQ-94 | A correction may name a component and another name it was matched under, and then answers every issue in that product matched only under that name, including issues published later, and is not bounded | One repository can hold separate products, such as a client and its server, and a wrong name brings every issue filed under it, so answering them one at a time never ends |

### 3.7 Ranking and deadlines

| # | Requirement | Why |
|---|---|---|
| REQ-32 | Findings are ordered by one urgency, worked out from an incident recorded in this product, severity, known exploitation in the world, exploitation likelihood, and whether the component reaches customers | Severity alone puts every critical in one bucket, and one image produces 335,021 findings (REQ-57) — so "look at the criticals first" names a population too large to order by hand. Somebody recording that this product was attacked through an issue outranks every signal that came from a feed |
| REQ-33 | Every finding at or above its product's minimum severity carries a deadline set by policy from its urgency, counted from when it was first seen here — or, for a flaw recorded in our own product, from when it was first given a severity, on windows of its own, because its fix has to be written rather than taken from upstream. Being overdue is reported, never acted on automatically | Dates people can edit per item are dates that mean nothing, a flaw nobody has rated yet has no urgency to set one from, and a window sized for applying a published fix is one a fix that has to be developed misses every time |

### 3.8 Remediation

| # | Requirement | Why |
|---|---|---|
| REQ-34 | Work is assigned to a person or to a team. A team queue is picked out of rather than held, and work nobody holds is given to a team by an assignment rule — a human assignment always wins | Ownership by a person cannot express a queue, and one rule naming a source package covers every binary built from it |
| REQ-35 | A fix is declared as the set of branches and tags it targets, and resolution is computed from later scans rather than declared | "Done" that nobody verified is the thing every tracker gets wrong |
| REQ-36 | Hand-off to an external tracker is optional, off by default, and configured separately for public and private | This does not replace anybody's issue tracker |

### 3.9 Disclosure and publication

| # | Requirement | Why |
|---|---|---|
| REQ-37 | A flaw recorded here starts undisclosed. One an outside party reported carries a disclosure date, defaulting to 90 days from when the report was received; one found here carries none unless a report from outside is ruled a duplicate of it, which dates it from that report. Reaching it escalates rather than publishing | The reporter has a publication scheduled; ours is the clock that has to keep up, and a flaw nobody outside knows about has no such schedule |
| REQ-38 | Moving a disclosure date needs a reason and, past a threshold, approval — and it is raised before the date rather than on it. Bringing a date forward is recorded as its own act, never as an extension in reverse | An extension nobody can agree to in time is an approval in name only, and an embargo shortened because it leaked is a different event from one extended because the fix slipped |
| REQ-39 | An advisory is published about flaws in our own product, as a machine-readable document. A VEX document is generated per build from approved dismissals and from the patches the build declares, and a second document beside it adds what suppliers state about their own products, in their name. Where an operator turns it on for a product, they are served to anybody, read-only, as a standard provider that other tools find for themselves. Only what somebody decided is published: that a finding is not affected, is fixed, or is affected. The operator may limit it to the first two. A component nobody has judged gets no statement, and an undisclosed flaw is never published | Known issues in shipped third-party components are tracked and fixed, not published about — but VEX is precisely the document for them, and it does not drift from prose nobody regenerates |
| REQ-40 | When an undisclosed finding is disclosed, the whole record goes public — comments, decisions, actors | People writing in the record have to know that from the first word |

### 3.10 Access and permissions

| # | Requirement | Why |
|---|---|---|
| REQ-41 | Sign-in is federated — any OpenID Connect provider or GitHub — with **one provider configured at a time**, and a header set by a trusted proxy is accepted alone or beside it, and **a person is one identity: a username, never a username scoped by the path it arrived on**. **No account is created for anybody nothing granted access to in advance**. Where roles are derived from identity-provider groups, the mapping is set in configuration and nowhere else, and is that advance grant, and a record is written for somebody it covers on their first arrival; somebody in no mapped group is refused exactly as a stranger is. Roles come from groups or from grants, deployment-wide, never both modes at once | Access is granted in advance or not at all, and a hybrid is a permission nobody can explain the source of. Stated as "never on any path" it read as forbidding the one path where the advance grant is a mapping rather than a row, which is the mode's whole shape. Scoping an identity by the path it arrived on made one human two accounts: administration granted to one while the other was the one being signed in as, and one person able to be both the proposer and the approver of a dismissal, which REQ-24 forbids with no override. The mapping decides who holds every role in the deployment, so it is changed the way the deployment is, and nothing running can widen it |
| REQ-42 | Roles are granted per product, or across every product as one standing grant that covers products declared afterwards; administration is global. A product somebody holds no role on is invisible to them: not listed, not counted | A product name is itself information. A security team holds the same role across the estate, and issuing that one product at a time leaves every new product a permissions sweep across everybody — work that is silently half done |
| REQ-43 | Every finding carries a visibility, enforced in the data-access layer with a required subject — counts, aggregates, search and exports included. One person can be brought into one undisclosed case without being granted the product | Enforcement per handler is enforcement that is missing somewhere. The alternative to a per-case grant is granting the whole product to get one opinion |
| REQ-44 | Machine credentials are their own subject type: scoped, ingest-only, rotatable, and able to read back only what was filed on the builds they may send to | A CI pipeline holding a person's rights is a person's rights on a build server |
| REQ-45 | Losing a role hands back the work it carried. We cannot detect that somebody has left, and say so | An identity provider never tells us an account was disabled, and somebody who left never signs in again |

### 3.11 Notifications

| # | Requirement | Why |
|---|---|---|
| REQ-46 | What is said is composed once for every channel, each kind of channel sits behind one interface, and delivery is queued and retried. Email is required | A channel that drops a message about a critical is worse than no channel |
| REQ-47 | Immediate mail only for something a person must act on. Everything else is an opt-in digest | A tool that mails on every scan is a tool people filter to a folder |
| REQ-48 | Nothing leaving this deployment about an undisclosed finding carries detail — not the identifier, not the component, not the summary. That there is something, and a link | The channel is somebody else's infrastructure |
| REQ-49 | Operational alerts are their own category: condition-based ones clear themselves, event-based ones are acknowledged, and each goes to somebody who may read what it names | An alert nobody can clear is an alert everybody ignores, and a notification is a read of the thing it names |
| REQ-80 | Chat carries every notification as it happens, and what reaches one recipient in the same minute arrives as one message | Chat is read as it arrives and mail is not, and a nightly scan sent one finding at a time is a channel people mute |
| REQ-81 | A channel narrower than the deployment says nothing about undisclosed work. That reaches a person directly, and only somebody who may read it | Nobody here can see who is in a chat channel, and a team is built to hold people of mixed clearance |

### 3.12 Reporting

| # | Requirement | Why |
|---|---|---|
| REQ-50 | Any list that can be read can be exported as a file, through the same visibility rules the list was read with | An export that skips the check is the leak |
| REQ-51 | Any two branches or tags can be compared — fixed, newly present, still present — in a form that goes into release notes | This is the question a release manager asks, and it is not only about adjacent releases |
| REQ-52 | The last upload per build is reportable: what is being scanned, when each artifact was last seen, and what has gone stale | A pipeline that quietly stopped uploading looks exactly like a product with no findings |
| REQ-53 | Dismissals, deadlines, approvals and how long triage is taking are reportable in their own right, including the exception report that should come back empty | An auditor's first question is which dismissals nobody agreed to |
| REQ-54 | Trends are plotted release over release for tags, and otherwise by calendar time or by the build time each inventory states, each upload counted as of its latest scan. A trend by build time counts a finding from the later of that build time and the earlier of its issue's publication date and when it was first seen here, or from the build time where the issue has none, so an issue disclosed after a build was made arrives when it was disclosed. A trend counts each issue at a component as one identity, so an issue that leaves and comes back is returned and a build's first scan is a baseline rather than new work. A burndown projects from the best-fit rate the open count falls over every day the chart draws, closures that are no progress taken out, toward the floor of what is left with no fixed version, or toward zero where the reader turns the floor off, and where that pace is zero or less it gives no date and says the backlog is not converging | Tagged releases are frozen points, not a time series. Two inventories of one build sent close together show no change on a trend dated by scans, and dating a replaced one today would cost a scan each. Inventories uploaded long after they were built would otherwise show every later disclosure on their first day. Counted as arrivals, a first scan or the return of a broken upload buries the day's work. A line drawn to a date that never comes reads as a plan, and an issue nobody has fixed is not work this team can finish |
| REQ-77 | Reporting obligations are recorded, never computed. OpenPSIRT stores the facts a regulatory report needs — when something became known, what was known, who was told and when — and does not determine whether an obligation applies, when it falls due, or whether it was met. In particular, a vulnerability reported as exploited in the wild is not evidence that this deployment's product has been exploited; those are different facts and only the second is a reportable event | This is a general product deployed by organizations under different obligations, in different places, reading their own counsel. An interpretation encoded here is one every deployment inherits and none of them chose, and it is wrong for most of them the moment a rule is amended. What every deployment does need is the same: the facts, with the times they happened, in a form somebody can answer a regulator with |
| REQ-79 | Unmatched components are reportable: for each build, which components the scanner had no way to match, and why | A component nothing can match reports no findings, which looks exactly like a component that has none |
| REQ-87 | Security testing results are counted per testing method and are never added to dependency vulnerability counts | A rule at a place and an advisory at a component are different units, and one total would misstate both |
| REQ-91 | Charts can be built from a query language of this product's own, whose queries name measures, breakdowns and filters from a fixed catalog and are checked and translated by the server, which adds the reader's visibility; nobody writes SQL | SQL somebody writes skips the subject the data layer requires, runs on one engine, and is bounded by nothing |
| REQ-92 | Every count a chart draws can be opened as the list of what it counted, under the same filters and the reader's visibility | A chart showing a change without its cause cannot be acted on |
| REQ-95 | The components of a build are listed with the vendor and license stated for each, filtered, and exported as shown | Customers and legal teams ask what a release ships and under which licenses, and the inventory already holds the answer |

### 3.13 Interface

| # | Requirement | Why |
|---|---|---|
| REQ-55 | Every screen works on a phone. Small screens are for reading and responding, not bulk work | Approving something from a phone is the case that actually happens |
| REQ-56 | The dependency tree is browsable both ways: from a finding to where it sits, and from any node to the findings beneath it | "Where does this actually come from" is the first question about any finding |
| REQ-57 | The findings list is one row per issue at a component, with the occurrences under it, and it is the tool for building a batch | 335,021 rows for one image is not a list anybody reads |
| REQ-58 | One home page assembled from what the person holds, leading with the work, and one scope picker that narrows the whole interface. A screen that cannot answer at the chosen scope says so | Not a different landing page per role, and a narrowed page that claims to be the unnarrowed one is worse than a refusal |
| REQ-59 | Nothing a person typed is lost — not by a failed submission, a navigation, or an expired session | Losing a forty-line justification is how people stop writing them |
| REQ-60 | Labels are the conventional word for the thing, every count says what it counts, and every filter in force is visible and removable one at a time | A screen full of invented vocabulary is a screen people misread |

### 3.14 API

| # | Requirement | Why |
|---|---|---|
| REQ-61 | REST and JSON, with the OpenAPI document generated from the code and never hand-maintained. The web interface is a client of it, with no private endpoints | A hand-written specification drifts, and it keeps the interface from becoming privileged |
| REQ-62 | Every operation declares what it asks of a caller, and a gate refuses one that declares nothing | "Who may call this" should not be a question you read source code to answer |
| REQ-63 | Documentation is published, versioned, and built from the same specification the application serves. The application serves no documentation, and its only routes that need no sign-in are the security documents an operator chooses to publish | A route that needs no sign-in is one more thing to defend, so there is only one kind of it, and it is off until somebody turns it on |
| REQ-64 | Findings are answerable across every product a caller may see, and one page answers for an issue | "A critical just landed in openssl — which of our products ship an affected version" |
| REQ-65 | Markdown is what a person writes and what the API returns, with what each reference resolved to traveling beside it. A reference to a person or to an attached file is resolved; a vulnerability identifier is its own address and is not | An integrator can lay out markdown; resolving a mention needs data and checks they do not hold. An identifier needs neither, so resolving one would be work done on their behalf that they can do without asking |
| REQ-86 | The path build pipelines upload an inventory to, and the path they read its changes from, keep answering at the address they had before the paths were renamed, with no removal planned | Pipelines are the one integration in use, and a rename that breaks every build's upload costs more than an alias does |

### 3.15 Security

| # | Requirement | Why |
|---|---|---|
| REQ-66 | Untrusted input never becomes SQL, markup or a filesystem path. Values are parameterized, identifiers come from an allowlist, and text a scan file supplied is never rendered | A placeholder cannot bind a column name, so a sort column from a query parameter is the live hole. A scan file is a third party's data rendered to staff who hold the most access |
| REQ-67 | Markdown a person writes is policed on the server at submission, before storage: no raw HTML, restricted link schemes, and nothing fetched from anywhere when it renders | A rendered document that fetches a remote image leaks who read it and when |
| REQ-68 | Credentials are stored hashed, shown once, and never logged at any level | A credential this deployment can read back is one an operator, a backup, a support session and anybody who reaches a log already holds. Shown once is what makes the hash honest: a value that can be recovered was never really hashed, it was merely stored twice |
| REQ-69 | Ingest is bounded — file size, nesting depth, component count — and every written field is length-bounded. Where a document chooses the host, as a supplier's description or a patch link does, the request reaches nothing inside this network and no host an administrator excluded. Every other outbound request goes only to a host an administrator configured or the application names | A scan file is hostile input, and the deployment sits inside somebody's network |
| REQ-70 | Attachments are stored outside the database, in no public bucket, and every fetch is authorized against the issue or the report the file hangs off before any URL is issued | A signed URL issued before the check is the check not happening |

### 3.16 Data and operations

| # | Requirement | Why |
|---|---|---|
| REQ-71 | Four database engines are supported and tested: PostgreSQL, MySQL, MariaDB, and SQLite for development | An operator runs this against whatever they already have. A skipped engine passes, so all four run in CI |
| REQ-72 | The application creates and migrates its own schema at startup, with one instance migrating at a time and no instance serving while it does, and only forward: going back to an earlier release is restoring the backup taken before the upgrade, and a database a later release upgraded is refused | An operator should not have to run a migration step to get a working deployment. An answer read from a schema partway through a change cannot be trusted, so an upgrade is an outage for as long as its migrations take. A way down for every schema change is written and tested for a case nobody uses, and a backup restores exactly on every engine |
| REQ-73 | High-volume history ages out by dropping partitions, exported before it goes | Large deletes on a table this size are an outage |
| REQ-74 | Nothing is made faster until it is measured slow. No cache, precomputed total or refresh job without a measurement behind it | A stale answer is a cost paid up front for a benefit nobody has demonstrated, and it brings invalidation, drift, and a number that is wrong in a way nothing reports |
| REQ-75 | Static analysis, vulnerability scanning, dependency review, secret scanning and the license check gate every change, and every finding reproduces locally with one documented command. A change is failed for a vulnerability it introduces, and one already present on the branch it targets is reported without failing it | A gate that cannot be reproduced locally is a gate people learn to re-run until it passes, and a gate that fails a change for something it did not do is one people learn to override |

---

## 4. Out of scope

| | |
|---|---|
| Generating SBOMs | We ingest them |
| A portal that vulnerability reporters submit to | A flaw somebody reports is recorded by hand, with who reported it and when (REQ-19) |
| Deploying fixes | Remediation is tracked (REQ-35); nothing ships from here |
| Customer-facing status pages | This application does not host a status page or a disclosure page. It serves the security documents it writes, read-only, where an operator turns that on, and nothing else that needs no sign-in |
| License policy and legal analysis of SBOM contents | Adjacent, and likely to be asked for. Noted, not built |
| Replacing an issue tracker | Hand-off is optional and configured (REQ-36) |
| Multi-tenancy | One deployment serves one organization. Isolation by having no shared boundary is stronger than isolation by remembering a filter — and the filter would live where reports, aggregates and exports do |

---

## 5. Rejected

Asked for, and deliberately not built.

| Rejected | Why |
|---|---|
| **Hiding a finding from a count by anything but a decision** | A preference that changes a number makes "312 open criticals" depend on who is looking, and lets a metric improve by editing a filter. A filter narrows a list, rides in the URL, and reports what it hid (REQ-30) |
| **Dismissing everything under a container in one action** | One sentence answering a thousand findings is the shape that makes a dismissal unreadable afterwards, and what is true of a container is rarely true of everything in it. Triage cost is answered at axes where the claim stays honest (REQ-26, REQ-27) |
| **A pass/fail gate in the build pipeline** | An upload answers before the documents are parsed, and what a scan reports depends on what the vulnerability database knows that day rather than on what the commit changed — so the same commit passes today and fails tomorrow. That is the property that makes a gate get switched off. A build that introduced a known-exploited critical tells somebody instead (REQ-49) |
| **SSVC as a vocabulary over the ranking** | This tool's audience asks for CSAF, VEX, CVSS and exploitation data. Adopting a named framework is a standing commitment to track it as it revises |
| **Detecting abandoned dependencies to explain a finding with no fix** | Measured on a real image: of 1,125 findings with no fix, 1,113 are distribution packages. The maintainer is Debian, which is not dead |
| **"Contained another way" as an outcome of its own** | Already sayable as not-applicable with the standard justification for existing mitigations. VEX puts this distinction in the justification rather than the status |
| **Versions inside the identity of an occurrence** | The top-level version changes every build, so every decision would lapse nightly |
| **Backport tracking through pull requests tagged with a target branch** | Assumes commit and pull-request linkage we do not have. The same picture is derived from scans (REQ-35) |
| **A reverse proxy at the ingress as the only sign-in** | Works in Kubernetes, does not travel to self-hosted or local development |
