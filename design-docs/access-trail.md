# Administration trail

The record of every administrative change, which writes leave a row, and the
secrets nothing records or logs.

Satisfies REQ-22, REQ-68.

## Contents

- [The administration trail](#the-administration-trail)
- [Secrets and logs](#secrets-and-logs)
- [Limits](#limits)

## The administration trail

An administrative change records who, what, before, after and when (REQ-22):
settings, role grants and withdrawals, assignment rules, end-of-life dates, the
minimum severity, credentials, accounts, teams, who is on a case, and the names
an issue answers to. The deadline policy, the minimum severity and end-of-life
dates each rewrite what the tool reports, so their record is evidence.

| Rule | Reason |
|---|---|
| Both values are kept, and absent is not empty | |
| A move is recorded from the value the write replaced, as that write answers it | A separate read lets two concurrent writers both record the original |
| Recorded in the request, where the actor is known | The walk catches a route that forgets (§ Recorded writes) |
| Every row names its actor: a person, configuration, a merge, or an upgrade; only a person's row names a person | |
| Configuration records only naming and unnaming administrators in `OPENPSIRT_BOOTSTRAP_ADMINS`, adding and removing group mappings in `OPENPSIRT_GROUP_ROLES`, and setting where roles come from to match; a start naming the same people records nothing | |
| A merge records only a rating claim it withdrew or an incident it cleared because another stood in its place in the same product | `design-docs/findings-issues.md` § Merged issues |
| An upgrade is the one to v0.5.0, recording only a key withdrawn because another holds its folded name, or a token withdrawn because another of its owner's does; no migration this tree carries writes one | |
| The record is written in the transaction making the change, and a failure to record fails the change with a refusal saying it was not made | A retry then changes nothing twice |
| What follows the change is outside it: deactivation ends sessions inside, and hands work back after it commits, bounded by what they held, never by the request | Ending sessions is what deactivation means |
| A grant and its withdrawal are recorded alike, minting a credential included | |
| A setting, or a product's or release's policy or repositories, stated as it already stands leaves no row | A row per request says it changed on every save of an unchanged form |
| A person recorded with administration or audit records each from not held, beside the row recording them; recorded again, each records only where it moved | An access review reads the trail for who was made an administrator |
| A revocation that matched nothing leaves no row and is refused as not found: a grant, an estate grant, a removed group mapping, a team membership, a place on a case, a personal token, a pipeline key, a pinned identifier | Read as a withdrawal, it hands back work for a role never held |
| Never the secret, and never the whole address: what a credential may send, and a destination's host | For Slack and Teams the address is the credential |
| **What a change is about is composed from the names it resolved to** | History is read by stored identity, and a typed path segment is unbounded; an issue resolves through its first 191 runes |
| The recorder bounds what it writes to the column | A backstop: an overlong value would refuse the act |
| A change against one product is about the name and the product joined by " on ": a grant, an estate grant as "on every product", and a group mapping. The trail builds the first two; a mapping names itself, held to the same shape by a test | A person's history matches that shape |
| A person's role history is the rows about their identity alone and beside a product, without the group mappings configuration records | A group's name shares the column with an identity, and a group named as somebody is would report its mappings as their roles |
| **It is read over a period, and leaves as a file**; asked for no period, it answers about everything | An access review covers a certificate's stretch |
| The file's open end is the moment it was asked for, said as that moment | A change recorded while the file is written lies outside the period, so no page repeats a row |
| On screen it grows to two hundred rows, newest first, and past that says the file holds every one; a larger page is refused | |

### Recorded writes

Every write the server registers is one of two kinds, and the walk fails one
that is neither.

| Kind | Writes |
|---|---|
| **Leaves a row** | Anything changing what somebody may reach, what the deployment is set to, or what a later scan will mean: grants and group mappings, credentials minted and withdrawn, accounts, teams, assignment rules, support dates, the minimum severity, destinations, who is on a case, another name for an issue |
| **Leaves none, deliberately** | A triage decision and the argument around it, which is the decision record (REQ-22); an act already recorded with actor and moment on what it changed, such as editing a report, recording a message to or from its reporter, assigning it, or uploading an attachment; one person's own notifications, saved filters, mail and session; declaring what exists in the catalog; operating the queue; a read sent as a POST because its question is a tree or a document: inspecting an upstream, a chart query. A declaration bringing back something retired, or filling in what a tag was cut from, leaves the row retiring or setting it would, in the same transaction |

| Rule | Reason |
|---|---|
| The second list carries a reason per route, never a count | Absorbing a route there instead of recording it is the failure the walk shows |
| The walk reads the operations the server registered, and its driving half exercises each trailed route and reads the row back | |

## Secrets and logs

Connection strings are redacted, and credentials and tokens are never written at
any level (REQ-68). A URL is redacted where it is formatted, never where it is
logged.

| Rule | Reason |
|---|---|
| A password parameter in the query is redacted pair by pair, as written | The query parser drops a pair it cannot decode |
| A server URL whose user information spilled past its authority, with a fragment, or with no `//` after the scheme, is refused | A password with an unescaped `/`, `?` or `#` parses split where redaction does not look (§ Spilled user information) |
| Every error from opening a connection has each spelling of each credential taken out | A driver redacts user information only |
| A PostgreSQL connection string reaches the driver with each `@` in its query escaped | The driver's error masks up to the last `@` |
| A refusal names the scheme, the host and the kind of fault, and asks for percent-encoding | The parser's own message quotes the URL |
| The host is named only where one `@` with no `=` or `&` before it, or none, says where it begins, and only when it is shaped like a host | |
| The upgrade rehearsal reads a named server's URL from the environment, and passes it and its own server's password to its containers through the environment | An argument is readable by every local user and logged |
| A URL the parser refuses is judged by the database package before any other parser reads it | Other parsers quote it |
| Every configured address is shown through one redaction rule: the database server, the object store endpoint, the published directory, the deployment address, the chat server and the identity provider's issuer | |
| A spilled address is refused at startup as the object store endpoint, the published directory, the deployment address, the chat server and the identity provider's issuer; by the upload client as its deployment's address; and as a webhook destination or an upstream an administrator names | The client would be pointed at part of the password |
| Redaction replaces the password, every query value carrying a credential, and the fragment; in a deployment, directory, chat server or issuer address it replaces a lone user name too | A presigned object store address carries its signature and session token in the query. Those four addresses carry no user, so a name there is a token |
| A refused address with no `//` after its scheme shows nothing up to its last `@`, cut before any part of it is read. It is not shown at all where the text after that `@` reads differently with credentials hidden, since the `@` may then sit in a hidden query value or fragment, or where the parser cannot read it | `admin:hunter2@psirt.example.com` parses with the scheme `admin`; `bot:1234?password=x@host` is a password cut at `?` and `db:5432?password=p@ss` a query password, and either side of their `@` may be secret |
| An address with no user information and a port or a bare `:`, whose query holds an `@` that is no spill, is not shown, by either the rule for written text or the rule for a parsed address | `https://bot:1234?password=x@host` and `https://bot:1234/abcd?password=y@host` are a password cut at `?` or `/`, or a query password holding an `@`; either way part of a secret stands on each side |
| An address whose user information spilled shows nothing between its `//` and its last `@` | Part of the password parses as the host |
| What follows the last `@` is shown only where it is a host and port; otherwise nothing of the address is | It may be the rest of a query, secrets included |
| A spilled address is not shown where its last `@` sits in a credential's value, in a fragment after a query, or in a query value or fragment after an authority with a user, a path or no port | What follows that `@` is the rest of a secret |

### Spilled user information

User information spilled past its authority where an address carries one of
these signs.

| Sign | Reason |
|---|---|
| An `@` in the path or in a query parameter's name | The rest of a user name and password cut at `/` or `?`; `https://bot:1234/rest@host` parses with the host `bot:1234` |
| An `@` in the fragment | The rest of a password cut at `#` |
| An `@` in a query parameter's value, under every condition below | The rest of a password cut at `?` |

| Condition on a query value | Reason |
|---|---|
| The address has no user information and no path | Only an authority ending at `?` leaves the rest of a password in the query |
| The host has a port, or ends in `:` | The port is the start of the password |
| The parameter names neither a user nor a credential | Drivers read both from the query, so `?user=app@corp` is accepted |
| A host follows the query's last `@` | |

## Limits

| Limit | Detail |
|---|---|
| The trail records what the application does | A hand edit of the database leaves no row; the database is trusted (REQ-22) |
