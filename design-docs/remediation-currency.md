# Upstream currency

The newest version a public package index states for a component this
deployment builds, the newest version a Debian package's own third-party apt
repository lists, the names never sent, and the report of what has no answer.

Satisfies REQ-31, REQ-42, REQ-66, REQ-69.

## Contents

- [Currency pass](#currency-pass)
- [Indexes asked](#indexes-asked)
- [Apt repositories](#apt-repositories)
- [Answer classes](#answer-classes)
- [Names held back](#names-held-back)
- [Unanswered components](#unanswered-components)
- [Limits](#limits)

## Currency pass

Off unless an administrator turns it on. A request carries one component's name
and nothing else, no version, build or product, to a public index that records
every request.

| Rule | Reason |
|---|---|
| One replica asks, under a lease | The pace, two hundred components a pass a quarter of a second apart, is a rate per deployment on services somebody else runs |
| The lease is renewed every twenty-five components or once half of it has gone, whichever is first | A component is one request to most indexes, two to Maven Central and up to five to nuget.org, so a slow index outlasts a lease renewed by count alone and a second replica starts asking |
| A pass that has lost the lease stops | |
| An index that fails is asked once a pass; its components stay due and the window is read again without that ecosystem | Otherwise an index egress cannot reach fills every window |
| The candidates are built from the ecosystems with an index, never from its complement, and the Debian packages a build states an apt repository for | Otherwise an unaskable ecosystem is recorded empty, spending a slot: an image with ten thousand distribution packages spent fifty passes writing nothing |
| A distribution's own package is not asked about | The distribution is the maintainer, and its release date says nothing about the software inside. A Debian package from a third-party apt repository is asked about in that repository's index (§ Apt repositories) |
| The candidates are components some build still carries; one no build carries keeps its last answer | The report of names with no answer reads the same set |
| A package is asked once a pass, however many of its versions are stored | |
| The window takes the never-asked first | |

## Indexes asked

| Ecosystem | Index | The newest version |
|---|---|---|
| Go | The module proxy | What it answers as latest, with its time |
| npm | The npm registry | The `latest` tag, dated from the full document where it comes back |
| PyPI | pypi.org | The version it names, dated by its earliest file |
| Cargo | crates.io | The newest stable version, else the newest |
| Maven | Maven Central's repository | The furthest release its metadata lists by the Maven ordering, else the furthest pre-release; dated by when the repository last modified that version's project document |
| NuGet | nuget.org's registration | The furthest listed release by the NuGet ordering, else the furthest listed pre-release; dated by publication |

| Rule | Reason |
|---|---|
| An index listing every version is read with the ecosystem's ordering (`design-docs/remediation-versions.md`) | Maven Central's metadata calls the last publication "release": 3.0.0-beta3 for log4j-core while 2.26.1 was the newest release |
| A pre-release is offered only where a package has published nothing else | |
| A Maven version marked preview, pre, ea, eap or dev is a pre-release; the Maven ordering is left as it is | Maven orders those words above the release, and publishers use them for versions ahead of one |
| An unlisted NuGet version is passed over | Its owner withdrew it; nuget.org dates it to 1900 |
| A paged NuGet registration is read from its newest page back, at most four pages | The answer is usually on the last page; the bound caps a package whose newest pages are all pre-releases |
| Where the bound stops the walk with no release, the package is recorded as asked with no version | A release may sit on an unread page |
| A page is read only from the registration it came from | A page named elsewhere, or an address with a dot segment, is not followed |
| A Maven group or artifact that is empty, `.` or `..` is recorded as unaskable, never asked | It names another place in the repository |
| A package identifier whose path holds a segment that is empty, `.` or `..`, decoded, names nothing to ask, in every ecosystem | A server resolving it answers about another package |
| A PyPI name is asked as PyPI spells it: lower case, each run of hyphens, underscores and dots one hyphen | Otherwise the index redirects, and the client follows no redirect |

## Apt repositories

A Debian package installed from a third-party apt repository, such as Docker's,
is asked about in that repository's own index (REQ-31). The answer is the fix a
finding waiting on the package has to take (`design-docs/findings-installed.md`
§ Judgment at an occurrence).

| Rule | Reason |
|---|---|
| The repository is the one a build states for the package: a CycloneDX `distribution` reference with the suite and component as its comment, `{"type":"distribution","url":"https://download.docker.com/linux/debian","comment":"bookworm/stable"}` (`design-docs/ingest-formats.md` § Format spellings) | A producer states one on each package a third-party repository installed; Debian's own packages and a download from a release page state none |
| It is held on the build's node, never on the component, without a credential | One build's statement of where its copy came from is not another's, and identity is derived from content (REQ-08) |
| A component several builds state a repository for is asked about at the newest open node's | |
| The architecture is the package identifier's `arch` qualifier, else the architecture after a space in the comment, `bookworm/stable amd64`, where the producer states one, else none | The index is per architecture; the qualifier is the standard place, and a producer that writes none may still know which index held the version |
| A comment of any other shape than `suite/component` or `suite/component arch` states no architecture, and is never refused for it | The second word is an addition to the suite, read only where present |
| An index is read as `dists/<suite>/<component>/binary-<arch>/Packages.gz`, else `Packages`, under the repository's address | |
| A package stating its architecture is read from that architecture's index, else from `binary-all` where that index does not list it; where both list it, its own architecture's version stands | `binary-all` holds what is the same on every architecture, and some repositories list such a package nowhere else |
| A package stating no architecture is read from every architecture the suite's `Release` file lists, else its `InRelease`, and from `binary-all` |
| A 404 or a 403 on `binary-all`, or on `Release` before `InRelease` is asked, is the file being absent | Both are asked on the chance they exist, and a host serving from an object store answers 403 for a missing file | The image's architecture is unknown, so every index it could have come from is read |
| A package of architecture `all` is read as one stating none, and from `binary-all` alone where the suite serves no `Release` file | A repository may list it under each architecture and serve no `binary-all` |
| Read from several indexes, the version is the lowest of each listing index's newest | Every architecture has that version or a later one, so a newer version exists wherever the image runs; an index not listing the package is passed over |
| A package stating no architecture in a suite serving no `Release` file, or one listing no architecture, is asked with no version, and no index is read | Nothing says which index to read |
| Refused before anything is sent, and reported as unreadable: an address that is not absolute https with a host, or carries a user, a query or a fragment; a dot segment; a suite or component segment outside letters, digits and `._+~-`; a flat repository; an architecture outside those characters; a name Debian would not give a package | Each names another place, or none |
| One index, and one suite's `Release` file, is read at most once a pass, however many of its packages are due | |
| A request names the repository's address, suite, component and architecture, or the address and suite for a `Release` file, and no package | The index lists every package; which ones a build holds never leaves |
| The newest version of a package is the furthest its index lists by the Debian ordering (`design-docs/remediation-versions.md`); a stanza naming no valid package or version is passed over | |
| Recorded with no date | An index dates nothing |
| A package its index does not list, or a repository serving no index, is asked with no version; a refused redirect, an excluded or inside address and a document past a bound are refusals that repeat | § Answer classes |
| A repository having a bad day leaves its packages due, and the window is read again without the packages an open node states that repository and suite for, as an index failing leaves its ecosystem | Every repository is its own host, so one failing leaves the others asked |
| Read only where the pass is turned on | One switch for every question this deployment asks outside it |

### Index fetches

| Rule | Reason |
|---|---|
| The host is one an inventory chose, so the request reaches nothing inside this network or on the administrator's excluded list, checked at connect time on the resolved address (REQ-69) | The client every document-chosen host is fetched through (`design-docs/access-signin.md` § Outbound provider fetches) |
| https only, the https port only, no user in the address, no redirect followed | |
| Two minutes for the whole fetch | |
| At most 128 MB read, compressed, and 128 MB again decompressed; a document past either is refused, never read cut short | Debian's own main component for amd64 is about 65,000 packages in some 60 MB |
| A line longer than 64 KB, or more than 200,000 distinct packages, refuses the index | |
| At most 4 MB of a `Release` file is read; more than 16 architectures, or one outside letters, digits and `._+~-`, refuses it | Debian's own lists nine, in some 200 KB that is almost all checksums |
| Only a `Release` file's `Architectures` field is read, less `all` | `binary-all` is read whatever the field says |
| Only each stanza's `Package` and `Version` fields are read, each at the start of its own line | Every other field, continuation lines included, is a third party's text nothing reads (REQ-66) |
| A version the Debian ordering refuses, one past 4,096 bytes or holding a character Debian versions never hold among them, is passed over | What is stored is a version, never a third party's text |

## Answer classes

| Answer | Recorded | Reason |
|---|---|---|
| A version | Yes | |
| The index has never heard of it | Asked, with no version | A private module or a vendored fork, neither a fault |
| A refusal the index will repeat | Asked, with no version | A package withdrawn, a region blocked, a name no request can carry, an unreadable document, a status other than a bad day's, a refused redirect |
| A bad day: too many requests, the index unwell, or no answer | Nothing | It stays due and the next pass asks again |

| Rule | Reason |
|---|---|
| Everything that is not a bad day is recorded | An unrecorded repeating refusal holds the head of every later pass for ever |
| A Maven project document failing as a bad day fails the whole answer | |
| Where npm's full document is refused and the abbreviated one falls into a bad day, the answer is the bad day | |
| A previous answer is never overwritten by an empty one | Not-found also answers a renamed package and some transient conditions, and would leave the hole for a month |
| A version answered with no date keeps the date held while the version is unmoved | npm's abbreviated document and a missing Maven project document answer the version alone |
| A name an asker refuses before sending is reported as unreadable, read from the one table of askers | It was never sent |

## Names held back

A name this deployment calls its own is never sent. Three sources, unioned:

| Source | Yields |
|---|---|
| The namespace this deployment publishes under, already required for CSAF and VEX | The host, the host reversed (a Maven group or Java package), and each label short of the top-level domain; under a forge host (github.com, gitlab.com, bitbucket.org, sourceforge.net), the account its path names, past a word such as `orgs` or `projects` in front of it, and nothing of the host |
| What each build declared itself to be, read from the scan record | The account, scope or group beside the name, and for a Go module path the account after its host, whatever suffix, subdirectory or forge group follows. A root is the product built here. The component standing for the product is stored by name alone, so the record is the source |
| What the deployment stated | Whatever else an operator named |

| Rule | Reason |
|---|---|
| A name is matched a part at a time, exactly or followed by a separator | Anywhere in the string over-matches; only exactly misses the family of names an organization publishes |
| A name without a dot is matched against each dotted part too | `com.skunkworks` never begins with `skunkworks` |
| The segment beside the package's name is taken, never the whole namespace | A forge host is shared by everybody |
| Nothing is derived from the root's own name | A product called "core" would hold back every package starting so |
| A label naming a kind of registration is dropped, from a closed handful | Under a second-level registration the generic part is nobody's name |
| Biased toward holding back, and it says what it held | Over-excluding shows on screen and in the report; under-excluding sends a name nobody can take back |
| A held-back component is recorded as though asked | Unrecorded, it holds the head of every pass |
| Anything an index said about a held-back name is dropped | Kept, the version never refreshes, the component never reaches the report, and the row goes stale in a day rather than in thirty, spending a slot daily |
| A name a reader may not be told is not in the list the report carries, though classification runs against every root | A label derived from a root names a product's scope (REQ-42), and a name never sent must not read as sent |
| Identifiers are taken newest first | A nightly build states a new identifier each night; unordered, two callers derive different sets and a name held back yesterday goes out today |
| The roots are read per pass, the other sources at startup | A product declared this morning must not leave this afternoon |

## Unanswered components

One report: what was held back says what the default costs, and what no index
knew is the list an operator reads to decide what else to hold back. A name
promoted from the second appears in the first afterwards.

| Why there is no answer | Meaning |
|---|---|
| It is ours | Never sent. The names matched against travel with the report |
| Not known, or refused | Sent, with no version back; the two are one row |
| The identifier cannot be read | Nothing turns it into a request. Kept apart because it is a fault in an accepted document, meaningless on the list of names to hold back |

| Rule | Reason |
|---|---|
| The classification is derived at read time | Held-back and unknown names are recorded alike, and the report follows a change to the list at once, not after a month of backoff |
| A component the pass has not reached is not on it | A first day's backlog is not index failure |
| Narrowed to the products the reader may read | Package identifiers say what products are made of (REQ-42) |

## Limits

| Rule | Reason |
|---|---|
| Holding back is a better default, never a control | Certainty about what leaves needs the feature off, which is how it ships |
| An apt repository's signature is not verified | The `Release` and `InRelease` files are read only for their architectures, and nothing here holds a third-party repository's key. An index served over https by the host the inventory names is taken as what that host lists |
| A repository reached over plain http is not read | Without a signature checked, https is all that ties the index to the host |
| An index compressed with xz alone is not read | The repository's `Packages.gz` or `Packages` is; reading xz needs a dependency |
| A package stating no architecture takes the lowest newest version across its suite's architectures | Where one architecture is released ahead, its newer version is not the fix to take until every architecture has it; most flaws are not of one architecture |
| A flat repository is not read | It has no component and no `dists` tree |
| An answer reaches a finding at the build's next scan | The judgment is written by the run applying a scan (`design-docs/findings-installed.md` § Representation) |
| A newer version is assumed to fix what waits on the package | The index says nothing of issues; REQ-31 makes a newer version the fix to take, and the next scan says which was true |
