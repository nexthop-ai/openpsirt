# Components

What a component is, how its identity is derived, how a request names one, and
what is kept when a build describes it twice.

Satisfies REQ-08, REQ-17, REQ-18, REQ-25, REQ-89.

## Contents

- [Component identity](#component-identity)
- [The identifying name](#the-identifying-name)
- [Upstream name and version](#upstream-name-and-version)
- [The fold](#the-fold)
- [Duplicate descriptions](#duplicate-descriptions)
- [Limits](#limits)

## Component identity

A component is a package at a version, or a container image by its name: one
row however many products ship it. Identity is derived from content (REQ-08):
the package identifier where the producer emits one, name and version otherwise,
hashed to a fixed width.

| Rule | Reason |
|---|---|
| Identifiers the file supplies are not used | They are not stable between builds or producers, and a moving identity takes its decisions with it |
| The two bases are hashed apart, each marked with which it is | A component named `pkg:npm/lodash` at `4.17.22` with no identifier is otherwise the real package's row |
| No byte inside a name or a version moves anything across: a name is prefixed with its length | Joined by `@`, the name `a@b` at `c` is `a` at `b@c`, and JSON can spell any byte, a null included |
| A package identifier is read for what it says: escapes decoded, the ecosystem lowercased, the qualifiers excluded | On a public switch image 8,374 described components named 7,858 packages, every collision one package described with and without qualifiers |
| Slashes after the `pkg` scheme are dropped | The specification has a parser ignore them, so `pkg://deb/debian/curl` is `pkg:deb/debian/curl` |
| Each path segment is decoded on its own, and a slash or percent sign it decodes to stays escaped | `pkg:npm/a%2Fb`, the package `a/b`, is not `pkg:npm/a/b`, the package `b` in the namespace `a` |
| An identifier stating no version keeps the version field in identity | It names the package, and every version of `pkg:generic/foo` is otherwise one component |
| A scanner's report reaches the component whose description the build gave the scanner, by that description's identity as read now as well as by the identity the component is stored under, which wins where the two meet | A component stored under an earlier reading keeps that identity until its build's inventory arrives again; a tag's never does, and its nightly scan would close every finding on the component as unexplained and place none |
| Architecture is among the qualifiers excluded | It is already the variant |
| A component keeps the name its first inventory gave it, and every name it goes by is a row of its own beside it, folded: its own, and the name its package identifier gives, decoded, where that differs. Written with the component and never changed | A later inventory may call the component something else, and a statement is stored under the name its identifier gives. Each match stays one indexed equality on one column; matched by either of two columns of the component, the findings list narrowed by what was said took 8.7 s on PostgreSQL against 0.5 s (`design-docs/findings-measurements.md` § Statements matched by name) |
| One reduction, the identifier specification's, for every ecosystem | Nothing here knows which producer wrote a document |
| The row holds every text a producer states with surrounding space taken off: identifiers, name, version, source package and version, supplier and license | Identity already reads the name and version trimmed. MySQL and MariaDB ignore a trailing space in an equality and PostgreSQL, SQLite and the application do not, so an untrimmed version matches the decision keyed on it, trimmed, on two engines of four |
| A package identifier is stored with the slashes after its `pkg` scheme dropped, and a qualifier's address without its credential, query or fragment, on the row, the node, an image version and the scan's root identifier | A pipeline writes `vcs_url` and `download_url` with a token in them, and the identifier reaches every reader of the component. A qualifier holding an address that does not parse, or one written without a scheme that cannot be read as `design-docs/analysis-source.md` § Source links reads a remote, is dropped, since where its credential ends cannot be told, and so is a pair whose escapes do not decode; every pair after any of them goes too, since a credential holding a raw `&` runs on into them. A pair with no value, or whose key is not one the purl specification allows (ASCII letters, digits, `.`, `-` and `_`, not opening on a digit), is the rest of a value holding a raw `&`, so the pair before it and every pair from it on are dropped. An address escaped twice is read as decoded twice, since a reader decoding it again finds the credential. An address written without a scheme, as `repository_url` is, loses a user and password written before its host and everything from its query on. A user with no password on an ssh or scp-style address, such as `git`, is kept. The pairs after an address whose query is written in part unescaped are that query; they are not kept. A subpath holding an `@` is the rest of an address whose password holds a fragment mark, and is read as part of that address. A subpath is kept only after a walk of the qualifiers that dropped nothing for being unreadable or a query, and only where it decodes and holds no `=`, `@` or `?` once decoded; anything else may be an address's fragment or the rest of an address dropped. A fragment holding none of those cannot be told from a subpath and is kept. A stored identifier cleaned again is unchanged |

### Container images

Identified by name (REQ-08). The version a build states for an image is a tag, a
build stamp or a digest, new on every CI rebuild; SONiC stamps
`master.<build>-<commit>`.

| Producer shape | Read as an image |
|---|---|
| A package identifier of type `oci` or `docker` | Yes. SONiC, Trivy, apko |
| A package identifier of any other type | No, whatever the format calls it |
| No identifier, and a CycloneDX `container`, an SPDX 2 `CONTAINER` or an SPDX 3 `container` purpose | Yes |
| The document's own root | Already stored by name (`design-docs/data-model-graph.md` § The dependency graph) |

| Rule | Reason |
|---|---|
| An image is stored without its version, cut from the identifier and the version field alike | Its identity is the identifier with no version, the qualifiers dropped as for every component |
| The node's identifier is the build's with the version cut, qualifiers kept, rewritten in place when restated (§ Duplicate descriptions) | |
| A build stating one image name at more than one version holds no image by name and records no image version | One component is one node; each keeps its version in its identity. apko describes every layer as `image`, and a base image ships beside one built on it |
| A build stating the name once again moves it to the name, once | The version-identified node closes and the image's opens |
| Every other component keeps its version in its identity | An upgrade inside an image still supersedes its findings |
| The scanner is given an image as stored | Reports match back by identity, and the scanner matched nothing for `oci` (`design-docs/analytics-catalog.md` § Unmatched components) |
| The product a VEX statement names inside the build, and a component it is about, are named with the build's open image version | A product named with no version cannot be matched |
| A claim or statement naming an image at a version is placed against the version the build states now | The row carries none |

Identified by version and restamped nightly, a ten-build SONiC bench closed about
176,000 finding rows, opened 95,000 edges and wrote 120 to 140 MB of database a
night, with open findings flat.

#### Image versions

Beside the image's node: the format's version as stated, empty where none, and
the package identifier whole. One row per version, open across the scans that
stated it (`design-docs/data-model-graph.md` § History as intervals).

| Rule | Reason |
|---|---|
| A rebuilt image writes one version row and nothing else | |
| Restating the same version writes nothing | |
| A row closes when the build states something else, the image leaves, or the name is stated twice | |
| Recorded as given; nothing is derived from it or copies it | |

### Component references

A request names a component by name, narrowed where the name is not enough.

| Part | Needed where |
|---|---|
| Name | Always |
| Version | The build ships the name at more than one version |
| Ecosystem | A source repository and its package share a name and version |
| Namespace | One package under two namespaces: 170 names in one real switch image |

| Rule | Reason |
|---|---|
| The four parts are identity without the qualifiers | Every choice offered resolves one component |
| An empty part matches anything, except where the part before was named and exactly one match has nothing there, which the empty part then names | Such a choice is named only by leaving the part out. apko describes each package again as a directory with no identifier |
| A name matching several is refused with the choices, each carrying all four parts | |
| A name matching none is not found, looked up only once the request is authorized | |
| Where an issue is open at only one match, that one is taken | |
| Findings rows, tree nodes, rows of the tree of one's own work, steps of a way down, component packages, and the unassigned, late, disposed, blocking and decision lists carry ecosystem and namespace | A screen sends back what it was given |
| The finding and its reach, decision, assignment and labels, a component's neighbors, trend, open issues and decision about them, and a list narrowed beneath one, take all four and narrow alike | |

### Package identifier prefixes

A component set is chosen by a package identifier prefix: a whole package such
as `pkg:github/sonic-net/sonic-swss`, or a path such as `pkg:github/sonic-net/`
or `pkg:golang/github.com/sonic-net/`.

| Rule | Reason |
|---|---|
| A component's identifier is reduced as identity reduces it: version, qualifiers and subpath cut, escapes decoded, the type lowercased | The same package at every version and every qualifier is one choice |
| The typed prefix is reduced the same way, capitals ignored on both sides | A name people type matches regardless of capitals |
| A prefix ending on `/` takes every package under the path; any other takes that package alone | `pkg:golang/go.opentelemetry.io/otel` is a package of its own beside `otel/trace`, and `pkg:github/sonic-net/sonic-swss` takes neither `sonic-swss-common` nor a component with no identifier |
| The package is tested in the application on each row read. A statement reading components only to choose among them is narrowed by the prefix's type, bound and escaped | No stored column holds an identifier reduced and folded this way for a statement to compare |
| The burndown, a subtree started at a package and the findings list's package filter choose through this one rule | |
| Every read over the findings list's filter resolves the components its prefix chooses before the list is narrowed; narrowing an unresolved prefix is a programming error and fails the request | An unresolved choice reads as an empty one, and an empty list with nothing saying why is a wrong answer |
| A prefix with no `pkg:` scheme, or nothing past the type, is refused | |
| A bare name chooses by name, at any version, in every ecosystem | The answer names each ecosystem the name matched |

## The identifying name

A package whose name holds its own version is continued from one version to the
next under its name with that version taken out (REQ-89). Debian's kernel is
`linux-image-6.12.41+deb13-sonic-amd64-unsigned` at `6.12.41-1`, then
`linux-image-6.12.94+deb13-sonic-amd64-unsigned` at `6.12.94-1`: one package
moving. The component row's identity is unchanged; it holds the version, so
each version is a row of its own, and the identifying name is what joins them.

| Rule | Reason |
|---|---|
| The version taken out is the release: the version without what its distribution adds, by the ecosystem the package identifier names | The kernel's name holds `6.12.41`, never the revision `-1` |
| A name with no package identifier, or one naming an ecosystem with no rule below, has its release read as Debian and RPM shape one | SONiC states the common kernel headers at `6.12.41-1` under a `github` identifier naming a commit |
| Taken out only as a whole token: the end of the name, or a character that is neither a letter nor a digit, on each side | `libssl3` at `3.5.1` and `python3.11` at `3.11.2` hold an interface number, never their version |
| A dot with a digit past it is no boundary | `libsaibcm_dnx_15.2.0.0.0.0.16.2_amd64.deb` at `0.0.0` holds a placeholder inside another version, and `openssl-1.1.1` at `1.1` part of its own |
| Taken out only where the release stands exactly, at every place it does | `openjdk-17-jre` at `17.0.12` holds part of it |
| A name that is the release and nothing more is left as it stands | Nothing else would tell two such packages apart |
| Where the release stood, a mark no producer writes stands | `linux-image-+deb13-amd64` is another package |
| Another package's version in a name is left as it stands | `kernel-mft-dkms-modules-6.12.41+deb13-sonic-amd64` at `4.36.0` names the kernel it is built for, and is renamed by it |
| Read wherever two versions of one package are joined: an occurrence's key, an inventory's changes, a comparison of two builds with its explanations and decisions, a version a build moved off paired with the one it moved to, a finding superseded by the same issue at the new version, a recorded flaw widened to a build shipping another version, the trend, burndown and release chart's issue at a component, a grouped list's open and fixed counts, and the components a decision covers in the audit | `design-docs/data-model-graph.md` § Occurrence identity |
| Stored on the component row, folded, where the name holds its own release, and empty where it holds none, which reads the folded name. The release chart and the components a decision covers count by it in one statement; every other reader works it out from the row's name, version and package identifier | Worked out per row, those two counts send every issue at a component to be folded, and read several times as long (`design-docs/analytics-measurements.md` § Counts by identifying name) |
| The name shown is the one the build states, the later where two differ | |
| A claim matches a name as written, its release included | A statement that one release is unaffected says nothing of the next, which REQ-25 asks again |
| A typed name, an assignment rule and the fold read the name as stated | They find what a person typed, and are not identity |
| A correction by source paths or by name takes the name as stated, holds the identifying one, and shows `*` where the release stood | It answers at every version (`design-docs/triage-names.md` § The name rule) |

| Ecosystem | Release |
|---|---|
| Debian, RPM, and any without a rule here | The epoch before `:` and the revision after the last `-` taken off, where the version opens on a digit |
| Alpine | The revision `-r` and its digits taken off |
| Python | The local label from `+` taken off |
| Go, npm, Cargo, Maven, NuGet | The whole version: a hyphen there starts a pre-release, which is part of the release |

## Upstream name and version

Carried beside identity (REQ-18): a fork's vulnerability lives on the upstream
version, and a build's suppressions use the upstream name.

| Rule | Reason |
|---|---|
| Both producer spellings are read: the format's field and the package identifier's | In the measured image 30 components use the first, 537 the second, 16 both |
| A bare upstream name with no version is kept | For a binary from a differently named source it is all that is knowable |

## The fold

The binaries one source package was built into at one version are one thing to
a person: curl, libcurl4t64 and libcurl3t64 are one bump. Every component
carries a fold key, written when first stored.

| Part of the key | Separates |
|---|---|
| Package type | The Debian `python3-protobuf` and the PyPI `protobuf` |
| Distribution release | Debian's busybox at `1:1.37.0-6+b8` and Alpine's at `1.37.0-r31` |
| Source package | The binaries cut from it |
| Version it was built at | One source shipped twice in one build |

| Rule | Reason |
|---|---|
| All four parts | On the demo all four fold 41 groups and none disagree; the name alone folds 72 and 14 disagree. A kernel image at 6.12.41-1 carries 5,088 issues beside perf and headers at 6.12.107-1 carrying 607 and none |
| It groups and never identifies | Identity, a finding's occurrence key (REQ-17) and a decision's expiry on its version (REQ-25) never move with it |
| Written on the way in, read as an indexed column | |
| Hashed | A bounded readable key merges two sources, and one decision then writes across both |
| A component stating no source package is its own fold | 564 of 786 Debian packages, 10 of 18 Alpine, 2 of 188 PyPI, none of 1,684 Go or 3,880 generic state one |
| Folded for capitals here | The engines fold differently outside ASCII |
| Each part cut to a number of characters | Columns are declared in characters; a byte cut folds names differing past it and can split a character |
| The disposition register and VEX and CSAF statements are not folded | They name the binary a customer received |
| The graph is not folded at ingest | 82 of 117 groups hold binaries with different parents and 54 live edges run within one source, so a folded graph answers "what pulls this in" wrongly and grows cycles |

## Duplicate descriptions

A document describing one package twice describes one component: keeping the
first discards the vulnerability-database identifier for 204 components in the
measured image. The first statement of anything stands, and what it left out is
taken from the next description stating it. The row is shared across products,
and a pipeline key is scoped to one, so across reports the rule is scoped to one
product.

| Rule | Reason |
|---|---|
| The row holds what the first report stated; no later report writes its identifiers | One product's `distro=debian-13` matched another's Debian 12 package against the wrong advisories |
| The name and version a build states are held on its node, and shown from it | `design-docs/data-model-graph.md` § The dependency graph |
| A name somebody types matches the fold of the row's name or of the build's stated one | `design-docs/data-model-graph.md` § The dependency graph lists where |
| Occurrence identity, claim matching, the keys a bulk decision and a reaffirmation match on, and a decision's expiry read the row's name and version | Identity has to be stable, so a decision follows a package from build to build whatever a later report calls it |
| What a build states for matching is held on its node: the package identifier with qualifiers, the platform enumeration, the source package and its version | Two products ship one version built for two releases |
| The scanner is given the node's statement, gaps filled from other builds of the same product, earliest first; a build's claim is matched against the same | Matched against the row, a claim misses a binary another product described first |
| A VEX statement names the component by the node's identifier | |
| Nothing stated is overwritten; qualifiers compare key by key ignoring capitals | |
| The supplier, the license and the description fill in on the row where it has none | `design-docs/findings-components.md` § Component suppliers and `design-docs/findings-components.md` § Inventory descriptions |
| The repository a build states is held on its node without credential, query or fragment, never filled from another build | `design-docs/analysis-source.md` § Placement |
| Restating an identifier writes the node in place and opens and closes nothing | |
| The fold key never moves after first storage | An upgrade commitment keyed on it keeps its coverage |
| Captured at ingest | A scan file is not kept |

| Filled in from a build of the same product | Reason |
|---|---|
| A package-identifier qualifier, key by key | `distro` selects a distribution's advisories and `upstream` its source package's: `pkg:deb/sonic/linux-image…?arch=amd64` matched nothing, and with `distro=debian-13&upstream=linux` matches the Debian kernel's |
| The platform enumeration | A second matching identifier for firmware and appliances, kept out of identity |
| The source package and its version | |

## Limits

| Limit | Detail |
|---|---|
| A component's row and fold are what its first report stated | A later source package or distribution reaches that product's scanner, claims and closure explanations from the node, never the fold, a decision's expiry, an assignment rule or a search by name. A package first described without its source folds on its own name everywhere |
| Two artifacts distinguished only by a qualifier are one component | |
| An image's version is shown on the component screen alone | |
| Where an issue sits, and the disclosure queue, link to a finding by name and version alone | Two components of that name and version land on the choice |
| A package renamed by another package's version is not continued | `kernel-mft-dkms-modules-6.12.41+deb13-sonic-amd64` at `4.36.0` reads as one package removed and another added when the kernel moves; its own version is not in its name, and nothing in the inventory says which version it holds |
| A release written differently in the name and the version is not taken out | `foo-1_2` at `1.2` keeps its name |
| A name equal to its release at one version and not the next is renamed by that upgrade | `golang-1.20-go` at `1.20-1` reads `golang-` and a mark and `-go`, and at `1.20.1-1` reads as written, so the move closes its findings as removed and lists a removal and an arrival. One row cannot tell it from a kernel at `6.13-1` that becomes `linux-image-6.13.1+deb14-amd64`, and taking out a release's leading part as well joins `openjdk-17-jre` and `openjdk-21-jre`, which ship side by side |
