# Dependency graph

The graph a scan describes, its history as intervals, what a scan changed, and
the occurrence a finding sits at.

Satisfies REQ-08, REQ-14, REQ-16, REQ-17, REQ-20, REQ-25, REQ-89.

## Contents

- [The dependency graph](#the-dependency-graph)
- [History as intervals](#history-as-intervals)
- [Inventory delta](#inventory-delta)
- [Occurrence identity](#occurrence-identity)
- [Path traversal](#path-traversal)
- [Limits](#limits)

## The dependency graph

Nodes and edges, never flattened (REQ-16): a flat list cannot answer "why is
this here".

| | Definition |
|---|---|
| Component | `design-docs/data-model-components.md` § Component identity |
| Node | That component's presence in one variant |
| Edge | One node depending on another |

| Rule | Reason |
|---|---|
| A component reached by several parents is one node with several edges | Routes derive from edges |
| A node holds the name and version its build stated, and the scanner, every screen, list, export and notification read them from it (REQ-08) | The component row is shared across products and holds what the first one stated, so another product's pipeline key would otherwise decide what a build is scanned at and shown with |
| A node holds the vendor and the license its build stated (`design-docs/findings-components.md` § Component suppliers) | The row's would be another product's |
| A node holds its stated name folded as the component's is, indexed with its build | A typed name is looked up within one build or one product's builds |
| A node holds the source package its build stated, else its stated name, folded as the component's upstream is, indexed with its build; a node written before it was kept takes the row's on its build's next inventory | An assignment rule's source key is looked up within one product's builds (`design-docs/access-assignment.md` § Assignment rules) |
| A name typed anywhere matches a component's row name or the name a build in scope stated: the component screen, search, the findings list's component, exclude, container and search filters, the trend's component, the decision register and audit log's component, the code-finding queue's component, an assignment rule's container, the source chooser, versions carrying an issue, flaws not analyzed. The list and the trend read every node of the products' builds, closed ones included, since a closed finding sits on a version since replaced | Every screen shows the stated name, and the row can hold another product's. A search adds 6 to 13 ms to a 30 to 53 ms page (`design-docs/data-model-measurements.md` § Stated-name lookup timings) |
| A typed name is one set of components on the finding: the row's fold, or a component a build stated under it, as an alternative inside the component statement. A rule's container and any lookup by name within builds read the row's fold and the node's fold apart, each led by its own index | Two sets joined by OR on the finding, or one condition across the component and the node, read every open finding or node (`design-docs/data-model-measurements.md` § Stated-name lookup timings) |
| A flaw recorded by a typed name is keyed on the component row's identifying name (`design-docs/data-model-components.md` § The identifying name), as a scan keys it. Widened to another build, it finds the component there by the name its own build stated | A stated name keys no occurrence, or one flaw recorded and scanned is two findings; another build can state the row's name for a different package |
| A version a build moved off is paired with the live components of its identifying name as the build stated each (`design-docs/data-model-components.md` § The identifying name): the replaced one by its latest node, a live one by its open node. The trend beneath a replaced version and the code-finding queue read it | The inventory's changes pair the same way, and the row's name can be another product's |
| A row about a component the build no longer holds reads the name and version of the build's latest node for it, closed included, before the row's: the register, the audit log, a finding's evidence, the findings list on a past day, the packages a build's planned upgrade names, the planned upgrades on a past day, and the tree of somebody's own work | The row's can be another product's; a list of what is open has an open node, and pays nothing for the fallback |
| A node holding no name or version reads the row's, and the build's next inventory writes the row's into it before comparing, finding such nodes by their empty fold through the build's name index | A node written before the node held them is restated only where the build differs; an inventory with none to fill reads no node |
| The root, the product itself, is a flagged node excluded from identity and expiry (REQ-08) | Its version changes every build and its name per variant; upward walks stop at the flag |
| A scan naming no root is filed against the build it was sent for | |
| The root flag is reconciled every scan | Promoting or demoting a root otherwise leaves two flags or none |
| The root is not one of the build's components | |
| A component with no name is refused; one with no version is kept | It ships |
| An edge naming a component the snapshot does not list is refused | Edges to undescribed components are dropped and counted at read time, so one here is a snapshot built wrong |

## History as intervals

Every node and edge records the scan that opened it and, once gone, the scan that
closed it.

| Rule | Reason |
|---|---|
| Rows are closed, never deleted | What a release shipped is asked years later |
| Every root a build has had is read from an index of the build's roots | Rows are never deleted, so the read otherwise walks the build's whole history: 19.5 ms on PostgreSQL and 374 ms on MySQL 8.4 against 1.2 ms and 0.5 ms indexed, at 4,000 components a build with a hundred closed copies of each node |
| An unchanged build writes nothing | Storage grows with change, not the calendar (REQ-20). A test asserts it and was watched to fail with the comparison broken |
| One transaction | A half-applied graph reads as components removed |

## Inventory delta

What one scan made of a build's contents: names that arrived, names that went,
and names held at a different set of versions.

| Rule | Reason |
|---|---|
| Counted by the name the build stated, its own release taken out (`design-docs/data-model-components.md` § The identifying name), folded, as is a comparison of two builds | An upgrade is one dependency moving; the component row's name can be another product's, so grouping by it splits one name in two |
| In a comparison of two builds, a node holding no name of its own reads the name and version the other build stated for the same component | A build not sent since nodes held a name reads the row's, and one component neither build moved would read as one name gone and another arrived |
| A name at two versions at once is one entry | A vendored tree ships one routinely |
| The root is excluded from both sides | Its version is not stored and its name differs per variant |
| An image held by name is at no version on either side | What each build stated is on the component screen (`design-docs/interface-component.md` § The component screen) |
| The earliest scan applied to a build has none | |
| A node whose stated name or version moves is closed and another opened; a node holding none takes the stated ones in place | An earlier scan's changes read its nodes' names, and restated in place would name what a later scan stated; a node holding none was never read by its own name |
| Worked out when asked, never stored (REQ-20) | |

It is read off the intervals: a node stands before a scan where it opened
earlier and had not closed by then, and at the scan where it opened no later and
has not closed since; a node the scan closed stands on the near side. Accepted
scans of one build rise in identifier as in build time, an older scan being
refused on arrival.

| Rule | Reason |
|---|---|
| Only names a scan opened or closed a row of are compared, each at the scans that touched it | No other name can have moved |
| Rows standing on neither side of any scan on the page are not read | Otherwise a page of fifty took 78 ms behind 73 nights on SQLite and 264 ms behind 365 |
| The build's rows are read once, by build, and matched to names in the application | Joined per name, PostgreSQL took 40.5 s for an upload touching 54,902 names, against 0.76 s |

`design-docs/data-model-measurements.md` § Inventory delta timings has the runs.

### The names behind the counts

The counts and their names are one fold over the same rows.

| Rule | Reason |
|---|---|
| Removals first, then arrivals, then names at new versions | A build that stopped describing a dependency looks like one that stopped shipping it |
| Every version of a name, on each side | |
| The name as a producer wrote it: the spelling standing after the scan where one does, the smallest among several | A package an upgrade renamed is shown by its new name |
| Versions are ordered as text | Proper ordering is per-ecosystem |
| A page is cut after the comparison | |

### Comparison of two builds

Any two builds of one product compare by the upload listing's fold, the earlier
before and the later after.

| Rule | Reason |
|---|---|
| Each build is compared as its inventory stands now | |
| A build with no inventory is refused; a build has one once a graph is applied, which its root marks | Every name would read as added |
| Both builds are authorized, each through the lookup answering an unreadable build as never scanned | |
| Worked out when asked, never stored, from both builds' open rows in one indexed read | `design-docs/data-model-measurements.md` § Comparison timings |
| A page is cut after the comparison | |

### The size a change is against

Read with each change: the names the build held immediately before the scan,
counted as the change is, root excluded. Forty names is a rebuild of two
thousand and a different build of sixty.

## Occurrence identity

A component and the thing directly depending on it (REQ-17): names only, no
versions, hashed. Each is the identifying name, with the package's own release
taken out (REQ-89, `design-docs/data-model-components.md` § The identifying
name), so a kernel renamed by its upgrade stays at one occurrence. Under the
root the component's name stands alone.

| Rule | Reason |
|---|---|
| A component and its consumer, never the chain from the top | On a real switch image chains give 134,509 occurrences and 49,170 for the worst component; component and consumer give 27,366, the edge count, and 63 |
| Nothing is lost | The worst component's 48 direct consumers include its containers, one step from the route |
| A component is never its own consumer: an edge from it to itself places no occurrence, adds nothing to its count of what it pulls in, makes it no neighbor of itself, declares no scope and is not counted among the edges placing the build's components | The walks read such an edge as pulling in nothing, and the tree, its counts and a scope filter agree with them |
| A finding of the analysis kind has an occurrence minted from its series and the result's match key, carried by matching | `design-docs/analysis-matching.md` § Carrying |
| It carries no build and no product | A decision travels between builds (REQ-25), so every list correlating decisions requires a product |

A decision occurrence relates to a finding by one spelling of the product, the
issue and the occurrence, in a form per way a statement reads the two rows:

- the finding under any alias;
- the product left to a statement holding it through the finding's build;
- the issue asked through the merge, where the statement has not joined the decision's issue;
- a derived table carrying a decision occurrence's issue and occurrence.

Each query composes one and adds its own liveness, version and state condition.
A test fails a comparison of a decision occurrence's issue or occurrence with a
finding's written out in either order under any alias, and lists by name the
occurrence comparisons between other pairs of rows.

## Path traversal

An occurrence is an edge, so the graph is walked. Precomputing costs writes every
scan and bounds nothing: what directly pulled in the worst component (48
answers) takes 3 ms on PostgreSQL and 11 ms on MySQL, everything above it (78)
8 ms and 18 ms.

| Rule | Reason |
|---|---|
| Every walk is one `WITH RECURSIVE` statement: upward from a page's components, downward from a component, and downward from each child row of the tree, open issues united per row in the application | Portable across the four engines |
| No walk carries a depth | The union ends a cycle; a depth keeps a node per route length, 55,060 rows for thirty mutually dependent components on SQLite |
| The upward walk returns the nodes above and their edges, and the shortest route from a root is drawn in memory, to sixty-four steps | Deeper, a component is counted beneath, found in a list narrowed beneath, and shown on a finding with no way down |
| A component no edge reaches, an edge from it to itself not counted, sits directly under the root: a walk from the root also starts at each one, and the upward walk hangs each one from the root | The tree draws it there, so the root's count, the list, the trend and the burndown beneath the root, a repository's row and a finding's chain agree. A SONiC source repository such as `pkg:github/sonic-net/sonic-swss@<commit>` is one |
| The components no edge reaches are found by a parent test on the edge index led by the child, and their branch is written into a walk only where the root is among its starts, asked of the build before the walk | MySQL and MariaDB price the branch at every node of the build, so a walk from below the root written with it read 5 to 50 times slower after 52 weekly rescans: beneath a leaf package on MySQL 8.4, a burndown in 1,034 ms against 22 |
| Downward walks are spelled `CROSS JOIN ... WHERE` | On SQLite it keeps the queue outside the join: 0.018 s against 6.6 s under a build's root |
| A walk beneath a component also reaches every component the build held and holds no longer whose name a component it reaches carries in the same ecosystem, the type its package identifier names, or by name alone where either names no type: the tree's counts, the list beneath, the trend beneath, the code findings queue beneath and an assignment rule's place | A finding keeps the component it opened on, so a rescan at a new version replaces the component and not the finding. An npm package and a Python one of one name are different software |
| The replaced components and the live ones are two reads of the build's nodes, matched by name in the application | Joined by name in one statement, the join probes every component of a name in the deployment, so it grows with every build sharing one: 18 ms against 14 ms on MySQL 8.4 with one build over a year of weekly rescans (`design-docs/analytics-measurements.md` § Trend beneath a replaced version) |
| The list, the trend and the code findings queue walk once more for which of those names sit beneath, and unite those replaced components with the walk's answer in a derived table, so a finding is tested against one set | Matched by name in the walk's own statement, the trend beneath the bench kernel took 1.72 s on MySQL 8.4. Two membership tests joined by OR are never a semi-join on MySQL or MariaDB: beneath a small package a rescan moved, 43 ms and 66 ms against 0.3 ms and 0.2 ms. Named whatever rows they hold, MariaDB read every closed row of each replaced kernel: 374 ms against 17 ms for the list beneath it |
| The list keeps a replaced component holding an open finding; the trend one holding a finding open at some point of its range | The list reads open rows alone, and the trend only what can fall in its range |
| A walk beneath starts at one component named, or at every live component of one package identifier, at most 20; the starts are walked in one statement, so a component under two of them is one row | A repository shipped at several commits is several components of one package; more than 20 starts is refused, naming the one-component start to send |
| A package identifier start is resolved after the selection is authorized, in the one build it names; its type narrows the statement, and the package is tested in the application on each identifier read | A refused product answers the same whatever it holds; no stored column holds the identifier reduced (`design-docs/data-model-components.md` § Package identifier prefixes) |

## Limits

| Limit | Detail |
|---|---|
| Two builds of one version with different feature flags are one thing to the graph (REQ-16) | An edge means the inventory said so, so a dismissal resting on reachability is keyed on the versions in hand and asked again when they move |
| A finding of a kind with no dependency path gets no tree view (REQ-14) | Screens assuming a path check for one |
| A group's state is read from what its occurrences say, never from the absence of a decision | Otherwise a withdrawn decision falls out of the four states and the total |
| A finding at a component no edge reaches has no consumer, so its occurrence is the component alone; an inventory that later hangs the component off a package gives it a consumer, and the finding a new identity | A decision at the old occurrence does not carry. SONiC's source repositories move this way where the inventory hangs each one off the package built from it |
