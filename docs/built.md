# Current state

The latest release is {{ release }}. Below 1.0 there is no compatibility
promise for the API or the schema. A database built by a release is upgraded in
place, or, where it is too old, through an earlier release first, and a
database built by a release candidate or any other earlier build is recreated.
[Configuration](configuration.md#upgrading) says what an upgrade changes.

## Areas

| Area | State |
|---|---|
| Build and validation | The pipeline, and a gate that runs the checks a change touches |
| Database | PostgreSQL, MySQL, MariaDB and SQLite, with the schema created and migrated at startup |
| Catalog and graph | Products, branches and tags, variants, and the dependency graph. Each is renamed and retired in place |
| Ingest | CycloneDX as JSON or XML, SPDX 2.x and SPDX 3.x, with the suppressions a build carries, and a receipt per upload naming what it moved. Static analyzer runs as SARIF, recorded as security testing findings and counted on a receipt per run, and an upload client that sends clang, cppcheck and any SARIF from Linux, macOS and Windows |
| Scanning | Run here on a schedule, findings tracked over intervals, CVSS 3 and 4.0 ratings kept side by side |
| Upstream and supplier data | Upstream currency, patch branches, and supplier advisories read from a CSAF provider directory. Each is off by default. A supplier's statement that its own product is not affected closes the finding inside that product |
| Sign-in | OpenID Connect, GitHub or a trusted header, with sessions, API keys and personal tokens |
| Access | Roles per product or across every product, public, private and security testing as separate grants, enforced in the data layer |
| Triage | Decisions, approval, revision history, comments, bulk decisions, standing corrections, and a review queue listed by the reason each decision waits. Static analysis code findings in a queue of their own, ordered by what is likely real, with their evidence and source links, suppression rules that dismiss by rule or path, grouping across analyzers, and recording a confirmed code finding as a flaw |
| Disclosure | Disclosure dates, their movements, and disclosing an issue in a product, which makes its whole record public. A report from outside ruled a duplicate of a flaw found here starts the flaw's disclosure date |
| Vulnerability reports | One form for every report, a list of them per product, and rulings that judge many reports in one act |
| Remediation | Deadlines from severity and exploitation, assignment to people and teams, and fixes declared for releases and confirmed by scans |
| Advisories | CSAF advisories with editorial states and a second person's agreement, stating a release known not affected where approved decisions cover it and saying no fix is planned where they say it will not be fixed, a CSAF provider directory, and per-build OpenVEX documents with a revision chain, in two kinds: this deployment's own, and that with suppliers' statements beside it |
| Incidents | Records that a product was attacked, the response windows counted from each, and the notices given |
| Analytics | Release comparison, trends, deadlines, exception reports, and exports as CSV or JSON |
| Licenses | A build's components with the vendor and license its SBOM states, filtered, counted by license and by vendor, and exported as Excel, CSV or JSON. Each license is shown as the SBOM's producer wrote it, with its SPDX License List name beside it: "Expat" is MIT. A name that does not settle which license or version it is, such as "GPL", is given no SPDX name. Nothing is looked up or judged |
| Notifications | An in-application area, immediate mail, a daily digest, signed webhooks, Slack and Zulip channels and direct messages, and operational alerts |
| Web interface | Every screen above, embedded into the binary and served from it |
| Packaging | A container image and a Helm chart for `linux/amd64`, binary archives for Linux on amd64 and arm64, and the `openpsirt-upload` upload client for Linux, macOS and Windows on amd64 and arm64 |

## Not built

| Area | Not built |
|---|---|
| Ingest | Findings from a fuzzer, and a producer's own vulnerability report uploaded beside an inventory |
| Patch branches | Asking a forge's API in place of cloning, and fetching through an outbound HTTP proxy |
| Triage | Narrowing a decision to some of the occurrences it covers |
| Disclosure | Coordinating an embargo with a peer vendor or a coordinator |
| Advisories | Sending one anywhere, signing the provider directory, a CVSS 4.0 score in the document, and prose of the deployment's own beyond the title |
| Remediation | Opening or updating an item in an external tracker; a link somebody typed is stored. One view of a promise to upgrade across every build it names |
| Notifications | Microsoft Teams and Google Chat, and an HTML part in mail |
| Database | Purging old rows and partitioning tables |
| Packaging | Images for any architecture but `amd64` |

The reasoning behind each area is in
[REQUIREMENTS.md](https://github.com/nexthop-ai/openpsirt/blob/main/REQUIREMENTS.md).
