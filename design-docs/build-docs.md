# Documentation build

The published documentation site, its versioned sets, and the checks held over
every document: links, make commands, release versions, scanner pins and the
settings reference.

Satisfies REQ-63.

## Contents

- [Documentation](#documentation)
- [Link check](#link-check)
- [Release version](#release-version)
- [Scanner pins](#scanner-pins)
- [The settings reference](#the-settings-reference)
- [Limits](#limits)

## Documentation

Built with mkdocs-material, published to GitHub Pages, sets versioned by `mike`
(REQ-63).

| Set | Published by |
|---|---|
| `main` | Every push to `main` |
| Each release, by version | The release workflow, which moves `latest` to the newest release (`design-docs/packaging-release.md` § The release procedure) |

| Rule | Reason |
|---|---|
| The default is `latest` once a release carries it, and `main` until then | Unreleased documentation at the root describes a version nobody can install |
| Every push to `main` resets the default | A default another run moved is put back |
| A set is built in a job holding a read of the repository alone, and its pages branch pushed by a job that runs none of the build tools, only as commits on top of the published branch | The build tools come from pip; with the write beside them they could rewrite branches and tags |
| A repository with no pages branch has its first set pushed as the whole branch | A fork or a new installation has published nothing |
| A build whose pages branch holds nothing the published branch lacks uploads no bundle, and its push job is skipped | A merge that changes no page commits nothing, and git refuses an empty bundle |
| The pushes of every set are fast-forwards, never forced, and a release's jobs share no concurrency group with the merge workflow | A newer run queued in a group cancels the one waiting there |
| A branch another run moved after the build started has the build's own commits applied again on its new head, with git and no build tool, and pushed again, up to four pushes | Two sets published close together both land, with no re-run |
| A set that does not apply cleanly on the moved branch, or whose version list the other run changed too, stops the push for a re-run | Two `mike` runs merged by guess leave a version directory with no entry in the switcher |
| A branch that already holds the build's commits counts as published | A push can land and still report a failure |
| A test runs the bundle step against a local remote: a build with nothing new, and one with no pages branch, which fails | |
| A test runs the push step against a local remote: a build on the published branch, one the branch moved under, one conflicting with it, and one already published | |

## Link check

A test in `internal/docs` fails on a link reaching nothing; a test in
`internal/build` fails on a make command no makefile defines.

| Rule | Reason |
|---|---|
| A fragment is checked against its page's own renderer | |
| Pages under `docs/` use the site's anchors: ASCII-decomposed, punctuation removed, each run of spaces and hyphens one hyphen | |
| Other documents use the forge's: punctuation but underscores removed, each space a hyphen | A dash-separated heading takes two hyphens there and one on the site |
| A link to a directory or another file kind is checked for existence, ignoring fragment, query or title | |
| Links in code fences and inline code are not read | |
| Make commands are read inline in backticks and on their own line in a fenced block, after a prompt or variables | Prose lines are not read, since "make the claim" starts a line too |

## Release version

A page names the release a reader deploys as `{{ release }}`, which the build
fills.

| Build | Version written in |
|---|---|
| A release tag | The tag's version, as `DOCS_RELEASE`; a candidate's pages name the candidate |
| `main` | The newest release tag reachable from the commit, candidates left out |
| The CI check and a local `make docs-site` | As for `main` |
| None resolves | The build fails |

| Rule | Reason |
|---|---|
| A version is `X.Y.Z` or `X.Y.Z-rc.N`, `v` optional; anything else in `DOCS_RELEASE` fails | |
| Site workflows check out full history | A shallow checkout has no tags |
| A test fails on a hand-written release version in `README.md`, `SECURITY.md` or `docs/` | |
| `README.md` names no version | The site does not build it |
| The compatibility notes say a database any release built is upgraded in place, and one a candidate built is recreated | A candidate's migration can change before release (`design-docs/database-migrations.md` § Migrations) |

| Not reported | Reason |
|---|---|
| The configuration page's `From vX.Y.Z` upgrade notes | Past releases are their subject |
| Four numeric parts, or a version running into a letter | An address, or a third party's version |
| Example versions the test lists per page | A third party's or a customer's |

## Scanner pins

| Placeholder | Filled with |
|---|---|
| `{{ scanner }}` | The scanner version the image carries |

| Rule | Reason |
|---|---|
| The hook declares every placeholder; the build fails on an undeclared one and an unfilled declared one | |
| The pin is read from the Dockerfile's scanner stage, the scanner's image by tag and digest, exactly once | A host installing the scanner verifies the release workflow's signature on the checksums file, then the archive against that file |
| A written-out scanner version is reported | It is release-shaped |
| `${{ … }}` in a pipeline example is not a placeholder | It follows a dollar sign and holds a dot |
| A test fails on an undeclared placeholder, a declared one no page writes, and a scanner pinned other than once | |

## The settings reference

The configuration page lists every setting with its environment variable, file
key, meaning and default. A set value that cannot be read stops the process
naming the setting.

| Held by a test | Reason |
|---|---|
| Every variable the loader reads is on the page, and every one on the page is read | |
| Each file key sits in its variable's row, and no other key appears | A key read into the wrong setting shows |
| The settings table in code is what the loader reads | A missing name is settable from neither source |

## Limits

| Limit | Detail |
|---|---|
| `README.md` and `docs/index.md` are compared from their first section to the end of their deployment section, link targets aside | Neither can include the other |
