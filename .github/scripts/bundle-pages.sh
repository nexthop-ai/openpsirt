#!/usr/bin/env bash

# Copyright Nexthop Systems Inc.
# SPDX-License-Identifier: Apache-2.0

# Bundles the documentation pages a build committed, for the job holding the
# write to push with push-pages.sh.
#
# Usage: bundle-pages.sh BUNDLE
#
# The bundle holds what the gh-pages branch adds to the published branch, or
# the whole branch where nothing is published. A build that changed no page
# commits nothing, and git refuses an empty bundle, so there is then no bundle
# and nothing to publish. Where there is one, changed=true is written to
# GITHUB_OUTPUT for the publishing job to run on.
set -euo pipefail

bundle=$1
branch=gh-pages

published=$(git rev-parse --verify -q "refs/remotes/origin/$branch" || true)
# Assigned on its own line: a failure inside a test's substitution escapes
# set -e, and a broken checkout would skip the publish without a word.
new=$(git rev-list -n 1 "$branch" ${published:+"^$published"})
if [ -n "$new" ]; then
  git bundle create "$bundle" "$branch" ${published:+"^$published"}
  echo "changed=true" >> "$GITHUB_OUTPUT"
fi
