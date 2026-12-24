#!/bin/sh
# Preflight check before a NORA release is published.
#
# The single source of the version is the repository-root VERSION file; the
# release tag must be exactly that version (with or without a leading "v").
# Run by the release workflow with the tag checked out; exits 0 to pass.
set -eu
cd "${GITHUB_WORKSPACE:-$(pwd)}"

if [ ! -f VERSION ]; then
  echo "[ERROR] VERSION file is missing at the repository root" >&2
  exit 1
fi
version=$(tr -d ' \t\r\n' < VERSION)
if [ -z "$version" ]; then
  echo "[ERROR] VERSION is empty" >&2
  exit 1
fi
if [ "$version" != "${RELEASE_VERSION:-}" ]; then
  echo "[ERROR] VERSION is ${version}, but the release tag is ${RELEASE_TAG:-<unset>} (expected ${RELEASE_VERSION:-<unset>})" >&2
  echo "        Bump the version only in VERSION before tagging." >&2
  exit 1
fi

head=$(git rev-parse HEAD 2>/dev/null || echo "")
if [ -n "${RELEASE_SHA:-}" ] && [ "$head" != "$RELEASE_SHA" ]; then
  echo "[ERROR] HEAD ${head} is not the commit ${RELEASE_SHA} the tag points at" >&2
  exit 1
fi

echo "[OK] VERSION = ${version}; tag ${RELEASE_TAG:-<unset>} matches"
