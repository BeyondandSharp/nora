#!/usr/bin/env bash
# Pre-commit / pre-release quality gate for NORA.
# The single source of the version is the repository-root VERSION file; every
# other place inherits it (nora-registry/src/main.rs embeds it with include_str!,
# so the binary, health, backup and OpenAPI report it; Cargo.toml and Cargo.lock
# keep the placeholder 0.0.0).
#
# Usage:
#   ./scripts/pre-commit-check.sh          — check VERSION and its inheritance points
#   ./scripts/pre-commit-check.sh 0.1.0    — also check the release tag matches VERSION

set -euo pipefail

ERRORS=0

echo "=== NORA pre-commit checks ==="

# ── Check: VERSION exists and is a semver version ────────────────────────────
if [ ! -f VERSION ]; then
    echo "FAIL: VERSION file is missing"
    exit 1
fi
VERSION=$(tr -d ' \t\r\n' < VERSION)
echo "VERSION file: ${VERSION}"
SEMVER='^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$'
if ! printf '%s\n' "$VERSION" | grep -Eq "$SEMVER"; then
    echo "FAIL: VERSION is not a semver version: '${VERSION}'"
    ERRORS=$((ERRORS + 1))
fi

# ── Check: Cargo.toml carries the placeholder, not a hard-coded version ──────
if [ -f Cargo.toml ]; then
    CARGO_VERSION=$(grep -m1 '^version[[:space:]]*=' Cargo.toml | sed 's/.*"\(.*\)"/\1/')
    if [ "$CARGO_VERSION" != "0.0.0" ]; then
        echo "FAIL: Cargo.toml version is '${CARGO_VERSION}', must stay the placeholder 0.0.0 (the version lives in VERSION)"
        ERRORS=$((ERRORS + 1))
    else
        echo "OK:   Cargo.toml keeps the placeholder version"
    fi
fi

# ── Check: OpenAPI inherits the version instead of hard-coding one ───────────
OPENAPI_FILE="nora-registry/src/openapi.rs"
if [ -f "$OPENAPI_FILE" ]; then
    if grep -Eq '^[[:space:]]*version[[:space:]]*=[[:space:]]*"[^"]*"' "$OPENAPI_FILE"; then
        echo "FAIL: ${OPENAPI_FILE} hard-codes a version; use crate::version()"
        ERRORS=$((ERRORS + 1))
    elif ! grep -q 'version = crate::version()' "$OPENAPI_FILE"; then
        echo "FAIL: ${OPENAPI_FILE} does not use crate::version()"
        ERRORS=$((ERRORS + 1))
    else
        echo "OK:   OpenAPI version inherits VERSION"
    fi
fi

# ── Check: Cargo.lock is consistent with the workspace placeholder ───────────
if [ -f "Cargo.lock" ]; then
    LOCK_VERSION=$(awk -F'"' '$0 == "name = \"nora-registry\"" { getline; if ($1 == "version = ") print $2; exit }' Cargo.lock)
    if [ -z "$LOCK_VERSION" ]; then
        echo "FAIL: no nora-registry version found in Cargo.lock"
        ERRORS=$((ERRORS + 1))
    elif [ "$LOCK_VERSION" != "0.0.0" ]; then
        echo "FAIL: Cargo.lock nora-registry version (${LOCK_VERSION}) != placeholder 0.0.0"
        echo "      Run: cargo update --workspace"
        ERRORS=$((ERRORS + 1))
    else
        echo "OK:   Cargo.lock keeps the placeholder version"
    fi
fi

# ── Check: tag version matches VERSION (when a tag is provided) ──────────────
TAG="${1:-}"
if [ -n "$TAG" ]; then
    TAG_VERSION="${TAG#v}"
    if [ "$TAG_VERSION" != "$VERSION" ]; then
        echo "FAIL: Tag version (${TAG_VERSION}) != VERSION (${VERSION})"
        echo "      Set the version in VERSION before tagging!"
        ERRORS=$((ERRORS + 1))
    else
        echo "OK:   Tag version matches VERSION"
    fi
fi

echo ""
if [ "$ERRORS" -gt 0 ]; then
    echo "=== ${ERRORS} version check(s) FAILED ==="
    exit 1
else
    echo "=== All version checks passed ==="
fi
