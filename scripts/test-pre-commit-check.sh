#!/usr/bin/env bash
# test-pre-commit-check.sh — self-test for scripts/pre-commit-check.sh.
#
# The version gate guards every commit and release tag: the version lives only in
# the root VERSION file and every other place inherits it (or keeps the 0.0.0
# placeholder; OpenAPI reads it through crate::version()). It must hold on the BSD userland of macOS (no `grep -P`, #1155),
# and a version it cannot read is a named failure, not the script stopping on
# its own error.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
FAILURES=0

# A grep that refuses -P, as BSD grep does; first on PATH for the "without GNU grep" runs.
mkdir -p "$TMP/bsd"
cat > "$TMP/bsd/grep" <<'SHIM'
#!/usr/bin/env bash
for a in "$@"; do
    case "$a" in -*P*) [ "${a#--}" = "$a" ] && { echo "grep: invalid option -- P" >&2; exit 2; } ;; esac
done
exec "$REAL_GREP" "$@"
SHIM
chmod +x "$TMP/bsd/grep"
export REAL_GREP="$(command -v grep)"

layout() { # version-file, cargo-version, openapi-line, lock-version (empty = no entry)
    rm -rf "$TMP/repo"; mkdir -p "$TMP/repo/scripts" "$TMP/repo/nora-registry/src"
    cp "$ROOT/scripts/pre-commit-check.sh" "$TMP/repo/scripts/"
    [ -n "$1" ] && printf '%s\n' "$1" > "$TMP/repo/VERSION"
    printf '[workspace.package]\nversion = "%s"\n' "$2" > "$TMP/repo/Cargo.toml"
    printf '#[openapi(\n    info(\n        title = "NORA",\n%s\n    )\n)]\n' "$3" > "$TMP/repo/nora-registry/src/openapi.rs"
    printf '[[package]]\nname = "nora-registry-ext"\nversion = "0.0.1"\n\n' > "$TMP/repo/Cargo.lock"
    [ -n "$4" ] && printf '[[package]]\nname = "nora-registry"\nversion = "%s"\n' "$4" >> "$TMP/repo/Cargo.lock"
    return 0
}

check() { # expected-rc, description, [path-prefix], [tag]
    local rc=0
    local tag="${4:-}"
    if [ -n "$tag" ]; then
        (cd "$TMP/repo" && PATH="${3:-}$PATH" bash scripts/pre-commit-check.sh "$tag") >"$TMP/out" 2>&1 || rc=$?
    else
        (cd "$TMP/repo" && PATH="${3:-}$PATH" bash scripts/pre-commit-check.sh) >"$TMP/out" 2>&1 || rc=$?
    fi
    # A refusal names what failed; a script that stops on its own error says nothing.
    if [ "$rc" = "$1" ] && { [ "$1" = 0 ] || grep -q '^FAIL: ' "$TMP/out"; }; then
        echo "  OK: $2"
    else
        echo "FAIL: $2 — rc=$rc, expected $1"; sed 's/^/      /' "$TMP/out"; FAILURES=$((FAILURES + 1))
    fi
}

CONFIG='        version = crate::version(),'
for env in "" "$TMP/bsd:"; do
    name=${env:+without GNU grep}; name=${name:-with GNU grep}
    layout 0.1.0 0.0.0 "$CONFIG" 0.0.0
    check 0 "$name: VERSION + placeholder inherit chain passes" "$env"
    layout 0.1.0 0.0.0 "$CONFIG" 0.0.0 "0.1.0"
    check 0 "$name: matching tag passes" "$env" "0.1.0"
    layout 0.1.0 0.0.0 "$CONFIG" 0.0.0 "0.1.1"
    check 1 "$name: another tag fails" "$env" "0.1.1"
    layout 0.1.0 0.0.0 '        version = "9.9.9",' 0.0.0
    check 1 "$name: a hard-coded OpenAPI version fails" "$env"
    layout 0.1.0 0.0.0 '        description = "no version here",' 0.0.0
    check 1 "$name: an OpenAPI file without the env version fails" "$env"
    layout 0.1.0 0.0.0 "$CONFIG" 9.9.9
    check 1 "$name: a Cargo.lock with a real version fails" "$env"
    layout 0.1.0 0.0.0 "$CONFIG" ''
    check 1 "$name: a Cargo.lock without nora-registry fails" "$env"
    layout 0.1.0 9.9.9 "$CONFIG" 0.0.0
    check 1 "$name: a Cargo.toml with a real version fails" "$env"
    layout '' 0.0.0 "$CONFIG" 0.0.0
    check 1 "$name: a missing VERSION fails" "$env"
    layout 'not-a-version' 0.0.0 "$CONFIG" 0.0.0
    check 1 "$name: a non-semver VERSION fails" "$env"
done

# The shim is a real BSD-grep stand-in: it refuses -P and passes everything else.
if PATH="$TMP/bsd:$PATH" grep -oP 'x' <<<"x" >/dev/null 2>&1; then
    echo "FAIL: the -P shim accepted -P"; FAILURES=$((FAILURES + 1))
fi
if ! PATH="$TMP/bsd:$PATH" grep -o 'x' <<<"x" >/dev/null 2>&1; then
    echo "FAIL: the -P shim refused plain grep"; FAILURES=$((FAILURES + 1))
fi

if [ "$FAILURES" -gt 0 ]; then
    echo "=== ${FAILURES} pre-commit-check self-test(s) FAILED ==="
    exit 1
fi
echo "=== pre-commit-check self-test passed ==="
