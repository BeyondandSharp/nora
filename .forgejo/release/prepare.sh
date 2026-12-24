#!/bin/sh
# Builds the release assets for a NORA release.
#
# Always publishes a source archive. When a Rust toolchain is available (in the
# job image, or installed best-effort with rustup) it also builds the release
# binary. Every file path written here is uploaded to the Forgejo/GitHub Release.
set -eu
cd "${GITHUB_WORKSPACE:?}"
: "${RELEASE_ASSETS_FILE:?}"
: "${RELEASE_VERSION:?}"

version=$(tr -d ' \t\r\n' < VERSION)
if [ "$version" != "$RELEASE_VERSION" ]; then
  echo "[ERROR] VERSION (${version}) != RELEASE_VERSION (${RELEASE_VERSION})" >&2
  exit 1
fi

mkdir -p dist
: > "$RELEASE_ASSETS_FILE"

# 1. Source archive (always available: git and gzip ship with the job image).
src="dist/nora-${RELEASE_VERSION}-src.tar.gz"
git archive --format=tar --prefix="nora-${RELEASE_VERSION}/" HEAD | gzip -n > "$src"
printf '%s\n' "$GITHUB_WORKSPACE/$src" >> "$RELEASE_ASSETS_FILE"
echo "[OK] source archive: $GITHUB_WORKSPACE/$src"

# 2. Release binary (best effort). The version is compiled in from VERSION via
#    include_str! in nora-registry/src/main.rs, so the binary reports ${version}.
if ! command -v cargo >/dev/null 2>&1; then
  tmp="${RUNNER_TEMP:-/tmp}/nora-rustup"
  mkdir -p "$tmp"
  export CARGO_HOME="$tmp/cargo" RUSTUP_HOME="$tmp/rustup"
  export PATH="$CARGO_HOME/bin:$PATH"
  echo "[INFO] cargo not found; trying rustup (best effort)"
  if command -v curl >/dev/null 2>&1 && curl --proto '=https' --tlsv1.2 -sSf --max-time 60 https://sh.rustup.rs -o "$tmp/rustup-init.sh"; then
    sh "$tmp/rustup-init.sh" -y --profile minimal --default-toolchain none --no-modify-path >/dev/null 2>&1 || true
  fi
fi

if command -v cargo >/dev/null 2>&1; then
  if cargo build --release --locked -p nora-registry; then
    case "$(uname -m)" in
      x86_64) arch=amd64 ;;
      aarch64|arm64) arch=arm64 ;;
      *) arch=$(uname -m) ;;
    esac
    bin="dist/nora-linux-${arch}"
    cp target/release/nora "$bin"
    chmod +x "$bin"
    printf '%s\n' "$GITHUB_WORKSPACE/$bin" >> "$RELEASE_ASSETS_FILE"
    ( cd dist && sha256sum "nora-${RELEASE_VERSION}-src.tar.gz" "nora-linux-${arch}" > "nora-${RELEASE_VERSION}-SHA256SUMS" )
    printf '%s\n' "$GITHUB_WORKSPACE/dist/nora-${RELEASE_VERSION}-SHA256SUMS" >> "$RELEASE_ASSETS_FILE"
    echo "[OK] binary: $GITHUB_WORKSPACE/$bin"
  else
    echo "[WARN] cargo build failed; publishing the source archive only" >&2
  fi
else
  echo "[WARN] no Rust toolchain available; publishing the source archive only" >&2
fi
