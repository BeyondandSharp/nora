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

# The installer is published as an asset too, so
# releases/download/<tag>/install.sh always matches that release's binaries.
printf '%s\n' "$GITHUB_WORKSPACE/dist/install.sh" >> "$RELEASE_ASSETS_FILE"

# 2. Release binary (best effort). The version is compiled in from VERSION via
#    include_str! in nora-registry/src/main.rs, so the binary reports ${version}.
if ! command -v cargo >/dev/null 2>&1; then
  tmp="${RUNNER_TEMP:-/tmp}/nora-rustup"
  mkdir -p "$tmp"
  export CARGO_HOME="$tmp/cargo" RUSTUP_HOME="$tmp/rustup"
  export PATH="$CARGO_HOME/bin:$PATH"
  echo "[INFO] cargo not found; trying rustup (best effort)"
  try_install_rustup() {
    url="$1"
    out="$tmp/rustup-init.sh"
    rm -f "$out"
    if command -v curl >/dev/null 2>&1; then
      curl --proto '=https' --tlsv1.2 -fsSL --retry 4 --retry-delay 5 \
        --connect-timeout 15 --max-time 180 "$url" -o "$out" || return 1
    elif command -v wget >/dev/null 2>&1; then
      wget -q -T 30 -t 4 -O "$out" "$url" || return 1
    else
      return 1
    fi
    sh "$out" -y --profile minimal --default-toolchain none --no-modify-path >/dev/null 2>&1 || true
    command -v cargo >/dev/null 2>&1
  }
  if ! try_install_rustup "https://sh.rustup.rs"; then
    echo "[INFO] sh.rustup.rs failed; trying rsproxy mirror" >&2
    export RUSTUP_DIST_SERVER="https://rsproxy.cn"
    export RUSTUP_UPDATE_ROOT="https://rsproxy.cn/rustup"
    try_install_rustup "https://rsproxy.cn/rustup-init.sh" || {
      echo "[WARN] could not install rustup" >&2
    }
  fi
fi

if command -v cargo >/dev/null 2>&1; then
  build_assets=""
  build_ok=0
  if cargo build --release --locked -p nora-registry; then
    build_ok=1
  else
    echo "[WARN] first cargo build failed; retrying with rsproxy mirror" >&2
    export RUSTUP_DIST_SERVER="https://rsproxy.cn"
    export RUSTUP_UPDATE_ROOT="https://rsproxy.cn/rustup"
    if cargo --config 'source.crates-io.replace-with="rsproxy-sparse"' \
      --config 'source.rsproxy-sparse.registry="sparse+https://rsproxy.cn/index/"' \
      build --release --locked -p nora-registry; then
      build_ok=1
    fi
  fi
  if [ "$build_ok" -eq 1 ]; then
    case "$(uname -m)" in
      x86_64) arch=amd64; musl_arch=x86_64 ;;
      aarch64|arm64) arch=arm64; musl_arch=aarch64 ;;
      *) arch=$(uname -m); musl_arch=$(uname -m) ;;
    esac
    bin="dist/nora-linux-${arch}"
    cp target/release/nora "$bin"
    chmod +x "$bin"
    printf '%s\n' "$GITHUB_WORKSPACE/$bin" >> "$RELEASE_ASSETS_FILE"
    build_assets="$build_assets nora-linux-${arch}"
    echo "[OK] binary: $GITHUB_WORKSPACE/$bin"

    # Static musl build for Alpine and other musl distributions (best effort:
    # the job image may not have the musl target/tooling, in which case the
    # glibc binary is still published for glibc hosts).
    musl_target="${musl_arch}-unknown-linux-musl"
    if command -v rustup >/dev/null 2>&1; then
      toolchain=$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' rust-toolchain.toml | head -n 1)
      if [ -n "$toolchain" ]; then
        if ! rustup target add --toolchain "$toolchain" "$musl_target" >/dev/null 2>&1; then
          RUSTUP_DIST_SERVER="https://rsproxy.cn" RUSTUP_UPDATE_ROOT="https://rsproxy.cn/rustup" \
            rustup target add --toolchain "$toolchain" "$musl_target" >/dev/null 2>&1 || true
        fi
      else
        rustup target add "$musl_target" >/dev/null 2>&1 || true
      fi
    fi
    # C dependencies (ring, ...) need a musl-target C compiler on glibc hosts.
    if ! command -v "${musl_arch}-linux-musl-gcc" >/dev/null 2>&1; then
      if command -v apt-get >/dev/null 2>&1; then
        echo "[INFO] installing musl-tools for the musl build (best effort)" >&2
        ( DEBIAN_FRONTEND=noninteractive apt-get update -qq \
          && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq musl-tools ) >/dev/null 2>&1 || true
      fi
    fi
    musl_ok=0
    if cargo build --release --locked --target "$musl_target" -p nora-registry; then
      musl_ok=1
    else
      echo "[WARN] first musl build failed; retrying with rsproxy mirror" >&2
      if cargo --config 'source.crates-io.replace-with="rsproxy-sparse"' \
        --config 'source.rsproxy-sparse.registry="sparse+https://rsproxy.cn/index/"' \
        build --release --locked --target "$musl_target" -p nora-registry; then
        musl_ok=1
      fi
    fi
    if [ "$musl_ok" -eq 1 ]; then
      musl_bin="dist/nora-linux-${arch}-musl"
      cp "target/${musl_target}/release/nora" "$musl_bin"
      chmod +x "$musl_bin"
      printf '%s\n' "$GITHUB_WORKSPACE/$musl_bin" >> "$RELEASE_ASSETS_FILE"
      build_assets="$build_assets nora-linux-${arch}-musl"
      echo "[OK] musl binary: $GITHUB_WORKSPACE/$musl_bin"
    else
      echo "[WARN] musl build failed; no nora-linux-${arch}-musl asset" >&2
    fi
  else
    echo "[WARN] cargo build failed; publishing the source archive only" >&2
  fi
  if [ -n "$build_assets" ]; then
    # shellcheck disable=SC2086
    ( cd dist && sha256sum "nora-${RELEASE_VERSION}-src.tar.gz" install.sh $build_assets > "nora-${RELEASE_VERSION}-SHA256SUMS" )
    printf '%s\n' "$GITHUB_WORKSPACE/dist/nora-${RELEASE_VERSION}-SHA256SUMS" >> "$RELEASE_ASSETS_FILE"
  fi
else
  echo "[WARN] no Rust toolchain available; publishing the source archive only" >&2
fi
