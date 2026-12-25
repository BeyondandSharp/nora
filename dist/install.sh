#!/bin/sh
# NORA Artifact Registry — installer
#
# One-line install:
#   curl -fsSL https://github.com/BeyondandSharp/nora/releases/latest/download/install.sh | sh -s -- --port 4000
#   (or the script's source on main:
#    curl -fsSL https://raw.githubusercontent.com/BeyondandSharp/nora/main/dist/install.sh | sh -s -- --port 4000)
#
# The script detects the Linux distribution, architecture (amd64/arm64), libc
# (glibc/musl) and init system (systemd, OpenRC or SysV), downloads a matching
# binary from the GitHub Releases of BeyondandSharp/nora (or a custom base URL),
# installs it with a default configuration and sets up autostart.
#
# Options (all have env equivalents):
#   --port N            listen port (default 4000, NORA_PORT)
#   --host ADDR         listen address (default "::", NORA_HOST)
#   --public-url URL    public URL clients use (default http://localhost:<port>,
#                       NORA_PUBLIC_URL)
#   --data-dir DIR      data directory (default /var/lib/nora, NORA_DATA_DIR)
#   --config-dir DIR    config directory (default /etc/nora, NORA_CONFIG_DIR)
#   --log-dir DIR       log directory (default /var/log/nora, NORA_LOG_DIR)
#   --install-dir DIR   binary directory (default /usr/local/bin, NORA_INSTALL_DIR)
#   --storage-path DIR  local storage path (default: data dir, NORA_STORAGE_PATH)
#   --base-url URL      download binaries from a custom directory instead of
#                       GitHub Releases (NORA_BASE_URL)
#   --version TAG       GitHub release tag (default: latest, NORA_VERSION); with
#                       --base-url, tries <base>/<tag> then <base>
#   --binary FILE       install this local binary instead of downloading
#                       (NORA_BINARY)
#   --binary-url URL    download the binary from this exact URL (NORA_BINARY_URL)
#   --init SYSTEM       service manager: auto (default), systemd, openrc, sysv,
#                       none (NORA_INIT)
#   --no-start          install and enable autostart but do not start the service
#   -h, --help          show this help
set -eu

GITHUB_REPO="${NORA_GITHUB_REPO:-BeyondandSharp/nora}"
SERVICE_USER="nora"

usage() {
    cat <<'USAGE_EOF'
NORA Artifact Registry installer

Usage: install.sh [options]

  --port N            listen port (default 4000, NORA_PORT)
  --host ADDR         listen address (default "::", NORA_HOST)
  --public-url URL    public URL clients use (default http://localhost:<port>)
  --data-dir DIR      data directory (default /var/lib/nora)
  --config-dir DIR    config directory (default /etc/nora)
  --log-dir DIR       log directory (default /var/log/nora)
  --install-dir DIR   binary directory (default /usr/local/bin)
  --storage-path DIR  local storage path (default: data dir)
  --base-url URL      custom directory that hosts the binaries
                      (default: GitHub Releases of BeyondandSharp/nora)
  --version TAG       GitHub release tag (default: latest); with --base-url,
                      tries <base>/<tag> then <base>
  --binary FILE       install this local binary instead of downloading
  --binary-url URL    download the binary from this exact URL
  --init SYSTEM       auto (default), systemd, openrc, sysv, none
  --no-start          install and enable autostart but do not start
  -h, --help          show this help

One-line install:
  curl -fsSL https://github.com/BeyondandSharp/nora/releases/latest/download/install.sh | sh -s -- --port 4000
USAGE_EOF
}

PORT="${NORA_PORT:-4000}"
HOST="${NORA_HOST:-::}"
PUBLIC_URL="${NORA_PUBLIC_URL:-}"
DATA_DIR="${NORA_DATA_DIR:-/var/lib/nora}"
CONFIG_DIR="${NORA_CONFIG_DIR:-/etc/nora}"
LOG_DIR="${NORA_LOG_DIR:-/var/log/nora}"
INSTALL_DIR="${NORA_INSTALL_DIR:-/usr/local/bin}"
STORAGE_PATH="${NORA_STORAGE_PATH:-}"
BASE_URL="${NORA_BASE_URL:-}"
VERSION="${NORA_VERSION:-}"
BINARY_FILE="${NORA_BINARY:-}"
BINARY_URL="${NORA_BINARY_URL:-}"
INIT_CHOICE="${NORA_INIT:-auto}"
START=1

PORT_SET=0
HOST_SET=0
PUBLIC_URL_SET=0
STORAGE_SET=0
DATA_SET=0
if [ -n "${NORA_PORT:-}" ]; then PORT_SET=1; fi
if [ -n "${NORA_HOST:-}" ]; then HOST_SET=1; fi
if [ -n "${NORA_PUBLIC_URL:-}" ]; then PUBLIC_URL_SET=1; fi
if [ -n "${NORA_STORAGE_PATH:-}" ]; then STORAGE_SET=1; fi
if [ -n "${NORA_DATA_DIR:-}" ]; then DATA_SET=1; fi

while [ $# -gt 0 ]; do
    case "$1" in
        --port)
            [ $# -ge 2 ] || { echo "error: --port needs a value" >&2; exit 2; }
            PORT="$2"; PORT_SET=1; shift 2 ;;
        --port=*) PORT="${1#*=}"; PORT_SET=1; shift ;;
        --host)
            [ $# -ge 2 ] || { echo "error: --host needs a value" >&2; exit 2; }
            HOST="$2"; HOST_SET=1; shift 2 ;;
        --host=*) HOST="${1#*=}"; HOST_SET=1; shift ;;
        --public-url)
            [ $# -ge 2 ] || { echo "error: --public-url needs a value" >&2; exit 2; }
            PUBLIC_URL="$2"; PUBLIC_URL_SET=1; shift 2 ;;
        --public-url=*) PUBLIC_URL="${1#*=}"; PUBLIC_URL_SET=1; shift ;;
        --data-dir)
            [ $# -ge 2 ] || { echo "error: --data-dir needs a value" >&2; exit 2; }
            DATA_DIR="$2"; DATA_SET=1; shift 2 ;;
        --data-dir=*) DATA_DIR="${1#*=}"; DATA_SET=1; shift ;;
        --config-dir)
            [ $# -ge 2 ] || { echo "error: --config-dir needs a value" >&2; exit 2; }
            CONFIG_DIR="$2"; shift 2 ;;
        --config-dir=*) CONFIG_DIR="${1#*=}"; shift ;;
        --log-dir)
            [ $# -ge 2 ] || { echo "error: --log-dir needs a value" >&2; exit 2; }
            LOG_DIR="$2"; shift 2 ;;
        --log-dir=*) LOG_DIR="${1#*=}"; shift ;;
        --install-dir)
            [ $# -ge 2 ] || { echo "error: --install-dir needs a value" >&2; exit 2; }
            INSTALL_DIR="$2"; shift 2 ;;
        --install-dir=*) INSTALL_DIR="${1#*=}"; shift ;;
        --storage-path)
            [ $# -ge 2 ] || { echo "error: --storage-path needs a value" >&2; exit 2; }
            STORAGE_PATH="$2"; STORAGE_SET=1; shift 2 ;;
        --storage-path=*) STORAGE_PATH="${1#*=}"; STORAGE_SET=1; shift ;;
        --base-url)
            [ $# -ge 2 ] || { echo "error: --base-url needs a value" >&2; exit 2; }
            BASE_URL="$2"; shift 2 ;;
        --base-url=*) BASE_URL="${1#*=}"; shift ;;
        --version)
            [ $# -ge 2 ] || { echo "error: --version needs a value" >&2; exit 2; }
            VERSION="$2"; shift 2 ;;
        --version=*) VERSION="${1#*=}"; shift ;;
        --binary)
            [ $# -ge 2 ] || { echo "error: --binary needs a value" >&2; exit 2; }
            BINARY_FILE="$2"; shift 2 ;;
        --binary=*) BINARY_FILE="${1#*=}"; shift ;;
        --binary-url)
            [ $# -ge 2 ] || { echo "error: --binary-url needs a value" >&2; exit 2; }
            BINARY_URL="$2"; shift 2 ;;
        --binary-url=*) BINARY_URL="${1#*=}"; shift ;;
        --init)
            [ $# -ge 2 ] || { echo "error: --init needs a value" >&2; exit 2; }
            INIT_CHOICE="$2"; shift 2 ;;
        --init=*) INIT_CHOICE="${1#*=}"; shift ;;
        --no-start) START=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

# ---- Validate options ----
case "$PORT" in
    ''|*[!0-9]*) echo "error: --port must be a number, got '$PORT'" >&2; exit 2 ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
    echo "error: --port must be between 1 and 65535, got $PORT" >&2; exit 2
fi
case "$INIT_CHOICE" in
    auto|systemd|openrc|sysv|none) ;;
    *) echo "error: --init must be auto, systemd, openrc, sysv or none" >&2; exit 2 ;;
esac
if [ -z "$STORAGE_PATH" ]; then STORAGE_PATH="$DATA_DIR"; fi
TOKEN_DIR="${DATA_DIR}/tokens"
if [ -z "$PUBLIC_URL" ]; then PUBLIC_URL="http://localhost:${PORT}"; fi
for dir in "$DATA_DIR" "$CONFIG_DIR" "$LOG_DIR" "$INSTALL_DIR" "$STORAGE_PATH"; do
    case "$dir" in
        /*) ;;
        *) echo "error: directories must be absolute paths, got '$dir'" >&2; exit 2 ;;
    esac
    case "$dir" in
        *"|"*|*"&"*) echo "error: directory path contains unsupported characters: '$dir'" >&2; exit 2 ;;
    esac
done

# ---- Detect the system ----
if [ "$(uname -s)" != "Linux" ]; then
    echo "error: only Linux is supported (detected $(uname -s))" >&2; exit 1
fi
OS_NAME="Linux"
if [ -r /etc/os-release ]; then
    OS_NAME=$( ( . /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-${ID:-Linux}}" ) )
fi
case "$(uname -m)" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) echo "error: unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
LIBC="glibc"
if [ -f /etc/alpine-release ] || ls /lib/ld-musl-*.so.1 >/dev/null 2>&1; then
    LIBC="musl"
elif command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl; then
    LIBC="musl"
fi

detect_init() {
    if [ -d /run/systemd/system ] || [ "$(cat /proc/1/comm 2>/dev/null || true)" = "systemd" ]; then
        printf 'systemd'; return
    fi
    if command -v rc-update >/dev/null 2>&1 && command -v rc-service >/dev/null 2>&1 && [ -d /etc/init.d ]; then
        printf 'openrc'; return
    fi
    if [ -d /etc/init.d ] && { command -v update-rc.d >/dev/null 2>&1 || command -v chkconfig >/dev/null 2>&1; }; then
        printf 'sysv'; return
    fi
    printf 'none'
}
if [ "$INIT_CHOICE" = "auto" ]; then
    INIT=$(detect_init)
else
    INIT="$INIT_CHOICE"
fi

if [ "$(id -u)" -eq 0 ]; then
    SUDO=""
elif command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
else
    echo "error: run this script as root, or install sudo" >&2; exit 1
fi
asroot() {
    if [ -n "$SUDO" ]; then $SUDO "$@"; else "$@"; fi
}

TMPDIR_NORA=$(mktemp -d "${TMPDIR:-/tmp}/nora-install.XXXXXX")
cleanup() {
    rm -rf "$TMPDIR_NORA" /tmp/nora.env /tmp/nora.service /tmp/nora.service.new \
        /tmp/nora.init /tmp/nora.init.new 2>/dev/null || true
}
trap cleanup 0

echo "Detected: ${OS_NAME} / ${ARCH} / ${LIBC} / init=${INIT}"

download() {
    url="$1"; out="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 --retry 2 -o "$out" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 30 -O "$out" "$url"
    else
        echo "error: curl or wget is required" >&2; return 1
    fi
}

# ---- Resolve and download the binary ----
BIN_TMP="$TMPDIR_NORA/nora"
SELECTED_NAME=""
if [ -n "$BINARY_FILE" ]; then
    if [ ! -f "$BINARY_FILE" ]; then
        echo "error: binary not found: $BINARY_FILE" >&2; exit 1
    fi
    cp "$BINARY_FILE" "$BIN_TMP"
    SELECTED_NAME=$(basename "$BINARY_FILE")
elif [ -n "$BINARY_URL" ]; then
    echo "Downloading ${BINARY_URL}..."
    if ! download "$BINARY_URL" "$BIN_TMP"; then
        echo "error: failed to download $BINARY_URL" >&2; exit 1
    fi
    SELECTED_NAME=$(basename "$BINARY_URL")
else
    if [ "$LIBC" = "musl" ]; then
        ASSETS="nora-linux-${ARCH}-musl nora-linux-${ARCH}"
    else
        ASSETS="nora-linux-${ARCH} nora-linux-${ARCH}-musl"
    fi
    TAG=""
    if [ -n "$BASE_URL" ]; then
        if [ -n "$VERSION" ] && [ "$VERSION" != "latest" ]; then
            TAG="$VERSION"
            BASES="${BASE_URL%/}/${VERSION} ${BASE_URL%/}"
        else
            BASES="${BASE_URL%/}"
        fi
    else
        GITHUB_RELEASES="https://github.com/${GITHUB_REPO}/releases"
        if [ -n "$VERSION" ] && [ "$VERSION" != "latest" ]; then
            TAG="$VERSION"
            BASES="${GITHUB_RELEASES}/download/${TAG}"
        else
            if download "https://api.github.com/repos/${GITHUB_REPO}/releases/latest" "$TMPDIR_NORA/latest.json" 2>/dev/null; then
                TAG=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMPDIR_NORA/latest.json" | head -n 1)
            fi
            if [ -n "$TAG" ]; then
                BASES="${GITHUB_RELEASES}/download/${TAG}"
            else
                echo "warning: could not resolve the latest GitHub release tag; trying latest/download without checksum" >&2
                BASES="${GITHUB_RELEASES}/latest/download"
            fi
        fi
    fi
    FOUND_BASE=""
    for base in $BASES; do
        for asset in $ASSETS; do
            url="${base}/${asset}"
            echo "Downloading ${url}..."
            if download "$url" "$BIN_TMP" 2>/dev/null; then
                FOUND_BASE="$base"
                SELECTED_NAME="$asset"
                break
            fi
        done
        if [ -n "$FOUND_BASE" ]; then break; fi
    done
    if [ -z "$FOUND_BASE" ]; then
        echo "error: could not download a NORA binary for ${ARCH}/${LIBC}" >&2
        echo "       tried: ${ASSETS} under: ${BASES}" >&2
        echo "       hint: pass --version TAG, --base-url URL, --binary-url URL or --binary FILE" >&2
        exit 1
    fi
    SUMS_FILE=""
    if [ -n "$TAG" ] && download "${FOUND_BASE}/nora-${TAG}-SHA256SUMS" "$TMPDIR_NORA/SHA256SUMS" 2>/dev/null; then
        SUMS_FILE="$TMPDIR_NORA/SHA256SUMS"
    fi
    if [ -z "$SUMS_FILE" ] && download "${FOUND_BASE}/SHA256SUMS" "$TMPDIR_NORA/SHA256SUMS" 2>/dev/null; then
        SUMS_FILE="$TMPDIR_NORA/SHA256SUMS"
    fi
    if [ -n "$SUMS_FILE" ]; then
        want=$(awk -v name="$SELECTED_NAME" '{
            n=$2; sub(/^\*/, "", n);
            if (n == name) { print $1; exit }
        }' "$SUMS_FILE")
        if [ -n "$want" ]; then
            got=""
            if command -v sha256sum >/dev/null 2>&1; then
                got=$(sha256sum "$BIN_TMP" | awk '{print $1}')
            elif command -v shasum >/dev/null 2>&1; then
                got=$(shasum -a 256 "$BIN_TMP" | awk '{print $1}')
            fi
            if [ -n "$got" ]; then
                if [ "$got" != "$want" ]; then
                    echo "error: SHA256 mismatch for ${SELECTED_NAME} (expected ${want}, got ${got})" >&2
                    exit 1
                fi
                echo "SHA256 verified."
            fi
        fi
    else
        echo "warning: no SHA256SUMS found at ${FOUND_BASE}; skipping checksum" >&2
    fi
fi
chmod 0755 "$BIN_TMP"
if ! "$BIN_TMP" --version >/dev/null 2>&1; then
    echo "error: the downloaded binary cannot run on this system (${OS_NAME}/${ARCH}/${LIBC})" >&2
    echo "       hint: use --binary-url for a binary built for this platform" >&2
    exit 1
fi
BIN_VERSION=$("$BIN_TMP" --version 2>/dev/null | head -n 1 || true)

# ---- User and directories ----
NOLOGIN=""
for p in /sbin/nologin /usr/sbin/nologin /bin/false /usr/bin/false; do
    if [ -x "$p" ]; then NOLOGIN="$p"; break; fi
done
if [ -z "$NOLOGIN" ]; then NOLOGIN=/bin/false; fi
if ! grep -q "^${SERVICE_USER}:" /etc/group 2>/dev/null; then
    if command -v groupadd >/dev/null 2>&1; then
        asroot groupadd --system "$SERVICE_USER" >/dev/null 2>&1 || true
    elif command -v addgroup >/dev/null 2>&1; then
        asroot addgroup -S "$SERVICE_USER" >/dev/null 2>&1 || true
    fi
fi
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
        if grep -q "^${SERVICE_USER}:" /etc/group 2>/dev/null; then
            asroot useradd --system --gid "$SERVICE_USER" --home-dir "$DATA_DIR" --create-home --shell "$NOLOGIN" "$SERVICE_USER"
        else
            asroot useradd --system --user-group --home-dir "$DATA_DIR" --create-home --shell "$NOLOGIN" "$SERVICE_USER"
        fi
    elif command -v adduser >/dev/null 2>&1; then
        if grep -q "^${SERVICE_USER}:" /etc/group 2>/dev/null; then
            asroot adduser -S -D -H -h "$DATA_DIR" -s "$NOLOGIN" -G "$SERVICE_USER" "$SERVICE_USER"
        else
            asroot adduser -S -D -H -h "$DATA_DIR" -s "$NOLOGIN" "$SERVICE_USER"
        fi
    fi
fi
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    echo "error: could not create the service user ${SERVICE_USER} (need useradd or adduser)" >&2
    exit 1
fi
asroot mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$DATA_DIR" "$TOKEN_DIR" "$LOG_DIR" "$STORAGE_PATH"
asroot chown "$SERVICE_USER:$SERVICE_USER" "$CONFIG_DIR" "$DATA_DIR" "$TOKEN_DIR" "$LOG_DIR" "$STORAGE_PATH"

# ---- Binary ----
asroot cp "$BIN_TMP" "${INSTALL_DIR}/nora.new"
asroot chmod 0755 "${INSTALL_DIR}/nora.new"
asroot mv -f "${INSTALL_DIR}/nora.new" "${INSTALL_DIR}/nora"

# ---- Configuration ----
set_env_file() {
    file="$1"; key="$2"; value="$3"
    tmp="${file}.new"
    grep -v "^${key}=" "$file" > "$tmp" 2>/dev/null || true
    printf '%s=%s\n' "$key" "$value" >> "$tmp"
    mv "$tmp" "$file"
}
rm -f /tmp/nora.env
EFFECTIVE_PORT="$PORT"
EFFECTIVE_PUBLIC_URL="$PUBLIC_URL"
if [ ! -f "${CONFIG_DIR}/nora.env" ]; then
    cat > /tmp/nora.env << 'ENVEOF'
NORA_HOST=::
NORA_PORT=4000
# Clients on other hosts need your real address here (e.g. https://registry.example.com)
NORA_PUBLIC_URL=http://localhost:4000
NORA_STORAGE_PATH=/var/lib/nora
# Absolute path inside ReadWritePaths — the relative built-in default (data/tokens)
# resolves outside the ProtectSystem=strict sandbox and breaks token writes (#816).
NORA_AUTH_TOKEN_STORAGE=/var/lib/nora/tokens
ENVEOF
    set_env_file /tmp/nora.env "NORA_HOST" "$HOST"
    set_env_file /tmp/nora.env "NORA_PORT" "$PORT"
    set_env_file /tmp/nora.env "NORA_PUBLIC_URL" "$PUBLIC_URL"
    set_env_file /tmp/nora.env "NORA_STORAGE_PATH" "$STORAGE_PATH"
    set_env_file /tmp/nora.env "NORA_AUTH_TOKEN_STORAGE" "$TOKEN_DIR"
else
    cp "${CONFIG_DIR}/nora.env" /tmp/nora.env
    if [ "$PORT_SET" -eq 1 ]; then set_env_file /tmp/nora.env "NORA_PORT" "$PORT"; fi
    if [ "$HOST_SET" -eq 1 ]; then set_env_file /tmp/nora.env "NORA_HOST" "$HOST"; fi
    if [ "$PUBLIC_URL_SET" -eq 1 ]; then set_env_file /tmp/nora.env "NORA_PUBLIC_URL" "$PUBLIC_URL"; fi
    if [ "$STORAGE_SET" -eq 1 ]; then set_env_file /tmp/nora.env "NORA_STORAGE_PATH" "$STORAGE_PATH"; fi
    if [ "$DATA_SET" -eq 1 ]; then set_env_file /tmp/nora.env "NORA_AUTH_TOKEN_STORAGE" "$TOKEN_DIR"; fi
    if [ "$PORT_SET" -eq 0 ]; then
        existing_port=$(sed -n 's/^NORA_PORT=//p' /tmp/nora.env | tail -n 1)
        if [ -n "$existing_port" ]; then EFFECTIVE_PORT="$existing_port"; fi
    fi
    if [ "$PUBLIC_URL_SET" -eq 0 ]; then
        existing_url=$(sed -n 's/^NORA_PUBLIC_URL=//p' /tmp/nora.env | tail -n 1)
        if [ -n "$existing_url" ]; then
            EFFECTIVE_PUBLIC_URL="$existing_url"
        else
            EFFECTIVE_PUBLIC_URL="http://localhost:${EFFECTIVE_PORT}"
        fi
    fi
fi
asroot cp /tmp/nora.env "${CONFIG_DIR}/nora.env"
asroot chmod 0600 "${CONFIG_DIR}/nora.env"
asroot chown "$SERVICE_USER:$SERVICE_USER" "${CONFIG_DIR}/nora.env"

# ---- Service files ----
READWRITE="$DATA_DIR $LOG_DIR"
for p in "$STORAGE_PATH" "$TOKEN_DIR"; do
    case " $READWRITE " in
        *" $p "*) ;;
        *) READWRITE="$READWRITE $p" ;;
    esac
done
CHECKPATHS="$DATA_DIR $LOG_DIR"
for p in "$STORAGE_PATH" "$TOKEN_DIR"; do
    case " $CHECKPATHS " in
        *" $p "*) ;;
        *) CHECKPATHS="$CHECKPATHS $p" ;;
    esac
done
render_template() {
    src="$1"; dst="$2"
    sed -e "s|@INSTALL_DIR@|${INSTALL_DIR}|g" \
        -e "s|@CONFIG_DIR@|${CONFIG_DIR}|g" \
        -e "s|@DATA_DIR@|${DATA_DIR}|g" \
        -e "s|@LOG_DIR@|${LOG_DIR}|g" \
        -e "s|@STORAGE_PATH@|${STORAGE_PATH}|g" \
        -e "s|@TOKEN_DIR@|${TOKEN_DIR}|g" \
        -e "s|@USER@|${SERVICE_USER}|g" \
        -e "s|@READWRITE@|${READWRITE}|g" \
        -e "s|@CHECKPATHS@|${CHECKPATHS}|g" \
        "$src" > "$dst"
}

case "$INIT" in
    systemd)
        cat > "$TMPDIR_NORA/nora.service.in" <<'SVCEOF'
[Unit]
Description=NORA Artifact Registry
Documentation=https://getnora.dev
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=@USER@
Group=@USER@
ExecStart=@INSTALL_DIR@/nora serve
# `systemctl reload nora`: re-read config.toml in place (curation policy, see the deployment guide)
ExecReload=/bin/kill -HUP $MAINPID
WorkingDirectory=@CONFIG_DIR@
Restart=on-failure
RestartSec=5
# A configuration error (EX_CONFIG) stops the service instead of restarting into it
RestartPreventExitStatus=78
LimitNOFILE=65535
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=@READWRITE@
PrivateTmp=true
EnvironmentFile=-@CONFIG_DIR@/nora.env

[Install]
WantedBy=multi-user.target
SVCEOF
        render_template "$TMPDIR_NORA/nora.service.in" /tmp/nora.service
        asroot cp /tmp/nora.service /etc/systemd/system/nora.service
        asroot chmod 0644 /etc/systemd/system/nora.service
        if command -v systemctl >/dev/null 2>&1; then
            asroot systemctl daemon-reload >/dev/null 2>&1 || true
            asroot systemctl enable nora >/dev/null 2>&1 || true
            if [ "$START" -eq 1 ]; then
                if ! asroot systemctl restart nora >/dev/null 2>&1; then
                    asroot systemctl start nora || { echo "error: failed to start nora.service" >&2; exit 1; }
                fi
            fi
        else
            echo "warning: systemctl not found; service installed but not enabled/started" >&2
        fi
        ;;
    openrc)
        cat > "$TMPDIR_NORA/nora.openrc.in" <<'OPENRCEOF'
#!/sbin/openrc-run

name="nora"
description="NORA Artifact Registry"

command="@INSTALL_DIR@/nora"
command_args="serve"
command_user="@USER@:@USER@"
command_background="yes"
pidfile="/run/${RC_SVCNAME}.pid"
output_log="@LOG_DIR@/nora.log"
error_log="@LOG_DIR@/nora.err"

if [ -f @CONFIG_DIR@/nora.env ]; then
    set -a
    . @CONFIG_DIR@/nora.env
    set +a
fi

depend() {
    need net
    after firewall
}

start_pre() {
    checkpath -d -o @USER@:@USER@ -m 0755 @CHECKPATHS@
}

reload() {
    start-stop-daemon --signal HUP --pidfile "$pidfile"
}
OPENRCEOF
        render_template "$TMPDIR_NORA/nora.openrc.in" /tmp/nora.init
        asroot cp /tmp/nora.init /etc/init.d/nora
        asroot chmod 0755 /etc/init.d/nora
        if command -v rc-update >/dev/null 2>&1; then
            asroot rc-update add nora default >/dev/null 2>&1 || true
        fi
        if command -v rc-service >/dev/null 2>&1; then
            if [ "$START" -eq 1 ]; then
                if ! asroot rc-service nora restart >/dev/null 2>&1; then
                    asroot rc-service nora start || { echo "error: failed to start nora service" >&2; exit 1; }
                fi
            fi
        else
            echo "warning: rc-service not found; service installed but not enabled/started" >&2
        fi
        ;;
    sysv)
        cat > "$TMPDIR_NORA/nora.sysv.in" <<'SYSVEOF'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          nora
# Required-Start:    $network $remote_fs
# Required-Stop:     $network $remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: NORA Artifact Registry
# Description:       NORA Artifact Registry
### END INIT INFO

NAME=nora
DAEMON="@INSTALL_DIR@/nora"
DAEMON_ARGS="serve"
RUN_USER="@USER@"
PIDFILE="/run/nora.pid"
LOGDIR="@LOG_DIR@"
CONFIG="@CONFIG_DIR@/nora.env"

if [ -f "$CONFIG" ]; then
    set -a
    . "$CONFIG"
    set +a
fi

running() {
    [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null
}

start() {
    if running; then echo "$NAME is already running"; return 0; fi
    if command -v start-stop-daemon >/dev/null 2>&1; then
        start-stop-daemon --start --background --make-pidfile --pidfile "$PIDFILE" \
            --chuid "$RUN_USER" --chdir "@CONFIG_DIR@" --exec "$DAEMON" -- $DAEMON_ARGS
    else
        su -s /bin/sh "$RUN_USER" -c "cd @CONFIG_DIR@ && nohup $DAEMON $DAEMON_ARGS >> \"$LOGDIR/nora.log\" 2>&1 & echo \$! > \"$PIDFILE\""
    fi
}

stop() {
    if ! running; then return 0; fi
    if command -v start-stop-daemon >/dev/null 2>&1; then
        start-stop-daemon --stop --pidfile "$PIDFILE" --retry 15
    else
        kill "$(cat "$PIDFILE")" 2>/dev/null || true
    fi
    rm -f "$PIDFILE"
}

status() {
    if running; then
        echo "$NAME is running (pid $(cat "$PIDFILE"))"
        return 0
    fi
    echo "$NAME is not running"
    return 3
}

case "$1" in
    start) start ;;
    stop) stop ;;
    restart|reload) stop; start ;;
    status) status ;;
    *) echo "Usage: $0 {start|stop|restart|status}" >&2; exit 2 ;;
esac
SYSVEOF
        render_template "$TMPDIR_NORA/nora.sysv.in" /tmp/nora.init
        asroot cp /tmp/nora.init /etc/init.d/nora
        asroot chmod 0755 /etc/init.d/nora
        if command -v update-rc.d >/dev/null 2>&1; then
            asroot update-rc.d nora defaults >/dev/null 2>&1 || true
        elif command -v chkconfig >/dev/null 2>&1; then
            asroot chkconfig --add nora >/dev/null 2>&1 || true
        fi
        if [ "$START" -eq 1 ]; then
            asroot /etc/init.d/nora restart || { echo "error: failed to start nora" >&2; exit 1; }
        fi
        ;;
    none)
        echo "warning: no supported init system detected; autostart was not configured" >&2
        echo "         start manually: NORA_CONFIG_PATH=${CONFIG_DIR}/config.toml ${INSTALL_DIR}/nora serve" >&2
        ;;
esac

# ---- Health check ----
if [ "$START" -eq 1 ] && [ "$INIT" != "none" ]; then
    HEALTH_URL="http://127.0.0.1:${EFFECTIVE_PORT}/health"
    READY=0
    i=0
    while [ "$i" -lt 15 ]; do
        if command -v curl >/dev/null 2>&1 && curl -fsS --max-time 2 "$HEALTH_URL" >/dev/null 2>&1; then
            READY=1; break
        fi
        if command -v wget >/dev/null 2>&1 && wget -q -T 2 -O /dev/null "$HEALTH_URL" >/dev/null 2>&1; then
            READY=1; break
        fi
        i=$((i + 1))
        sleep 1
    done
    if [ "$READY" -eq 1 ]; then
        echo "Health check passed: ${HEALTH_URL}"
    else
        echo "error: service did not become healthy at ${HEALTH_URL}" >&2
        echo "       check the service logs (${LOG_DIR}/nora.log)" >&2
        exit 1
    fi
fi

# ---- Summary ----
echo ""
echo "NORA installed successfully!"
echo ""
echo "  Detected: ${OS_NAME} / ${ARCH} / ${LIBC} / init=${INIT}"
echo "  Binary:   ${INSTALL_DIR}/nora"
echo "  Config:   ${CONFIG_DIR}/nora.env"
echo "  Data:     ${DATA_DIR}"
echo "  Version:  ${BIN_VERSION:-unknown}"
echo ""
case "$INIT" in
    systemd) SERVICE_HINT="systemctl status nora"; START_HINT="systemctl start nora" ;;
    openrc) SERVICE_HINT="rc-service nora status"; START_HINT="rc-service nora start" ;;
    sysv) SERVICE_HINT="/etc/init.d/nora status"; START_HINT="/etc/init.d/nora start" ;;
    *) SERVICE_HINT="start manually"; START_HINT="${INSTALL_DIR}/nora serve" ;;
esac
if [ "$START" -eq 0 ]; then
    echo "The service is installed and enabled for autostart but was not started (--no-start)."
    echo "Start it with: ${START_HINT}"
else
    echo "Service: ${SERVICE_HINT}"
fi
echo "Public URL: ${EFFECTIVE_PUBLIC_URL}"
echo ""
echo "Next steps:"
echo "  1. Edit ${CONFIG_DIR}/nora.env (and ${CONFIG_DIR}/config.toml for S3/other settings)"
echo "  2. Restart: ${START_HINT}"
echo "  3. Check:   curl http://127.0.0.1:${EFFECTIVE_PORT}/health"
echo ""
