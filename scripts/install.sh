#!/usr/bin/env bash
set -euo pipefail

# inspectord installer (Linux x86_64 prebuilt binaries + ABI-verified inspector.so,
# with automatic fallback guidance or source build inside a git checkout).

REPO="${INSPECTORD_REPO:-hohphu8/inspectord}"
VERSION="${INSPECTORD_VERSION:-latest}"
PREFIX="${INSPECTORD_PREFIX:-/usr/local}"
DOWNLOAD_BASE="${INSPECTORD_DOWNLOAD_BASE:-}"
MIN_GLIBC_MAJOR=2
MIN_GLIBC_MINOR=35
PHP_BIN="${PHP:-}"
FROM_SOURCE=0
INSTALL_EXT=1
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: install.sh [options]

Options:
  --version TAG     Release tag to install (e.g. v0.3.0, default: latest)
  --prefix DIR      Install prefix for bin/ and share/ (default: /usr/local)
  --php PATH        Target PHP binary for inspector.so ABI detection
  --from-source     Build from local repository source instead of downloading release
  --no-ext          Install inspectord, inspector-dump, UI, and inspector-doctor only
  --dry-run         Print detected environment and planned actions without modifying files
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) VERSION="${2:-}"; shift 2 ;;
        --prefix) PREFIX="${2:-}"; shift 2 ;;
        --php) PHP_BIN="${2:-}"; shift 2 ;;
        --from-source) FROM_SOURCE=1; shift ;;
        --no-ext) INSTALL_EXT=0; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

OS="$(uname -s)"
ARCH="$(uname -m)"
if [[ "$OS" != "Linux" ]]; then
    echo "Error: inspectord requires Linux (detected: ${OS}). Use docker compose on macOS/Windows." >&2
    exit 1
fi

if [[ -z "$PHP_BIN" ]]; then
    for cand in php php8.4 php8.5 php8.3 php8.2; do
        if command -v "$cand" >/dev/null 2>&1; then
            PHP_BIN="$(command -v "$cand")"
            break
        fi
    done
elif [[ "$PHP_BIN" != */* ]] && command -v "$PHP_BIN" >/dev/null 2>&1; then
    PHP_BIN="$(command -v "$PHP_BIN")"
fi

PHP_MINOR=""
PHP_ZTS=""
PHP_DEBUG=""
PHP_EXT_DIR=""
if [[ -n "$PHP_BIN" && -x "$PHP_BIN" ]]; then
    PHP_MINOR="$("$PHP_BIN" -r 'echo PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION;')"
    PHP_ZTS="$("$PHP_BIN" -r 'echo PHP_ZTS ? "zts" : "nts";')"
    PHP_DEBUG="$("$PHP_BIN" -r 'echo PHP_DEBUG ? "debug" : "release";')"
    PHP_EXT_DIR="$("$PHP_BIN" -r 'echo ini_get("extension_dir");')"
fi

verify_sha256() {
    local sums_file="$1"
    local target_file="$2"
    local base
    base="$(basename "$target_file")"
    local expected
    expected="$(awk -v f="$base" '$2 == f || $2 == ("*" f) { print $1; exit }' "$sums_file")"
    if [[ -z "$expected" ]]; then
        echo "Error: checksum entry not found for ${base} in SHA256SUMS.txt" >&2
        return 1
    fi
    local actual
    actual="$(sha256sum "$target_file" | awk '{print $1}')"
    if [[ "$actual" != "$expected" ]]; then
        echo "Error: SHA256 mismatch for ${base} (expected ${expected}, got ${actual})" >&2
        return 1
    fi
    echo "Verified SHA256 for ${base}"
}

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "Dry run summary:"
    echo "  Repo        : ${REPO}"
    echo "  Version     : ${VERSION}"
    echo "  Platform    : ${OS} ${ARCH}"
    echo "  Prefix      : ${PREFIX}"
    echo "  PHP         : ${PHP_BIN:-none} (${PHP_MINOR:-n/a} ${PHP_ZTS:-} ${PHP_DEBUG:-})"
    echo "  Ext dir     : ${PHP_EXT_DIR:-n/a}"
    echo "  From source : ${FROM_SOURCE}"
    echo "  Install ext : ${INSTALL_EXT}"
    exit 0
fi

if [[ "$INSTALL_EXT" -eq 1 && ( -z "$PHP_MINOR" || -z "$PHP_EXT_DIR" ) ]]; then
    echo "Error: specify a valid PHP CLI with --php or use --no-ext." >&2
    exit 1
fi

run_doctor() {
    if [[ "$INSTALL_EXT" -eq 1 ]]; then
        "${PREFIX}/bin/inspector-doctor" --php "$PHP_BIN" --ext "$PHP_EXT_DIR/inspector.so" --no-daemon
    fi
}

if [[ "$FROM_SOURCE" -eq 1 ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
    if [[ ! -f "${REPO_ROOT}/CMakeLists.txt" ]]; then
        echo "Error: --from-source must be run from an inspectord source checkout." >&2
        exit 1
    fi
    echo "Building inspectord from source..."
    if [[ -n "$PHP_BIN" && "$INSTALL_EXT" -eq 1 ]]; then
        PHPIZE_BIN="phpize${PHP_MINOR}"
        PHP_CONFIG_BIN="php-config${PHP_MINOR}"
        command -v "$PHPIZE_BIN" >/dev/null 2>&1 || PHPIZE_BIN="phpize"
        command -v "$PHP_CONFIG_BIN" >/dev/null 2>&1 || PHP_CONFIG_BIN="php-config"
        make -C "$REPO_ROOT" PHP="$PHP_BIN" PHPIZE="$PHPIZE_BIN" PHP_CONFIG="$PHP_CONFIG_BIN" all
    else
        make -C "$REPO_ROOT" core
    fi
    install -d "${PREFIX}/bin" "${PREFIX}/share/inspectord"
    install -m 0755 "${REPO_ROOT}/build/daemon/inspectord" "${PREFIX}/bin/inspectord"
    install -m 0755 "${REPO_ROOT}/build/cli/inspector-dump" "${PREFIX}/bin/inspector-dump"
    install -m 0755 "${REPO_ROOT}/bin/inspector-doctor" "${PREFIX}/bin/inspector-doctor"
    rm -rf "${PREFIX}/share/inspectord/ui"
    cp -r "${REPO_ROOT}/ui" "${PREFIX}/share/inspectord/ui"
    if [[ "$INSTALL_EXT" -eq 1 && -n "$PHP_EXT_DIR" && -f "${REPO_ROOT}/ext/modules/inspector.so" ]]; then
        install -d "$PHP_EXT_DIR"
        install -m 0755 "${REPO_ROOT}/ext/modules/inspector.so" "${PHP_EXT_DIR}/inspector.so"
        echo "Installed inspector.so -> ${PHP_EXT_DIR}/inspector.so"
    fi
    echo "Installed inspectord binaries into ${PREFIX}/bin and UI into ${PREFIX}/share/inspectord/ui"
    run_doctor
    exit 0
fi

if [[ "$ARCH" != "x86_64" ]]; then
    echo "Prebuilt binaries are published for Linux x86_64 (detected: ${ARCH})."
    echo "Build from source instead: git clone https://github.com/${REPO}.git && cd inspectord && ./scripts/install.sh --from-source"
    exit 1
fi

check_glibc_compat() {
    local glibc_ver=""
    if command -v getconf >/dev/null 2>&1; then
        glibc_ver="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}' || true)"
    fi
    if [[ -z "$glibc_ver" ]] && command -v ldd >/dev/null 2>&1; then
        local ldd_out
        ldd_out="$(ldd --version 2>&1 | head -n 1 || true)"
        if [[ "$ldd_out" == *musl* ]]; then
            echo "Error: prebuilt Linux x86_64 binaries require glibc >= ${MIN_GLIBC_MAJOR}.${MIN_GLIBC_MINOR} (detected musl / Alpine)." >&2
            echo "Build from source instead: ./scripts/install.sh --from-source (or use docker compose)." >&2
            return 1
        fi
        glibc_ver="$(printf '%s\n' "$ldd_out" | grep -oE '[0-9]+\.[0-9]+$' | head -n 1 || true)"
    fi
    if [[ "$glibc_ver" =~ ^([0-9]+)\.([0-9]+) ]]; then
        local maj="${BASH_REMATCH[1]}"
        local min="${BASH_REMATCH[2]}"
        if (( maj < MIN_GLIBC_MAJOR || (maj == MIN_GLIBC_MAJOR && min < MIN_GLIBC_MINOR) )); then
            echo "Error: prebuilt binaries require glibc >= ${MIN_GLIBC_MAJOR}.${MIN_GLIBC_MINOR} (detected glibc ${glibc_ver})." >&2
            echo "Build from source instead: git clone https://github.com/${REPO}.git && cd inspectord && ./scripts/install.sh --from-source" >&2
            return 1
        fi
    fi
    return 0
}

check_glibc_compat

for tool in curl tar sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Error: required tool '${tool}' not found." >&2
        exit 1
    fi
done

if [[ -n "$DOWNLOAD_BASE" ]]; then
    BASE_URL="${DOWNLOAD_BASE%/}"
    if [[ "$VERSION" == "latest" ]]; then
        echo "Error: pass --version TAG when INSPECTORD_DOWNLOAD_BASE is set." >&2
        exit 1
    fi
else
    if [[ "$VERSION" == "latest" ]]; then
        VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
        if [[ -z "$VERSION" ]]; then
            echo "Error: could not resolve latest release tag from GitHub. Pass --version vX.Y.Z or --from-source." >&2
            exit 1
        fi
    fi
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi
TMP_DIR="$(mktemp -d /tmp/inspectord-install.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading inspectord ${VERSION} (${OS} ${ARCH})..."
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

CORE_TAR="inspectord-${VERSION}-linux-x86_64.tar.gz"
curl -fsSL "${BASE_URL}/${CORE_TAR}" -o "${TMP_DIR}/${CORE_TAR}"
verify_sha256 "${TMP_DIR}/SHA256SUMS.txt" "${TMP_DIR}/${CORE_TAR}"

tar -C "$TMP_DIR" -xzf "${TMP_DIR}/${CORE_TAR}"
PKG_DIR="${TMP_DIR}/inspectord-${VERSION}-linux-x86_64"

if [[ "$INSTALL_EXT" -eq 1 ]]; then
    if [[ "$PHP_ZTS" != "nts" || "$PHP_DEBUG" != "release" || ! "$PHP_MINOR" =~ ^8\.(2|3|4|5)$ ]]; then
        echo "Error: prebuilt inspector.so requires PHP 8.2-8.5 NTS release. Use --no-ext or --from-source." >&2
        exit 1
    fi
    EXT_TAR="inspector-php${PHP_MINOR}-nts-linux-x86_64.tar.gz"
    curl -fsSL "${BASE_URL}/${EXT_TAR}" -o "${TMP_DIR}/${EXT_TAR}"
    verify_sha256 "${TMP_DIR}/SHA256SUMS.txt" "${TMP_DIR}/${EXT_TAR}"
    tar -C "$TMP_DIR" -xzf "${TMP_DIR}/${EXT_TAR}"
    "$PHP_BIN" -n -d "extension=${TMP_DIR}/inspector.so" -r 'exit(extension_loaded("inspector") ? 0 : 1);'
fi

install -d "${PREFIX}/bin" "${PREFIX}/share/inspectord"
install -m 0755 "${PKG_DIR}/bin/inspectord" "${PREFIX}/bin/inspectord"
install -m 0755 "${PKG_DIR}/bin/inspector-dump" "${PREFIX}/bin/inspector-dump"
install -m 0755 "${PKG_DIR}/bin/inspector-doctor" "${PREFIX}/bin/inspector-doctor"
rm -rf "${PREFIX}/share/inspectord/ui"
cp -r "${PKG_DIR}/share/inspectord/ui" "${PREFIX}/share/inspectord/ui"
echo "Installed inspectord, inspector-dump, inspector-doctor -> ${PREFIX}/bin"

if [[ "$INSTALL_EXT" -eq 1 ]]; then
    install -d "$PHP_EXT_DIR"
    install -m 0755 "${TMP_DIR}/inspector.so" "${PHP_EXT_DIR}/inspector.so"
    echo "Installed ABI-verified inspector.so -> ${PHP_EXT_DIR}/inspector.so"
fi
run_doctor
