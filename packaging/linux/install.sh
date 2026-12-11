#!/usr/bin/env bash
set -euo pipefail

REPO_SLUG="abxai/OpenDis"
RELEASE_URL="https://github.com/${REPO_SLUG}/releases/latest/download/opendis-linux-x86_64.tar.gz"

FORCE_BUILD="${OPENDIS_FORCE_BUILD:-0}"
ACTION="install"

for arg in "$@"; do
  case "$arg" in
    --build) FORCE_BUILD="1" ;;
    --uninstall) ACTION="uninstall" ;;
    -h|--help)
      cat <<'EOF'
OpenDis Linux / CachyOS Installer

Usage:
  install.sh              Install prebuilt OpenDis (downloads latest release if needed)
  install.sh --build      Build from source with cargo (inside cloned repo)
  install.sh --uninstall  Remove OpenDis launcher patches and user binaries
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (use --help for usage)" >&2
      exit 1
      ;;
  esac
done

BIN_DIR="$HOME/.local/bin"
CLI_DEST="$BIN_DIR/opendis"

if [ "$ACTION" = "uninstall" ]; then
  if [ -x "$CLI_DEST" ]; then
    "$CLI_DEST" uninstall
    rm -f "$CLI_DEST"
    echo "Removed $CLI_DEST"
  elif command -v opendis >/dev/null 2>&1; then
    opendis uninstall
  else
    echo "OpenDis user install not found in $CLI_DEST."
  fi
  exit 0
fi

# Resolve repo root only if invoked from a file inside the repository
REPO_ROOT=""
SCRIPT_SOURCE="${BASH_SOURCE[0]:-}"
if [ -n "$SCRIPT_SOURCE" ] && [ -f "$SCRIPT_SOURCE" ]; then
  SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_SOURCE")" && pwd)"
  CANDIDATE_ROOT="$(cd "$SCRIPT_DIR/../.." 2>/dev/null && pwd || true)"
  if [ -n "$CANDIDATE_ROOT" ] && [ -f "$CANDIDATE_ROOT/Cargo.toml" ]; then
    REPO_ROOT="$CANDIDATE_ROOT"
  fi
fi

TMP_DIR=""
cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

LIB_PATH=""
CLI_PATH=""

if [ -n "$REPO_ROOT" ] && [ -f "$REPO_ROOT/dist/linux-x86_64/libopendis.so" ] && [ -f "$REPO_ROOT/dist/linux-x86_64/opendis" ] && [ "$FORCE_BUILD" != "1" ]; then
  LIB_PATH="$REPO_ROOT/dist/linux-x86_64/libopendis.so"
  CLI_PATH="$REPO_ROOT/dist/linux-x86_64/opendis"
  echo "Using prebuilt Linux binaries from dist/linux-x86_64/"
elif [ "$FORCE_BUILD" = "1" ]; then
  if [ -z "$REPO_ROOT" ]; then
    echo "--build requires running install.sh from inside a cloned OpenDis repository." >&2
    exit 1
  fi
  if ! command -v cargo >/dev/null 2>&1; then
    echo "cargo not found. On CachyOS/Arch, install it with: sudo pacman -S rust" >&2
    exit 1
  fi
  echo "Building OpenDis from source..."
  (cd "$REPO_ROOT" && cargo build --release -p drover-linux-preload -p drover-linux-cli)
  LIB_PATH="$REPO_ROOT/target/release/libopendis.so"
  CLI_PATH="$REPO_ROOT/target/release/opendis"
else
  ARCH="$(uname -m)"
  if [ "$ARCH" != "x86_64" ]; then
    echo "Prebuilt binaries are only available for x86_64 (detected: $ARCH)." >&2
    echo "Clone the repo and run with --build to compile from source." >&2
    exit 1
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required to download OpenDis. Install it with: sudo pacman -S curl" >&2
    exit 1
  fi
  if ! command -v tar >/dev/null 2>&1; then
    echo "tar is required to extract OpenDis." >&2
    exit 1
  fi

  TMP_DIR="$(mktemp -d)"
  echo "Downloading latest OpenDis release for Linux x86_64..."
  curl -fsSL "$RELEASE_URL" -o "$TMP_DIR/opendis-linux-x86_64.tar.gz"
  tar -xzf "$TMP_DIR/opendis-linux-x86_64.tar.gz" -C "$TMP_DIR"

  if [ ! -f "$TMP_DIR/libopendis.so" ] || [ ! -f "$TMP_DIR/opendis" ]; then
    echo "Downloaded archive is missing expected binaries (opendis, libopendis.so)." >&2
    exit 1
  fi

  LIB_PATH="$TMP_DIR/libopendis.so"
  CLI_PATH="$TMP_DIR/opendis"
fi

mkdir -p "$BIN_DIR"
install -m755 "$CLI_PATH" "$CLI_DEST"
echo "Installed $CLI_DEST"

"$CLI_DEST" install --lib "$LIB_PATH"

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo ""
    echo "Note: $BIN_DIR is not in your current PATH."
    echo "You can run '$CLI_DEST status' directly, or add this to your shell config (~/.bashrc or ~/.config/fish/config.fish):"
    echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
    ;;
esac
