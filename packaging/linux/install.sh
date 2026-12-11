#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

LIB_PATH=""
CLI_PATH=""

if [ -f "$REPO_ROOT/dist/linux-x86_64/libopendis.so" ] && [ -f "$REPO_ROOT/dist/linux-x86_64/opendis" ] && [ "${OPENDIS_FORCE_BUILD:-0}" != "1" ]; then
  LIB_PATH="$REPO_ROOT/dist/linux-x86_64/libopendis.so"
  CLI_PATH="$REPO_ROOT/dist/linux-x86_64/opendis"
  echo "Using prebuilt Linux binaries from dist/linux-x86_64/"
else
  if ! command -v cargo >/dev/null 2>&1; then
    echo "cargo not found and no prebuilt binaries found. Install Rust or build via packaging/arch/PKGBUILD." >&2
    exit 1
  fi
  echo "Building OpenDis for Linux..."
  cargo build --release -p drover-linux-preload -p drover-linux-cli
  LIB_PATH="$REPO_ROOT/target/release/libopendis.so"
  CLI_PATH="$REPO_ROOT/target/release/opendis"
fi

mkdir -p "$HOME/.local/bin"
install -m755 "$CLI_PATH" "$HOME/.local/bin/opendis"
"$HOME/.local/bin/opendis" install --lib "$LIB_PATH"
