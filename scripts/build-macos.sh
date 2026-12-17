#!/usr/bin/env bash
# Builds OpenDis for macOS (universal: Apple Silicon + Intel) into dist/macos/.
# Run on a Mac with Rust installed via rustup (https://rustup.rs) and the Xcode
# Command Line Tools (xcode-select --install).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/dist/macos"
TARGETS=(aarch64-apple-darwin x86_64-apple-darwin)

if [ "$(uname -s)" != "Darwin" ]; then
  echo "This script must run on macOS." >&2
  exit 1
fi
if ! command -v rustup >/dev/null 2>&1; then
  echo "rustup not found. Install Rust from https://rustup.rs, then run this again." >&2
  exit 1
fi

rustup target add "${TARGETS[@]}"

cd "$ROOT"
cargo test -p drover-core -p drover-macos-cli
for t in "${TARGETS[@]}"; do
  cargo build --release --target "$t" -p drover-macos-dylib -p drover-macos-cli
done

mkdir -p "$OUT"
lipo -create \
  "target/aarch64-apple-darwin/release/libopendis_macos.dylib" \
  "target/x86_64-apple-darwin/release/libopendis_macos.dylib" \
  -output "$OUT/libopendis.dylib"
lipo -create \
  "target/aarch64-apple-darwin/release/opendis-macos" \
  "target/x86_64-apple-darwin/release/opendis-macos" \
  -output "$OUT/opendis-macos"

# Every slice must be signed to load on Apple Silicon; ad-hoc is enough.
codesign --force --sign - "$OUT/libopendis.dylib"
codesign --force --sign - "$OUT/opendis-macos"

echo
echo "Built:"
echo "  $OUT/libopendis.dylib"
echo "  $OUT/opendis-macos"
echo
echo "Next: $OUT/opendis-macos install"
