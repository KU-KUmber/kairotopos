#!/usr/bin/env bash
#
# Regenerate the Swift and Kotlin bindings for kairotopos-ffi.
#
# Requirements:
#   * Rust toolchain (cargo on PATH, or in $CARGO_HOME/bin / $HOME/.cargo/bin)
#   * uniffi-bindgen 0.33.0 (the version pinned by Cargo.lock):
#       cargo install uniffi --version 0.33.0 --features cli --locked
#
# Usage:
#   scripts/gen-bindings.sh            # from anywhere; runs from the repo root
#   bash scripts/gen-bindings.sh
#
# Environment overrides:
#   UNIFFI_BINDGEN   path or name of the uniffi-bindgen executable
#   CARGO            path or name of the cargo executable
#
# The script builds the release cdylib for the host platform and regenerates
# bindings/kotlin and bindings/swift from scratch. Formatting is disabled
# (--no-format) so the output does not depend on whether ktlint / swift-format
# are installed and is byte-for-byte reproducible. Do not edit the generated
# files by hand; change crates/ffi and run this script instead.
set -euo pipefail

EXPECTED_UNIFFI="0.33.0"
BINDGEN="${UNIFFI_BINDGEN:-uniffi-bindgen}"
CARGO="${CARGO:-cargo}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

# cargo install puts binaries in $CARGO_HOME/bin (default: ~/.cargo/bin).
if [ -n "${CARGO_HOME:-}" ]; then
    PATH="$CARGO_HOME/bin:$PATH"
else
    PATH="$HOME/.cargo/bin:$PATH"
fi
export PATH

if ! command -v "$BINDGEN" >/dev/null 2>&1; then
    echo "error: '$BINDGEN' not found on PATH." >&2
    echo "       Install it with: cargo install uniffi --version $EXPECTED_UNIFFI --features cli --locked" >&2
    exit 1
fi

VERSION="$("$BINDGEN" --version 2>&1 | tr -d '\r' | sed -e 's/.* //')"
if [ "$VERSION" != "$EXPECTED_UNIFFI" ]; then
    echo "error: uniffi-bindgen $VERSION found, but version $EXPECTED_UNIFFI is required." >&2
    echo "       Install the pinned version: cargo install uniffi --version $EXPECTED_UNIFFI --features cli --locked" >&2
    exit 1
fi

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) LIB="target/release/kairotopos_ffi.dll" ;;
    Darwin)               LIB="target/release/libkairotopos_ffi.dylib" ;;
    *)                    LIB="target/release/libkairotopos_ffi.so" ;;
esac

echo "==> cargo build -p kairotopos-ffi --release"
"$CARGO" build -p kairotopos-ffi --release
if [ ! -f "$LIB" ]; then
    echo "error: expected release library not found: $LIB" >&2
    exit 1
fi

# Start from empty output directories so removed exports/types do not linger.
rm -rf bindings/kotlin bindings/swift
mkdir -p bindings/kotlin bindings/swift

echo "==> uniffi-bindgen $VERSION (Kotlin) -> bindings/kotlin"
"$BINDGEN" generate "$LIB" --language kotlin --out-dir bindings/kotlin --no-format

echo "==> uniffi-bindgen $VERSION (Swift) -> bindings/swift"
"$BINDGEN" generate "$LIB" --language swift --out-dir bindings/swift --no-format

EXPECTED_FILES=(
    "bindings/kotlin/uniffi/kairotopos_ffi/kairotopos_ffi.kt"
    "bindings/swift/kairotopos_ffi.swift"
    "bindings/swift/kairotopos_ffiFFI.h"
    "bindings/swift/kairotopos_ffiFFI.modulemap"
)
for file in "${EXPECTED_FILES[@]}"; do
    if [ ! -f "$file" ]; then
        echo "error: generation did not produce $file" >&2
        exit 1
    fi
done

echo "==> generated files"
total=0
for file in "${EXPECTED_FILES[@]}"; do
    bytes="$(wc -c < "$file" | tr -d '[:space:]')"
    total=$((total + bytes))
    printf '%9d  %s\n' "$bytes" "$file"
done
printf '%9d  total (%d files)\n' "$total" "${#EXPECTED_FILES[@]}"
echo "Bindings regenerated. Review 'git status --short bindings' before committing."
