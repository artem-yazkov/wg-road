#!/usr/bin/env bash
# Build static Linux binaries (musl) for the Rust CLIs.
set -euo pipefail
cd "$(dirname "$0")/../.."
TARGET="${STATIC_TARGET:-x86_64-unknown-linux-musl}"
cargo build --release --locked --target "$TARGET" -p cli-rs --bin wg-client-rust --bin wg-server-rust --bin wg-road
mkdir -p build/static
cp "build/cargo/$TARGET/release/wg-client-rust" "build/cargo/$TARGET/release/wg-server-rust" "build/cargo/$TARGET/release/wg-road" build/static/
if [ -f "build/cargo/$TARGET/release/libcore_rs.so" ]; then
  cp "build/cargo/$TARGET/release/libcore_rs.so" build/static/
fi
file build/static/wg-client-rust build/static/wg-server-rust build/static/wg-road
ls -l build/static
