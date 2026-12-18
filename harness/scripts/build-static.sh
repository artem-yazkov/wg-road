#!/usr/bin/env bash
# Build static Linux binaries (musl) for the Rust CLIs.
set -euo pipefail
cd "$(dirname "$0")/../.."
TARGET="${STATIC_TARGET:-x86_64-unknown-linux-musl}"
cargo build --release --locked --target "$TARGET" -p wg-road-cli --bin wg-road-cli --bin wg-road-srv --bin wg-road
mkdir -p build/static
cp "build/cargo/$TARGET/release/wg-road-cli" "build/cargo/$TARGET/release/wg-road-srv" "build/cargo/$TARGET/release/wg-road" build/static/
if [ -f "build/cargo/$TARGET/release/libwg_road.so" ]; then
  cp "build/cargo/$TARGET/release/libwg_road.so" build/static/wg-road.so
fi
file build/static/wg-road-cli build/static/wg-road-srv build/static/wg-road
ls -l build/static
