#!/usr/bin/env bash
# Run wg-road under AddressSanitizer when a nightly toolchain is available.
set -euo pipefail
cd "$(dirname "$0")/../.."

# Do not invoke `cargo +nightly` here: rustup auto-installs a missing nightly
# toolchain, which turns this optional check in the unit image into a large
# network download and can stall CI. The dedicated sanitizer job installs
# nightly explicitly before calling this script.
if ! command -v rustup >/dev/null 2>&1 \
    || ! rustup toolchain list 2>/dev/null | grep -qE '^nightly([- ]|$)'; then
    echo "nightly toolchain not installed; skipping Rust ASan check" >&2
    exit 0
fi

RUSTFLAGS="-Zsanitizer=address" \
    cargo +nightly test -p wg-road --lib --target x86_64-unknown-linux-gnu

sysroot="$(rustc +nightly --print sysroot)"
if [ -d "$sysroot/lib/rustlib/src/rust/library" ]; then
    RUSTFLAGS="-Zsanitizer=thread" \
        cargo +nightly test -Zbuild-std=std,panic_abort -p wg-road --lib \
        --target x86_64-unknown-linux-gnu
    echo "Rust ASan/TSan checks OK"
else
    echo "rust-src not installed; skipping Rust TSan check (ASan passed)" >&2
fi
