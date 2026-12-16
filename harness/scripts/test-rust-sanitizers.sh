#!/usr/bin/env bash
# Run core-rs under AddressSanitizer when a nightly toolchain is available.
set -euo pipefail
cd "$(dirname "$0")/../.."

if ! cargo +nightly --version >/dev/null 2>&1; then
    echo "nightly toolchain not installed; skipping Rust ASan check" >&2
    exit 0
fi

RUSTFLAGS="-Zsanitizer=address" \
    cargo +nightly test -p core-rs --lib --target x86_64-unknown-linux-gnu

sysroot="$(rustc +nightly --print sysroot)"
if [ -d "$sysroot/lib/rustlib/src/rust/library" ]; then
    RUSTFLAGS="-Zsanitizer=thread" \
        cargo +nightly test -Zbuild-std=std,panic_abort -p core-rs --lib \
        --target x86_64-unknown-linux-gnu
    echo "Rust ASan/TSan checks OK"
else
    echo "rust-src not installed; skipping Rust TSan check (ASan passed)" >&2
fi
