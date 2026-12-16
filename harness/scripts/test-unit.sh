#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

echo "== building Rust workspace and C CLIs with CMake =="
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel

echo "== formatting and clippy =="
if cargo fmt --version >/dev/null 2>&1; then
    cargo fmt --all -- --check
else
    echo "rustfmt not installed; skipping cargo fmt check" >&2
fi
if cargo clippy --version >/dev/null 2>&1; then
    cargo clippy --workspace --all-targets -- -D warnings
else
    echo "clippy not installed; skipping clippy check" >&2
fi

echo "== rustdoc check =="
if cargo doc --version >/dev/null 2>&1; then
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
else
    echo "rustdoc not installed; skipping rustdoc check" >&2
fi

echo "== CLI parity checks =="
bash harness/scripts/test-cli.sh

echo "== C sanitizer checks =="
bash harness/scripts/test-c-sanitizers.sh

echo "== Rust sanitizer checks =="
bash harness/scripts/test-rust-sanitizers.sh

echo "== core-rs unit tests =="
cargo test --release -p core-rs --lib

echo "== core-rs engine integration tests =="
cargo test --release -p core-rs --test engine_tests

echo "== core-rs edge-case tests =="
cargo test --release -p core-rs --test edge_cases

echo "== core-rs property tests =="
cargo test --release -p core-rs --test properties

echo "== core-rs data-path allocation test =="
cargo test --release -p core-rs --test allocation_path

echo "== cli-rs tests =="
cargo test --release -p cli-rs

echo "== C API smoke test =="
./build/test-c-api

echo "== artifacts =="
test -x build/wg-client-rust
test -x build/wg-server-rust
test -x build/wg-road
test -x build/test-conformance
test -x build/libcore_rs.so
test -x build/wg-client-c
test -x build/wg-server-c
echo "unit build and tests OK"
