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
if rustdoc --version >/dev/null 2>&1; then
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

echo "== wg-road unit tests =="
cargo test --release -p wg-road --lib

echo "== wg-road engine integration tests =="
cargo test --release -p wg-road --test engine_tests

echo "== wg-road edge-case tests =="
cargo test --release -p wg-road --test edge_cases

echo "== wg-road property tests =="
cargo test --release -p wg-road --test properties

echo "== wg-road data-path allocation test =="
cargo test --release -p wg-road --test allocation_path

echo "== wg-road-cli tests =="
cargo test --release -p wg-road-cli

echo "== C API smoke test =="
./build/test-c-api

echo "== artifacts =="
test -x build/wg-road-cli
test -x build/wg-road-srv
test -x build/wg-road
test -x build/test-conformance
test -x build/wg-road.so
test -x build/wg-road-c-cli
test -x build/wg-road-c-srv
echo "unit build and tests OK"
