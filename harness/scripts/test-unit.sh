#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

echo "== building Rust workspace and C CLIs with CMake =="
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel

echo "== core-rs unit tests =="
cargo test --release -p core-rs --lib

echo "== core-rs engine integration tests =="
cargo test --release -p core-rs --test engine_tests

echo "== core-rs edge-case tests =="
cargo test --release -p core-rs --test edge_cases

echo "== core-rs property tests =="
cargo test --release -p core-rs --test properties

echo "== cli-rs tests =="
cargo test --release -p cli-rs

echo "== C API smoke test =="
./build/test-c-api

echo "== artifacts =="
test -x build/wg-client-rust
test -x build/wg-server-rust
test -x build/test-conformance
test -x build/libcore_rs.so
test -x build/wg-client-c
test -x build/wg-server-c
echo "unit build and tests OK"
