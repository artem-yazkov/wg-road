#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

echo "== wg-road stress tests =="
cargo test --release -p wg-road --test stress -- --nocapture
