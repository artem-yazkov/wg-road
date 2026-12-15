#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

echo "== core-rs stress tests =="
cargo test --release -p core-rs --test stress -- --nocapture
