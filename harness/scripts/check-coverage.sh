#!/usr/bin/env bash
# Enforce the line-coverage floor with cargo-llvm-cov and emit lcov.info.
set -euo pipefail
cd "$(dirname "$0")/../.."

MIN_LINES="${COVERAGE_MIN_LINES:-65}"
OUT="${COVERAGE_LCOV:-lcov.info}"

if ! cargo llvm-cov --version >/dev/null 2>&1; then
    echo "cargo-llvm-cov not installed; install it to run coverage checks" >&2
    exit 1
fi

echo "== cargo-llvm-cov (line coverage floor: ${MIN_LINES}%) =="
cargo llvm-cov --workspace --release --lcov --output-path "$OUT" \
    --ignore-filename-regex '(^|/)(harness/test-conformance|cli-rs/src/bin)/' \
    --fail-under-lines "$MIN_LINES"
echo "coverage OK (line coverage >= ${MIN_LINES}%), wrote $OUT"
