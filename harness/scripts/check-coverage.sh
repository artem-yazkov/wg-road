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
    --ignore-filename-regex '(^|/)(harness/test-conformance|cli-rs/src/bin)/'

read -r covered total < <(awk -F: '
    /^LF:/ { lf += $2 }
    /^LH:/ { lh += $2 }
    END { printf "%d %d\n", lh, lf }
' "$OUT")
pct="$(awk -v c="$covered" -v t="$total" 'BEGIN { printf "%.2f", (t > 0 ? c * 100 / t : 0) }')"
echo "line coverage: ${covered}/${total} = ${pct}% (floor ${MIN_LINES}%)"
if ! awk -v c="$covered" -v t="$total" -v m="$MIN_LINES" \
    'BEGIN { exit !(t > 0 && c * 100 >= m * t) }'; then
    echo "coverage FAILED: ${pct}% is below the ${MIN_LINES}% line-coverage floor" >&2
    exit 1
fi
echo "coverage OK (line coverage >= ${MIN_LINES}%), wrote $OUT"
