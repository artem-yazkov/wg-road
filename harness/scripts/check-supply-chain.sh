#!/usr/bin/env bash
# Run dependency vulnerability/license policy checks. Set
# REQUIRE_SUPPLY_CHAIN_TOOLS=1 in CI so missing tools are a hard failure
# instead of a silent skip.
set -euo pipefail
cd "$(dirname "$0")/../.."

REQUIRE="${REQUIRE_SUPPLY_CHAIN_TOOLS:-0}"
missing=0

if command -v cargo-audit >/dev/null 2>&1; then
    echo "== cargo audit (workspace) =="
    cargo audit
    if [ -f harness/fuzz/Cargo.lock ]; then
        echo "== cargo audit (fuzz workspace) =="
        (cd harness/fuzz && cargo audit)
    fi
else
    echo "cargo-audit not installed" >&2
    missing=1
fi

if command -v cargo-deny >/dev/null 2>&1; then
    echo "== cargo deny =="
    cargo deny check advisories bans licenses sources
else
    echo "cargo-deny not installed" >&2
    missing=1
fi

if [ "$REQUIRE" = "1" ] && [ "$missing" != "0" ]; then
    echo "ERROR: required supply-chain tools are missing" >&2
    exit 1
fi
