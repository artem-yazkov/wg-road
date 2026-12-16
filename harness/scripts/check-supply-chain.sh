#!/usr/bin/env bash
# Run dependency vulnerability/license policy checks when the tools exist.
set -euo pipefail
cd "$(dirname "$0")/../.."

if command -v cargo-audit >/dev/null 2>&1; then
    echo "== cargo audit =="
    cargo audit
else
    echo "cargo-audit not installed; skipping cargo audit" >&2
fi

if command -v cargo-deny >/dev/null 2>&1; then
    echo "== cargo deny =="
    cargo deny check advisories bans licenses sources
else
    echo "cargo-deny not installed; skipping cargo deny" >&2
fi
