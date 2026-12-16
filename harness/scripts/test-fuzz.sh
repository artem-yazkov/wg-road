#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
RUNS="${FUZZ_RUNS:-20000}"
for target in parse_datagram session_decrypt config_parse handshake_fuzz engine_datagram; do
    echo "== fuzz target: $target ($RUNS runs) =="
    cargo +nightly fuzz run --fuzz-dir harness/fuzz "$target" -- -runs="$RUNS" -max_len=4096
done
