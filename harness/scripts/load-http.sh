#!/usr/bin/env bash
# Simple concurrent HTTP load generator using curl.
set -euo pipefail
url="$1"
count="${2:-100}"
parallel="${3:-16}"
pids=()
failures=0

reap_finished() {
    local remaining=()
    local p
    for p in "${pids[@]:-}"; do
        if [ -z "$p" ]; then
            continue
        fi
        if kill -0 "$p" 2>/dev/null; then
            remaining+=("$p")
        else
            wait "$p" || failures=$((failures + 1))
        fi
    done
    pids=("${remaining[@]}")
}

for _ in $(seq 1 "$count"); do
    curl -fsS --max-time 20 "$url" -o /dev/null &
    pids+=($!)
    while [ "${#pids[@]}" -ge "$parallel" ]; do
        reap_finished
        if [ "${#pids[@]}" -ge "$parallel" ]; then
            sleep 0.02
        fi
    done
done

for p in "${pids[@]}"; do
    wait "$p" || failures=$((failures + 1))
done
if [ "$failures" -ne 0 ]; then
    echo "load-http: $failures failures out of $count requests" >&2
    exit 1
fi
