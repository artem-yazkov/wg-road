#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build --parallel >/dev/null

# Direct C API runtime lifecycle test (requires root + /dev/net/tun).
if [ -e /dev/net/tun ]; then
    WG_TEST_TUN=1 ./build/test-c-api
fi

# Run all four client/server combinations (C+C, C+Rust, Rust+C, Rust+Rust)
# and all 9 scenarios (basic, psk, cookie, flood, ipv6, mtu, impairment, combined, multi-client)
# unless arguments override.
exec ./build/test-conformance "$@"
