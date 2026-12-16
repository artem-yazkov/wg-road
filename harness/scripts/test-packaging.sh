#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
ls dist/*.rpm >/dev/null
test -x build/static/wg-client-rust
test -x build/static/wg-server-rust
test -x build/static/wg-road
file build/static/wg-client-rust | grep -qE 'statically linked|static-pie linked'
file build/static/wg-server-rust | grep -qE 'statically linked|static-pie linked'
file build/static/wg-road | grep -qE 'statically linked|static-pie linked'
# C binaries must find libcore_rs.so both in build tree and /usr/lib/wg-road.
readelf -d build/wg-client-c | grep -q '\$ORIGIN/../lib/wg-road'
readelf -d build/wg-client-c | grep -q '\[\$ORIGIN:'
echo "packaging artifacts OK"
