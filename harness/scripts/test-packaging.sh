#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
ls dist/*.rpm >/dev/null
test -x build/static/wg-road-cli
test -x build/static/wg-road-srv
test -x build/static/wg-road
test -f build/wg-road.so
file build/static/wg-road-cli | grep -qE 'statically linked|static-pie linked'
file build/static/wg-road-srv | grep -qE 'statically linked|static-pie linked'
file build/static/wg-road | grep -qE 'statically linked|static-pie linked'
# C binaries must find wg-road.so both in build tree and /usr/lib/wg-road.
for bin in build/wg-road-c-cli build/wg-road-c-srv; do
    readelf -d "$bin" | grep -q '\$ORIGIN/../lib/wg-road'
    readelf -d "$bin" | grep -q 'wg-road\.so'
done
readelf -d build/wg-road-c-cli | grep -q '\[\$ORIGIN:'
echo "packaging artifacts OK"
