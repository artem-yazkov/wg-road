#!/usr/bin/env bash
# Verify produced packages on clean distro containers (Debian and Fedora).
# Requires Docker and network access for apt/dnf package dependencies.
set -euo pipefail
cd "$(dirname "$0")/../.."

ls dist/*.deb >/dev/null
ls dist/*.rpm >/dev/null

echo "== verifying Debian package installation =="
docker run --rm -v "$PWD/dist:/dist:ro" debian:bookworm-slim bash -lc '
  set -euo pipefail
  export DEBIAN_FRONTEND=noninteractive
  apt-get update >/dev/null
  apt-get install -y --no-install-recommends /dist/wg-road_*.deb >/dev/null
  test -x /usr/bin/wg-client-rust
  test -x /usr/bin/wg-server-rust
  test -x /usr/bin/wg-road
  test -x /usr/bin/wg-client-c
  test -x /usr/bin/wg-server-c
  test -f /usr/include/wg-road/wg.h
  test -f /usr/lib/systemd/system/wg-road-client@.service
  test -f /usr/lib/sysusers.d/wg-road.conf
  wg-client-rust --help >/dev/null 2>&1
  wg-client-c --help >/dev/null 2>&1
  wg-road --help >/dev/null 2>&1
  wg-client-rust --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
  wg-road --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
'

echo "== verifying RPM package installation =="
docker run --rm -v "$PWD/dist:/dist:ro" fedora:41 bash -lc '
  set -euo pipefail
  dnf install -y --disablerepo="*" --enablerepo=fedora /dist/wg-road-*.rpm >/dev/null
  test -x /usr/bin/wg-client-rust
  test -x /usr/bin/wg-server-rust
  test -x /usr/bin/wg-road
  test -x /usr/bin/wg-client-c
  test -x /usr/bin/wg-server-c
  test -f /usr/include/wg-road/wg.h
  test -f /usr/lib/systemd/system/wg-road-client@.service
  test -f /usr/lib/sysusers.d/wg-road.conf
  wg-client-rust --help >/dev/null 2>&1
  wg-client-c --help >/dev/null 2>&1
  wg-road --help >/dev/null 2>&1
  wg-client-rust --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
  wg-road --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
'

echo "package installation checks OK"
