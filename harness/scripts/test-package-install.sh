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
  test -x /usr/bin/wg-road-cli
  test -x /usr/bin/wg-road-srv
  test -x /usr/bin/wg-road
  test -x /usr/bin/wg-road-c-cli
  test -x /usr/bin/wg-road-c-srv
  test -f /usr/include/wg-road/wg_road.h
  test -f /usr/lib/wg-road/wg-road.so
  test -f /usr/lib/systemd/system/wg-road-client@.service
  test -f /usr/lib/sysusers.d/wg-road.conf
  wg-road-cli --help >/dev/null 2>&1
  wg-road-srv --help >/dev/null 2>&1
  wg-road-c-cli --help >/dev/null 2>&1
  wg-road-c-srv --help >/dev/null 2>&1
  wg-road --help >/dev/null 2>&1
  wg-road-cli --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
  wg-road-srv --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
  wg-road-c-cli --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
  wg-road-c-srv --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
  wg-road --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
'

echo "== verifying RPM package installation =="
docker run --rm -v "$PWD/dist:/dist:ro" fedora:41 bash -lc '
  set -euo pipefail
  dnf install -y --disablerepo="*" --enablerepo=fedora /dist/wg-road-*.rpm >/dev/null
  test -x /usr/bin/wg-road-cli
  test -x /usr/bin/wg-road-srv
  test -x /usr/bin/wg-road
  test -x /usr/bin/wg-road-c-cli
  test -x /usr/bin/wg-road-c-srv
  test -f /usr/include/wg-road/wg_road.h
  test -f /usr/lib/wg-road/wg-road.so
  test -f /usr/lib/systemd/system/wg-road-client@.service
  test -f /usr/lib/sysusers.d/wg-road.conf
  wg-road-cli --help >/dev/null 2>&1
  wg-road-srv --help >/dev/null 2>&1
  wg-road-c-cli --help >/dev/null 2>&1
  wg-road-c-srv --help >/dev/null 2>&1
  wg-road --help >/dev/null 2>&1
  wg-road-cli --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
  wg-road-srv --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
  wg-road-c-cli --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
  wg-road-c-srv --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
  wg-road --genkey | grep -Eq "^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$"
'

echo "package installation checks OK"
