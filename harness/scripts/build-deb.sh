#!/usr/bin/env bash
# Build a minimal .deb package containing the Rust/C CLIs, shared library,
# C header and systemd template units.
set -euo pipefail
cd "$(dirname "$0")/../.."

if [ -f Cargo.toml ]; then
    MANIFEST="Cargo.toml"
else
    MANIFEST="../Cargo.toml"
fi
VERSION="$(grep -m1 'version = ' "$MANIFEST" | sed 's/.*"\(.*\)"/\1/' || true)"
VERSION="${VERSION:-1.0.0}"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build --parallel >/dev/null

install -d "$STAGE/DEBIAN" "$STAGE/usr/bin" "$STAGE/usr/lib/wg-road" \
    "$STAGE/usr/include/wg-road" "$STAGE/lib/systemd/system" \
    "$STAGE/usr/lib/sysusers.d" \
    "$STAGE/etc/wg-road" "$STAGE/usr/share/doc/wg-road"
install -m 0755 build/wg-client-rust build/wg-server-rust build/wg-road "$STAGE/usr/bin/"
install -m 0755 build/libcore_rs.so "$STAGE/usr/lib/wg-road/libcore_rs.so"
install -m 0755 build/wg-client-c build/wg-server-c "$STAGE/usr/bin/"
install -m 0644 core-rs/include/wg.h "$STAGE/usr/include/wg-road/wg.h"
install -m 0644 harness/packaging/wg-road-client@.service harness/packaging/wg-road-server@.service \
    "$STAGE/lib/systemd/system/"
install -m 0644 harness/packaging/wg-road.sysusers.conf \
    "$STAGE/usr/lib/sysusers.d/wg-road.conf"
install -m 0644 LICENSE "$STAGE/usr/share/doc/wg-road/LICENSE"
install -m 0644 README.md "$STAGE/usr/share/doc/wg-road/README.md" 2>/dev/null || true
install -m 0644 CHANGELOG.md "$STAGE/usr/share/doc/wg-road/CHANGELOG.md" 2>/dev/null || true
install -m 0644 SECURITY.md "$STAGE/usr/share/doc/wg-road/SECURITY.md" 2>/dev/null || true
cat > "$STAGE/DEBIAN/control" <<CTRL
Package: wg-road
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Depends: libc6, libgcc-s1, libmicrohttpd12 | libmicrohttpd18, iproute2, nftables
Recommends: wireguard-tools, systemd
Maintainer: wg-road maintainers <wg-road@localhost>
Description: Userspace WireGuard implementation in Rust with C API and CLIs
CTRL
cat > "$STAGE/DEBIAN/postinst" <<'POST'
#!/bin/sh
set -e
if command -v ldconfig >/dev/null 2>&1; then ldconfig || true; fi
if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers /usr/lib/sysusers.d/wg-road.conf || true
fi
POST
chmod 0755 "$STAGE/DEBIAN/postinst"
OUT="dist/wg-road_${VERSION}_${ARCH}.deb"
mkdir -p dist
dpkg-deb --build "$STAGE" "$OUT"
echo "built $OUT"
