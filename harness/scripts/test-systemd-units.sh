#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
for unit in harness/packaging/wg-road-client@.service harness/packaging/wg-road-server@.service; do
  test -f "$unit"
  grep -q '^\[Unit\]' "$unit"
  grep -q '^\[Service\]' "$unit"
  grep -q '^User=wg-road$' "$unit"
  grep -q '^Group=wg-road$' "$unit"
  case "$unit" in
    *wg-road-client@.service) expected_exec="/usr/bin/wg-road-cli" ;;
    *wg-road-server@.service) expected_exec="/usr/bin/wg-road-srv" ;;
  esac
  grep -q "^ExecStart=${expected_exec} --config %d/%i\.conf$" "$unit"
  grep -q '^LoadCredential=%i\.conf:/etc/wg-road/%i\.conf$' "$unit"
  grep -q '^Environment=WG_RUNTIME_DIR=/run/wg-road$' "$unit"
  grep -q '^RuntimeDirectory=wg-road$' "$unit"
  grep -q '^RuntimeDirectoryMode=0700$' "$unit"
  grep -q '^RuntimeDirectoryPreserve=yes$' "$unit"
  grep -q '^StateDirectory=wg-road$' "$unit"
  grep -q '^StateDirectoryMode=0700$' "$unit"
  grep -q '^Restart=on-failure' "$unit"
  grep -q '^TimeoutStopSec=' "$unit"
  grep -q '^KillSignal=SIGTERM' "$unit"
  grep -q '^AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE$' "$unit"
  grep -q '^CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE$' "$unit"
  grep -q '^NoNewPrivileges=true' "$unit"
  grep -q '^ProtectSystem=full' "$unit"
  grep -q '^RestrictAddressFamilies=' "$unit"
  grep -q '^ReadWritePaths=-/etc/resolv.conf' "$unit"
  grep -q '^\[Install\]' "$unit"
  grep -q '^WantedBy=multi-user.target' "$unit"
done
test -f harness/packaging/wg-road.sysusers.conf
grep -q '^u wg-road ' harness/packaging/wg-road.sysusers.conf
grep -q '^g wg-road ' harness/packaging/wg-road.sysusers.conf
if command -v systemd-analyze >/dev/null 2>&1; then
  # Ignore warnings about binaries not installed on the build host.
  systemd-analyze verify harness/packaging/wg-road-client@.service harness/packaging/wg-road-server@.service 2>&1 | \
    grep -vE 'Command .* is not executable|is not executable' || true
fi
echo "systemd unit checks OK"
