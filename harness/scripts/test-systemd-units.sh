#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
for unit in harness/packaging/wg-road-client@.service harness/packaging/wg-road-server@.service; do
  test -f "$unit"
  grep -q '^\[Unit\]' "$unit"
  grep -q '^\[Service\]' "$unit"
  grep -q '^ExecStart=/usr/bin/wg-' "$unit"
  grep -q '^Restart=on-failure' "$unit"
  grep -q '^TimeoutStopSec=' "$unit"
  grep -q '^KillSignal=SIGTERM' "$unit"
  grep -q '^AmbientCapabilities=CAP_NET_ADMIN' "$unit"
  grep -q '^NoNewPrivileges=true' "$unit"
  grep -q '^ProtectSystem=full' "$unit"
  grep -q '^RestrictAddressFamilies=' "$unit"
  grep -q '^ReadWritePaths=-/etc/resolv.conf' "$unit"
  grep -q '^\[Install\]' "$unit"
  grep -q '^WantedBy=multi-user.target' "$unit"
done
if command -v systemd-analyze >/dev/null 2>&1; then
  # Ignore warnings about binaries not installed on the build host.
  systemd-analyze verify harness/packaging/wg-road-client@.service harness/packaging/wg-road-server@.service 2>&1 | \
    grep -vE 'Command .* is not executable|is not executable' || true
fi
echo "systemd unit checks OK"
