#!/usr/bin/env bash
set -euo pipefail
cd /app/wg-road

args=(
  --private-key "$WG_PRIVATE_KEY"
  --listen "${WG_LISTEN:-0.0.0.0:51820}"
  --peer-public-key "$WG_PEER_PUBLIC_KEY"
  --allowed-ips "$WG_ALLOWED_IPS"
  --tun "${WG_TUN:-wg0}"
  --address "$WG_ADDRESS"
  --gateway
  --stats
)
if [ -n "${WG_PRESHARED_KEY:-}" ]; then
  args+=(--preshared-key "$WG_PRESHARED_KEY")
fi
if [ -n "${WG_REST:-}" ]; then
  args+=(--rest "$WG_REST")
fi
if [ -n "${WG_REST_TOKEN:-}" ]; then
  args+=(--rest-token "$WG_REST_TOKEN")
fi
if [ -n "${WG_ADDRESS6:-}" ]; then
  args+=(--address6 "$WG_ADDRESS6")
fi
if [ -n "${WG_UAPI:-}" ]; then
  args+=(--uapi "$WG_UAPI")
fi

exec "$WG_SERVER_BIN" "${args[@]}"
