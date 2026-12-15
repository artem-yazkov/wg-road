#!/usr/bin/env bash
set -euo pipefail
cd /app/wg-road

TUN="${WG_TUN:-wg0}"

# Record the container's baseline network state before the client changes it.
ip -4 route show > /run/wg-client-baseline-routes
ip -4 rule show > /run/wg-client-baseline-rules
ip -4 route show default > /run/wg-client-baseline-default || true
ip -6 route show > /run/wg-client-baseline-routes6
rm -f /run/wg-client.pid /run/wg-client-ready

args=(
  --private-key "$WG_PRIVATE_KEY"
  --listen "${WG_LISTEN:-0.0.0.0:0}"
  --peer-public-key "$WG_PEER_PUBLIC_KEY"
  --endpoint "$WG_ENDPOINT"
  --allowed-ips "${WG_ALLOWED_IPS:-0.0.0.0/0}"
  --tun "$TUN"
  --address "$WG_ADDRESS"
  --stats
)
if [ "${WG_REDIRECT_GATEWAY:-0}" = "1" ]; then
  args+=(--redirect-gateway)
fi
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
if [ -n "${WG_PERSISTENT_KEEPALIVE:-}" ]; then
  args+=(--persistent-keepalive "$WG_PERSISTENT_KEEPALIVE")
fi

"$WG_CLIENT_BIN" "${args[@]}" &
WG_PID=$!
echo "$WG_PID" > /run/wg-client.pid

cleanup() {
  kill -TERM "$WG_PID" 2>/dev/null || true
  wait "$WG_PID" 2>/dev/null || true
}
trap 'cleanup; exit 0' TERM INT

for _ in $(seq 1 100); do
  if ! kill -0 "$WG_PID" 2>/dev/null; then
    break
  fi
  if [ -e "/sys/class/net/$TUN" ]; then
    if [ "${WG_REDIRECT_GATEWAY:-0}" != "1" ] || ip -4 route show default | grep -q "dev $TUN"; then
      touch /run/wg-client-ready
      break
    fi
  fi
  sleep 0.05
done

# Reap the client when it finishes; stay alive so the test can inspect cleanup.
wait "$WG_PID" 2>/dev/null || true
while true; do
  sleep 0.5
done
