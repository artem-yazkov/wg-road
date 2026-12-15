#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

DURATION="${BENCH_DURATION:-3}"
STREAMS="${BENCH_STREAMS:-4}"
COMPOSE=(docker compose -f harness/docker-compose.gateway.yml)

cleanup() {
  "${COMPOSE[@]}" down --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

echo "== building image =="
"${COMPOSE[@]}" build >/dev/null

service_for() {
  case "$1:$2" in
    rust:client) echo "wg-client-rust" ;;
    c:client) echo "wg-client-c" ;;
    kernel:client) echo "wg-kernel-client" ;;
    rust:server) echo "wg-server-rust" ;;
    c:server) echo "wg-server-c" ;;
    kernel:server) echo "wg-kernel-server" ;;
    *) echo "unknown $1/$2" >&2; exit 2 ;;
  esac
}

run_bench() {
  local client="$1" server="$2"
  local client_svc server_svc
  client_svc="$(service_for "$client" client)"
  server_svc="$(service_for "$server" server)"
  "${COMPOSE[@]}" down --remove-orphans >/dev/null 2>&1 || true
  "${COMPOSE[@]}" up -d "$server_svc" "$client_svc" >/dev/null
  local ready=0
  for _ in $(seq 1 150); do
    if "${COMPOSE[@]}" exec -T "$server_svc" sh -c 'test -e /sys/class/net/wg0 && { nft list table ip wg_rs_nat_wg0 >/dev/null 2>&1 || nft list table ip wg_rs_nat >/dev/null 2>&1; }' >/dev/null 2>&1 \
       && "${COMPOSE[@]}" exec -T "$client_svc" test -e /run/wg-client-ready >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.1
  done
  if [ "$ready" != 1 ]; then
    echo "[FAIL] $client->$server not ready" >&2
    return 1
  fi
  # Start iperf3 server inside server container netns.
  "${COMPOSE[@]}" exec -T "$server_svc" sh -c \
    'pkill -x iperf3 2>/dev/null || true; nohup iperf3 -s -B 0.0.0.0 -p 5201 >/tmp/iperf3-server.log 2>&1 & echo $! >/tmp/iperf3.pid' >/dev/null
  sleep 1.5
  local out bits gbps
  out="$("${COMPOSE[@]}" exec -T "$client_svc" iperf3 -c 10.99.0.2 -p 5201 -t "$DURATION" -P "$STREAMS" -J 2>/dev/null || true)"
  bits="$(printf '%s' "$out" | sed -n 's/.*"bits_per_second"[[:space:]]*:[[:space:]]*\([0-9.eE+-]*\).*/\1/p' | tail -n 1)"
  if [ -z "$bits" ]; then
    echo "[FAIL] $client->$server iperf3 failed" >&2
    printf '%s\n' "$out" | head -20 >&2 || true
    return 1
  fi
  gbps="$(awk -v b="$bits" 'BEGIN { printf "%.3f", b / 1000000000.0 }')"
  printf '%s' "$gbps"
}

echo "combo,gbps"
for pair in "rust rust" "rust kernel" "kernel rust" "kernel kernel"; do
  set -- $pair
  client="$1"; server="$2"
  if result="$(run_bench "$client" "$server")"; then
    echo "$client-$server,$result"
  else
    echo "$client-$server,FAILED"
  fi
done
cleanup
