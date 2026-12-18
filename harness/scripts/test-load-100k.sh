#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
REST_TOKEN="${WG_GATEWAY_REST_TOKEN:-wg-road-gateway-secret}"

COUNT="${LOAD_CONNECTIONS:-100000}"
CLIENT="${LOAD_CLIENT:-rust}"
SERVER="${LOAD_SERVER:-rust}"
TARGET_PORTS="${LOAD_TARGET_PORTS:-18081,18082,18083,18084,18085,18086,18087,18088}"
COMPOSE=(docker compose -f harness/docker-compose.gateway.yml)
TARGET_PID=""
TARGET_BIN="/tmp/wg-loadgen"

cleanup() {
  if [ -n "$TARGET_PID" ]; then
    kill -TERM "$TARGET_PID" 2>/dev/null || true
    wait "$TARGET_PID" 2>/dev/null || true
  fi
  "${COMPOSE[@]}" down --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

cleanup
echo "== building image and C load generator =="
"${COMPOSE[@]}" build >/dev/null
cc -O2 -Wall -Wextra -o "$TARGET_BIN" cli-c/src/loadgen.c

# Best-effort host tuning for huge connection bursts (requires privileged Docker).
docker run --rm --privileged --net=host wg-road-local sh -c \
  'sysctl -w net.core.somaxconn=65535 net.core.netdev_max_backlog=65535 net.ipv4.tcp_max_syn_backlog=65535' >/dev/null 2>&1 || true
ulimit -n 300000 2>/dev/null || true
"$TARGET_BIN" target "$TARGET_PORTS" >/tmp/wg-load-target.log 2>&1 &
TARGET_PID=$!
sleep 0.3
FIRST_PORT="${TARGET_PORTS%%,*}"
if ! timeout 2 bash -c "exec 3<>/dev/tcp/127.0.0.1/${FIRST_PORT}" 2>/dev/null; then
  echo "[FAIL] target did not start" >&2
  cat /tmp/wg-load-target.log >&2 || true
  exit 1
fi

service_for() {
  case "$1:$2" in
    c:client) echo "wg-road-c-cli" ;;
    rust:client) echo "wg-road-cli" ;;
    c:server) echo "wg-road-c-srv" ;;
    rust:server) echo "wg-road-srv" ;;
    *) echo "unknown $1/$2" >&2; exit 2 ;;
  esac
}
client_svc="$(service_for "$CLIENT" client)"
server_svc="$(service_for "$SERVER" server)"
echo "== starting $client_svc -> $server_svc (target=$COUNT active TCP connections, ports=$TARGET_PORTS) =="
"${COMPOSE[@]}" up -d "$server_svc" "$client_svc"

server_ready=0
for _ in $(seq 1 100); do
  if "${COMPOSE[@]}" exec -T "$server_svc" sh -c \
      'test -e /sys/class/net/wg0 && { nft list table ip wg_rs_nat_wg0 >/dev/null 2>&1 || nft list table ip wg_rs_nat >/dev/null 2>&1; }' >/dev/null 2>&1; then
    server_ready=1
    break
  fi
  sleep 0.1
done
client_ready=0
for _ in $(seq 1 100); do
  if "${COMPOSE[@]}" exec -T "$client_svc" test -e /run/wg-client-ready >/dev/null 2>&1; then
    client_ready=1
    break
  fi
  sleep 0.1
done
if [ "$server_ready" != 1 ] || [ "$client_ready" != 1 ]; then
  echo "[FAIL] tunnel did not become ready" >&2
  exit 1
fi

# Verify port range inside containers.
"${COMPOSE[@]}" exec -T "$client_svc" sh -c \
  'echo "client ip_local_port_range: $(cat /proc/sys/net/ipv4/ip_local_port_range)"' || true
"${COMPOSE[@]}" exec -T "$server_svc" sh -c \
  'echo "server ip_local_port_range: $(cat /proc/sys/net/ipv4/ip_local_port_range)"' || true

"${COMPOSE[@]}" exec -T "$client_svc" sh -c \
  "rm -f /run/load-ready /run/load-stop /run/load-done; nohup /app/wg-road/build/wg-loadgen client 192.168.251.1 ${TARGET_PORTS} ${COUNT} /run/load-ready /run/load-stop /run/load-done >/tmp/load-client.log 2>&1 < /dev/null & echo \$! >/run/load.pid; exit 0"

ready=0
for _ in $(seq 1 3600); do
  if "${COMPOSE[@]}" exec -T "$client_svc" test -e /run/load-ready >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.1
done
if [ "$ready" != 1 ]; then
  echo "[FAIL] load client did not open $COUNT connections" >&2
  "${COMPOSE[@]}" exec -T "$client_svc" tail -30 /tmp/load-client.log >&2 || true
  echo "--- target ---" >&2
  tail -20 /tmp/wg-load-target.log >&2 || true
  exit 1
fi

json_field() {
  local json="$1" field="$2"
  local nums
  nums="$(printf '%s' "$json" | sed -n 's/.*"tcp":{"opened":\([0-9]*\),"closed":\([0-9]*\),"active":\([0-9]*\),"failed":\([0-9]*\)}.*/\1 \2 \3 \4/p')"
  set -- $nums
  case "$field" in
    opened) echo "${1:-0}" ;;
    closed) echo "${2:-0}" ;;
    active) echo "${3:-0}" ;;
    failed) echo "${4:-0}" ;;
  esac
}

check_analytics_ge() {
  local svc="$1" field="$2" expect="$3"
  local json val ok=0
  for _ in $(seq 1 600); do
    json="$("${COMPOSE[@]}" exec -T "$svc" curl -fsS -H "Authorization: Bearer $REST_TOKEN" --max-time 3 http://127.0.0.1:9090/analytics 2>/dev/null || true)"
    val="$(json_field "$json" "$field")"
    if [ "${val:-0}" -ge "$expect" ]; then
      ok=1
      break
    fi
    sleep 0.2
  done
  if [ "$ok" != 1 ]; then
    echo "[FAIL] $svc analytics $field=$val < $expect" >&2
    echo "$json" >&2
    return 1
  fi
}

check_analytics_eq() {
  local svc="$1" field="$2" expect="$3"
  local json val ok=0
  for _ in $(seq 1 600); do
    json="$("${COMPOSE[@]}" exec -T "$svc" curl -fsS -H "Authorization: Bearer $REST_TOKEN" --max-time 3 http://127.0.0.1:9090/analytics 2>/dev/null || true)"
    val="$(json_field "$json" "$field")"
    if [ "${val:-1}" = "$expect" ]; then
      ok=1
      break
    fi
    sleep 0.2
  done
  if [ "$ok" != 1 ]; then
    echo "[FAIL] $svc analytics $field=$val != $expect" >&2
    echo "$json" >&2
    return 1
  fi
}

echo "== connections open; verifying active analytics =="
check_analytics_ge "$client_svc" active "$COUNT"
check_analytics_ge "$client_svc" opened "$COUNT"
check_analytics_ge "$server_svc" active "$COUNT"
check_analytics_ge "$server_svc" opened "$COUNT"

echo "== container memory during active load =="
docker stats --no-stream --format '{{.Name}} mem={{.MemUsage}} pids={{.PIDs}}' \
  "$("${COMPOSE[@]}" ps -q "$client_svc")" "$("${COMPOSE[@]}" ps -q "$server_svc")" 2>/dev/null || true

echo "== closing connections =="
"${COMPOSE[@]}" exec -T "$client_svc" sh -c 'touch /run/load-stop'
done_ok=0
for _ in $(seq 1 1200); do
  if "${COMPOSE[@]}" exec -T "$client_svc" test -e /run/load-done >/dev/null 2>&1; then
    done_ok=1
    break
  fi
  sleep 0.1
done
if [ "$done_ok" != 1 ]; then
  echo "[FAIL] load client did not close connections" >&2
  exit 1
fi
check_analytics_ge "$client_svc" closed "$COUNT"
check_analytics_ge "$server_svc" closed "$COUNT"
check_analytics_eq "$client_svc" active 0
check_analytics_eq "$server_svc" active 0

echo "[PASS] $COUNT concurrent active TCP connections through tunnel ($client_svc -> $server_svc)"
