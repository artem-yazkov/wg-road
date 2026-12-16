#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
REST_TOKEN="${WG_GATEWAY_REST_TOKEN:-wg-road-gateway-secret}"

COMPOSE=(docker compose -f harness/docker-compose.gateway.yml)
TARGET_PORT=18080
EGRESS_GATEWAY=192.168.251.1
TARGET_URL="http://${EGRESS_GATEWAY}:${TARGET_PORT}/"
LOAD_URL="http://${EGRESS_GATEWAY}:${TARGET_PORT}/load"
TARGET_PID=""
FAILED=0
PASSED=0

docker_compose_cleanup() {
  "${COMPOSE[@]}" down --remove-orphans >/dev/null 2>&1 || true
}

cleanup() {
  if [ -n "$TARGET_PID" ]; then
    kill "$TARGET_PID" 2>/dev/null || true
    wait "$TARGET_PID" 2>/dev/null || true
  fi
  docker_compose_cleanup
}
trap cleanup EXIT

service_for() {
  case "$1:$2" in
    c:client) echo "wg-client-c" ;;
    rust:client) echo "wg-client-rust" ;;
    kernel:client) echo "wg-kernel-client" ;;
    c:server) echo "wg-server-c" ;;
    rust:server) echo "wg-server-rust" ;;
    kernel:server) echo "wg-kernel-server" ;;
    *) echo "unknown $1/$2" >&2; exit 2 ;;
  esac
}

check_rest_basics() {
  local svc="$1"
  local health code post
  health="$("${COMPOSE[@]}" exec -T "$svc" \
      curl -fsS -H "Authorization: Bearer $REST_TOKEN" --max-time 2 http://127.0.0.1:9090/health 2>/dev/null || true)"
  if [ "$health" != '{"status":"ok"}' ]; then
    echo "REST health failed on $svc (got '$health')"
    return 1
  fi
  code="$("${COMPOSE[@]}" exec -T "$svc" \
      curl -s -H "Authorization: Bearer $REST_TOKEN" -o /dev/null -w '%{http_code}' --max-time 2 \
      http://127.0.0.1:9090/does-not-exist 2>/dev/null || true)"
  if [ "$code" != "404" ]; then
    echo "REST 404 check failed on $svc (got '$code')"
    return 1
  fi
  post="$("${COMPOSE[@]}" exec -T "$svc" \
      curl -s -H "Authorization: Bearer $REST_TOKEN" -o /dev/null -w '%{http_code}' -X POST --max-time 2 \
      http://127.0.0.1:9090/analytics 2>/dev/null || true)"
  if [ "$post" != "405" ]; then
    echo "REST 405 check failed on $svc (got '$post')"
    return 1
  fi
  return 0
}

wait_analytics() {
  local svc="$1"
  local min_opened="$2"
  local expect_key="$3"
  local json="" ok=0
  for _ in $(seq 1 100); do
    json="$("${COMPOSE[@]}" exec -T "$svc" \
        curl -fsS -H "Authorization: Bearer $REST_TOKEN" --max-time 2 http://127.0.0.1:9090/analytics 2>/dev/null || true)"
    if python3 - "$json" "$min_opened" "$expect_key" <<'PY' 2>/dev/null
import json, sys
d = json.loads(sys.argv[1])
min_opened = int(sys.argv[2])
expect_key = sys.argv[3]
t = d["tcp"]
assert t["opened"] >= min_opened, d
assert t["closed"] >= min_opened, d
assert t["active"] == 0, d
assert len(d["peers"]) == 1, d
p = d["peers"][0]
assert p["peer"] == 0 and p["public_key"].startswith(expect_key), d
assert p["tcp"]["opened"] >= min_opened and p["tcp"]["closed"] >= min_opened, d
PY
    then
      ok=1
      break
    fi
    sleep 0.1
  done
  if [ "$ok" != 1 ]; then
    echo "analytics on $svc did not reach opened/closed >= $min_opened (json='$json')"
    return 1
  fi
  return 0
}

docker_compose_cleanup

echo "== building interop image =="
"${COMPOSE[@]}" build >/dev/null

# Preflight: kernel WireGuard must be available on the host/container kernel.
if ! docker run --rm --privileged wg-road-local sh -c \
    'ip link add wgpreflight0 type wireguard && ip link del wgpreflight0' >/dev/null 2>&1; then
  echo "ERROR: kernel WireGuard is not available on this host kernel" >&2
  exit 2
fi

python3 harness/scripts/gateway-target.py "$TARGET_PORT" >/tmp/wg-interop-target.log 2>&1 &
TARGET_PID=$!
for _ in $(seq 1 50); do
  if python3 - "$TARGET_PORT" <<'PY' 2>/dev/null
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.2)
s.close()
PY
  then
    break
  fi
  sleep 0.1
done

# Matrix: kernel as server against both our clients, and kernel as client
# against both our servers. Run both plain and PSK-protected variants.
MATRIX=("rust kernel" "c kernel" "kernel rust" "kernel c" "kernel kernel")
PSK_VALUE="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
for mode in plain psk; do
if [ "$mode" = "psk" ]; then
  export WG_TEST_PSK="$PSK_VALUE"
else
  export WG_TEST_PSK=""
fi
for combo in "${MATRIX[@]}"; do
  set -- $combo
  client="$1"
  server="$2"
  client_svc="$(service_for "$client" client)"
  server_svc="$(service_for "$server" server)"
  title="client=$client server=$server psk=$mode"
  echo "== testing $title =="
  docker_compose_cleanup
  if ! "${COMPOSE[@]}" up -d "$server_svc" "$client_svc"; then
    echo "[FAIL] $title: compose up failed"
    FAILED=$((FAILED + 1))
    continue
  fi

  ok=1
  server_ready=0
  for _ in $(seq 1 100); do
    if "${COMPOSE[@]}" exec -T "$server_svc" sh -c \
        'test -e /sys/class/net/wg0 && { nft list table ip wg_rs_nat_wg0 >/dev/null 2>&1 || nft list table ip wg_rs_nat >/dev/null 2>&1; }' \
        >/dev/null 2>&1; then
      server_ready=1
      break
    fi
    sleep 0.1
  done
  if [ "$server_ready" != 1 ]; then
    echo "[FAIL] $title: server did not become ready"
    ok=0
  fi

  client_ready=0
  for _ in $(seq 1 100); do
    if "${COMPOSE[@]}" exec -T "$client_svc" test -e /run/wg-client-ready >/dev/null 2>&1; then
      client_ready=1
      break
    fi
    sleep 0.1
  done
  if [ "$client_ready" != 1 ]; then
    echo "[FAIL] $title: client did not become ready"
    ok=0
  fi

  if [ "$ok" = 1 ]; then
    # Basic transparent external traffic through tunnel.
    for n in 1 2 3; do
      body="$("${COMPOSE[@]}" exec -T "$client_svc" \
          curl -fsS --max-time 5 "$TARGET_URL" 2>/dev/null || true)"
      if [ "$body" != "wg-external-ok" ]; then
        echo "[FAIL] $title: transparent external request #$n failed (body='$body')"
        ok=0
        break
      fi
    done

    if [ "$ok" = 1 ]; then
      if ! "${COMPOSE[@]}" exec -T "$client_svc" \
          ping -6 -c 3 -W 4 -q fd00:99::2 >/dev/null 2>&1; then
        echo "[FAIL] $title: IPv6 ping through tunnel failed"
        ok=0
      fi
    fi

    if [ "$client" != "kernel" ]; then
      if ! check_rest_basics "$client_svc"; then
        echo "[FAIL] $title: client REST basics failed"
        ok=0
      fi
      if ! wait_analytics "$client_svc" 3 "Y6N3XDMx"; then
        echo "[FAIL] $title: client REST analytics after basic traffic"
        ok=0
      fi
    fi
    if [ "$server" != "kernel" ]; then
      if ! check_rest_basics "$server_svc"; then
        echo "[FAIL] $title: server REST basics failed"
        ok=0
      fi
      if ! wait_analytics "$server_svc" 3 "w9EiQ1Pg"; then
        echo "[FAIL] $title: server REST analytics after basic traffic"
        ok=0
      fi
    fi

    # High load: 200 concurrent TCP connections transferring 64 KiB each.
    if ! "${COMPOSE[@]}" exec -T "$client_svc" \
        bash /app/wg-road/harness/scripts/load-http.sh "$LOAD_URL" 200 20; then
      echo "[FAIL] $title: parallel HTTP load failed"
      ok=0
    fi
    # High packet-rate load through the tunnel.
    if ! "${COMPOSE[@]}" exec -T "$client_svc" \
        ping -f -c 1000 -W 10 -q 10.99.0.2 >/dev/null 2>&1; then
      echo "[FAIL] $title: ping flood through tunnel failed"
      ok=0
    fi

    # Analytics on our side must reflect the bulk TCP load (3 + 200 connections).
    if [ "$ok" = 1 ]; then
      if [ "$client" != "kernel" ]; then
        if ! wait_analytics "$client_svc" 203 "Y6N3XDMx"; then
          echo "[FAIL] $title: client REST analytics after load"
          ok=0
        fi
      fi
      if [ "$server" != "kernel" ]; then
        if ! wait_analytics "$server_svc" 203 "w9EiQ1Pg"; then
          echo "[FAIL] $title: server REST analytics after load"
          ok=0
        fi
      fi
    fi

    # Stop the client process inside the still-running container and verify
    # that routes/rules are restored to baseline and the target is unreachable.
    "${COMPOSE[@]}" exec -T "$client_svc" sh -c \
      'if [ -f /run/wg-kernel-client.pid ]; then pid="$(cat /run/wg-kernel-client.pid)"; else pid="$(cat /run/wg-client.pid)"; fi; kill -TERM "$pid" 2>/dev/null || true' \
      >/dev/null 2>&1 || true
    cleaned=0
    for _ in $(seq 1 100); do
      if "${COMPOSE[@]}" exec -T "$client_svc" sh -c \
          '! ip link show dev wg0 >/dev/null 2>&1 && ! ip -4 route show default | grep -q "dev wg0" && ! ip -4 route show | grep -q "dev wg0"' \
          >/dev/null 2>&1; then
        cleaned=1
        break
      fi
      sleep 0.1
    done
    if [ "$cleaned" != 1 ]; then
      echo "[FAIL] $title: client cleanup did not remove wg0/default route"
      ok=0
    fi
    if [ "$cleaned" = 1 ]; then
      if ! "${COMPOSE[@]}" exec -T "$client_svc" sh -c \
          'ip -4 route show | diff -u /run/wg-client-baseline-routes - && ip -4 rule show | diff -u /run/wg-client-baseline-rules - && ip -6 route show | diff -u /run/wg-client-baseline-routes6 -'; then
        echo "[FAIL] $title: client routes/rules differ from baseline after cleanup"
        ok=0
      fi
      if "${COMPOSE[@]}" exec -T "$client_svc" \
          curl -fsS --max-time 2 "$TARGET_URL" >/dev/null 2>&1; then
        echo "[FAIL] $title: external target still reachable after cleanup"
        ok=0
      fi
    fi
  fi

  if [ "$ok" = 1 ]; then
    PASSED=$((PASSED + 1))
    echo "[PASS] $title"
  else
    FAILED=$((FAILED + 1))
    echo "--- server logs ($title) ---"
    "${COMPOSE[@]}" logs --no-color "$server_svc" 2>&1 | tail -40 || true
    echo "--- client logs ($title) ---"
    "${COMPOSE[@]}" logs --no-color "$client_svc" 2>&1 | tail -40 || true
  fi
  docker_compose_cleanup
done
done

echo "interop summary: $PASSED passed, $FAILED failed, $((PASSED + FAILED)) total"
if [ "$FAILED" -ne 0 ]; then
  exit 1
fi
