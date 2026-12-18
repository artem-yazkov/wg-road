#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
REST_TOKEN="${WG_GATEWAY_REST_TOKEN:-wg-road-gateway-secret}"

COMPOSE=(docker compose -f harness/docker-compose.gateway.yml)
TARGET_PORT=18080
EGRESS_GATEWAY=192.168.251.1
TARGET_URL="http://${EGRESS_GATEWAY}:${TARGET_PORT}/"
TARGET_PID=""
FAILED=0
PASSED=0

docker_compose_cleanup() {
  "${COMPOSE[@]}" down --remove-orphans >/dev/null 2>&1 || true
}

service_for() {
  case "$1:$2" in
    c:client) echo "wg-road-c-cli" ;;
    rust:client) echo "wg-road-cli" ;;
    c:server) echo "wg-road-c-srv" ;;
    rust:server) echo "wg-road-srv" ;;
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
  local ready
  ready="$("${COMPOSE[@]}" exec -T "$svc" \
      curl -fsS -H "Authorization: Bearer $REST_TOKEN" --max-time 2 http://127.0.0.1:9090/ready 2>/dev/null || true)"
  if [ "$ready" != '{"status":"ready"}' ]; then
    echo "REST ready failed on $svc (got '$ready')"
    return 1
  fi
  local prom
  prom="$("${COMPOSE[@]}" exec -T "$svc" \
      curl -fsS -H "Authorization: Bearer $REST_TOKEN" --max-time 2 http://127.0.0.1:9090/prometheus 2>/dev/null || true)"
  if ! grep -q "^wg_tcp_connections_opened_total " <<< "$prom"; then
    echo "REST /prometheus check failed on $svc"
    return 1
  fi
  return 0
}

cleanup() {
  if [ -n "$TARGET_PID" ]; then
    kill "$TARGET_PID" 2>/dev/null || true
    wait "$TARGET_PID" 2>/dev/null || true
  fi
  docker_compose_cleanup
}
trap cleanup EXIT

docker_compose_cleanup

# Host-side HTTP target on the egress bridge gateway.
python3 harness/scripts/gateway-target.py "$TARGET_PORT" >/tmp/wg-gateway-target.log 2>&1 &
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

echo "== building gateway image =="
"${COMPOSE[@]}" build >/dev/null

for client in c rust; do
  client_svc="$(service_for "$client" client)"
  for server in c rust; do
    server_svc="$(service_for "$server" server)"
    combo="client=$client server=$server"
    echo "== testing $combo =="
    docker_compose_cleanup
    if ! "${COMPOSE[@]}" up -d "$server_svc" "$client_svc"; then
      echo "[FAIL] $combo: compose up failed"
      FAILED=$((FAILED + 1))
      continue
    fi

    ok=1

    # Wait for server TUN + NAT table.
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
      echo "[FAIL] $combo: server did not become ready"
      ok=0
    fi

    # Wait for client tunnel and redirect route.
    client_ready=0
    for _ in $(seq 1 100); do
      if "${COMPOSE[@]}" exec -T "$client_svc" test -e /run/wg-client-ready >/dev/null 2>&1; then
        client_ready=1
        break
      fi
      sleep 0.1
    done
    if [ "$client_ready" != 1 ]; then
      echo "[FAIL] $combo: client did not become ready"
      ok=0
    fi

    if [ "$ok" = 1 ]; then
      # 1. Server NAT rule must exist.
      if ! "${COMPOSE[@]}" exec -T "$server_svc" sh -c \
          '(nft list table ip wg_rs_nat_wg0 2>/dev/null || nft list table ip wg_rs_nat) | grep -q masquerade'; then
        echo "[FAIL] $combo: server NAT rule missing"
        ok=0
      fi

      # 2. Client default routes must point to wg0 (IPv4, and IPv6 with --address6).
      if ! "${COMPOSE[@]}" exec -T "$client_svc" sh -c \
          'ip -4 route show default | grep -q "dev wg0"'; then
        echo "[FAIL] $combo: client IPv4 default route does not use wg0"
        ok=0
      fi
      if ! "${COMPOSE[@]}" exec -T "$client_svc" sh -c \
          'ip -6 route show default | grep -q "dev wg0"'; then
        echo "[FAIL] $combo: client IPv6 default route does not use wg0"
        ok=0
      fi

      # 2b. UAPI dynamic peer add/remove via standard wg tool.
      if [ "$server" != "kernel" ]; then
        srv="$server_svc"
        dummy_pub="$("${COMPOSE[@]}" exec -T "$srv" sh -c 'wg genkey | wg pubkey' 2>/dev/null | tr -d '\r\n')"
        if [ -z "$dummy_pub" ]; then
          echo "[FAIL] $combo: failed to generate dummy peer key"
          ok=0
        else
          if ! "${COMPOSE[@]}" exec -T "$srv" wg set wg0 peer "$dummy_pub" allowed-ips 10.99.9.9/32 >/dev/null 2>&1; then
            echo "[FAIL] $combo: wg set failed via UAPI"
            ok=0
          fi
          if ! "${COMPOSE[@]}" exec -T "$srv" sh -c "wg show wg0 | grep -q '$dummy_pub' && wg showconf wg0 | grep -q '$dummy_pub'"; then
            echo "[FAIL] $combo: added peer missing from wg show/showconf"
            ok=0
          fi
          if ! "${COMPOSE[@]}" exec -T "$srv" wg set wg0 peer "$dummy_pub" remove >/dev/null 2>&1; then
            echo "[FAIL] $combo: wg set peer remove failed via UAPI"
            ok=0
          fi
          if "${COMPOSE[@]}" exec -T "$srv" sh -c "wg show wg0 | grep -q '$dummy_pub'"; then
            echo "[FAIL] $combo: removed peer still present in wg show"
            ok=0
          fi
        fi
      fi

      # 3. Third-party app inside client container reaches external host target via
      #    tunnel three times sequentially (three distinct TCP connections).
      for n in 1 2 3; do
        body="$("${COMPOSE[@]}" exec -T "$client_svc" \
            curl -fsS --max-time 5 "$TARGET_URL" 2>/dev/null || true)"
        if [ "$body" != "wg-external-ok" ]; then
          echo "[FAIL] $combo: transparent external request #$n failed (body='$body')"
          ok=0
          break
        fi
      done

      # REST health / 404 / 405 behavior on both sides.
      if ! check_rest_basics "$client_svc"; then
        echo "[FAIL] $combo: client REST endpoint checks failed"
        ok=0
      fi
      if ! check_rest_basics "$server_svc"; then
        echo "[FAIL] $combo: server REST endpoint checks failed"
        ok=0
      fi

      # 4. REST analytics: client totals and server per-peer TCP connection counts.
      client_json=""
      client_analytics_ok=0
      for _ in $(seq 1 50); do
        client_json="$("${COMPOSE[@]}" exec -T "$client_svc" \
            curl -fsS -H "Authorization: Bearer $REST_TOKEN" --max-time 2 http://127.0.0.1:9090/analytics 2>/dev/null || true)"
        if python3 - "$client_json" <<'PY' 2>/dev/null
import json, sys
d = json.loads(sys.argv[1])
t = d["tcp"]
assert t["opened"] >= 3 and t["closed"] >= 3 and t["active"] == 0, d
assert len(d["peers"]) == 1, d
assert d["peers"][0]["peer"] == 0 and d["peers"][0]["tcp"]["opened"] >= 3, d
PY
        then
          client_analytics_ok=1
          break
        fi
        sleep 0.1
      done
      if [ "$client_analytics_ok" != 1 ]; then
        echo "[FAIL] $combo: client REST analytics missing/invalid (json='$client_json')"
        ok=0
      fi

      server_json=""
      server_analytics_ok=0
      for _ in $(seq 1 50); do
        server_json="$("${COMPOSE[@]}" exec -T "$server_svc" \
            curl -fsS -H "Authorization: Bearer $REST_TOKEN" --max-time 2 http://127.0.0.1:9090/analytics 2>/dev/null || true)"
        if python3 - "$server_json" <<'PY' 2>/dev/null
import json, sys
d = json.loads(sys.argv[1])
t = d["tcp"]
assert t["opened"] >= 3 and t["closed"] >= 3 and t["active"] == 0, d
matches = [p for p in d["peers"] if p["public_key"].startswith("w9EiQ1Pg")]
assert len(matches) >= 1, d
p = matches[0]
assert p["tcp"]["opened"] >= 3 and p["tcp"]["closed"] >= 3, d
PY
        then
          server_analytics_ok=1
          break
        fi
        sleep 0.1
      done
      if [ "$server_analytics_ok" != 1 ]; then
        echo "[FAIL] $combo: server REST analytics missing/invalid (json='$server_json')"
        ok=0
      fi

      # 5. Stop the client process (container stays alive) and wait for cleanup.
      "${COMPOSE[@]}" exec -T "$client_svc" sh -c \
        'pid="$(cat /run/wg-client.pid)"; kill -TERM "$pid" 2>/dev/null || true' >/dev/null 2>&1 || true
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
        echo "[FAIL] $combo: client cleanup did not remove wg0/default route"
        ok=0
      fi

      if [ "$cleaned" = 1 ]; then
        # 5. Routes and rules must be restored to the pre-client baseline.
        if ! "${COMPOSE[@]}" exec -T "$client_svc" sh -c \
            'ip -4 route show | diff -u /run/wg-client-baseline-routes - && ip -4 rule show | diff -u /run/wg-client-baseline-rules - && ip -6 route show | diff -u /run/wg-client-baseline-routes6 -'; then
          echo "[FAIL] $combo: client routes/rules differ from baseline after cleanup"
          ok=0
        fi
        # 6. Without the tunnel, the external target must be unreachable again.
        if "${COMPOSE[@]}" exec -T "$client_svc" \
            curl -fsS --max-time 2 "$TARGET_URL" >/dev/null 2>&1; then
          echo "[FAIL] $combo: external target still reachable after client cleanup"
          ok=0
        fi
      fi
    fi

    if [ "$ok" = 1 ]; then
      PASSED=$((PASSED + 1))
      echo "[PASS] $combo"
    else
      FAILED=$((FAILED + 1))
      echo "--- server logs ($combo) ---"
      "${COMPOSE[@]}" logs --no-color "$server_svc" 2>&1 | tail -30 || true
      echo "--- client logs ($combo) ---"
      "${COMPOSE[@]}" logs --no-color "$client_svc" 2>&1 | tail -30 || true
    fi
    docker_compose_cleanup
  done
done

echo "gateway summary: $PASSED passed, $FAILED failed, $((PASSED + FAILED)) total"
if [ "$FAILED" -ne 0 ]; then
  exit 1
fi
