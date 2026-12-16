#!/usr/bin/env bash
# Bounded soak test: runs the Rust client/server gateway pair, probes tunnel
# connectivity and authenticated REST health, samples container memory, and
# optionally restarts the client at a fixed interval.
set -euo pipefail
cd "$(dirname "$0")/../.."

COMPOSE=(docker compose -f harness/docker-compose.gateway.yml)
DURATION="${SOAK_DURATION_SECS:-300}"
INTERVAL="${SOAK_INTERVAL_SECS:-5}"
RESTART_EVERY="${SOAK_RESTART_SECS:-0}"
export WG_GATEWAY_REST_TOKEN="${WG_GATEWAY_REST_TOKEN:-wg-road-gateway-secret}"
REST_TOKEN="$WG_GATEWAY_REST_TOKEN"
SERVER="wg-server-rust"
CLIENT="wg-client-rust"

docker_compose_cleanup() {
  "${COMPOSE[@]}" down --remove-orphans >/dev/null 2>&1 || true
}
trap docker_compose_cleanup EXIT
docker_compose_cleanup

echo "== building soak image =="
"${COMPOSE[@]}" build >/dev/null

echo "== starting $CLIENT / $SERVER =="
"${COMPOSE[@]}" up -d "$SERVER" "$CLIENT" >/dev/null

wait_ready() {
  local svc="$1"
  for _ in $(seq 1 200); do
    if "${COMPOSE[@]}" exec -T "$svc" sh -c \
      "curl -fsS -H 'Authorization: Bearer $REST_TOKEN' --max-time 2 http://127.0.0.1:9090/health >/dev/null 2>&1" \
      >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}
wait_ready "$SERVER" || { echo "[FAIL] server REST not ready" >&2; exit 1; }
wait_ready "$CLIENT" || { echo "[FAIL] client REST not ready" >&2; exit 1; }

start_ts=$SECONDS
next_restart=$(( start_ts + RESTART_EVERY ))
iter=0
while [ $(( SECONDS - start_ts )) -lt "$DURATION" ]; do
  iter=$((iter + 1))
  if ! "${COMPOSE[@]}" exec -T "$CLIENT" ping -c 1 -W 1 10.99.0.2 >/dev/null 2>&1; then
    echo "[FAIL] tunnel ping failed at iteration $iter" >&2
    "${COMPOSE[@]}" logs --no-color --tail=30 "$CLIENT" "$SERVER" >&2 || true
    exit 1
  fi
  for svc in "$SERVER" "$CLIENT"; do
    code="$("${COMPOSE[@]}" exec -T "$svc" \
      curl -s -H "Authorization: Bearer $REST_TOKEN" -o /dev/null -w '%{http_code}' \
      --max-time 2 http://127.0.0.1:9090/prometheus 2>/dev/null || true)"
    if [ "$code" != "200" ]; then
      echo "[FAIL] $svc /prometheus returned $code at iteration $iter" >&2
      exit 1
    fi
  done
  mem="$("${COMPOSE[@]}" ps -q "$SERVER" "$CLIENT" | xargs -r docker stats --no-stream --format '{{.Name}}={{.MemUsage}}' 2>/dev/null | tr '\n' ' ' || true)"
  echo "soak t=$(( SECONDS - start_ts ))s iteration=$iter $mem"
  if [ "$RESTART_EVERY" -gt 0 ] && [ "$SECONDS" -ge "$next_restart" ]; then
    echo "== restarting $CLIENT for recovery soak =="
    "${COMPOSE[@]}" restart "$CLIENT" >/dev/null
    wait_ready "$CLIENT" || { echo "[FAIL] client REST not ready after restart" >&2; exit 1; }
    next_restart=$(( SECONDS + RESTART_EVERY ))
  fi
  remaining=$(( DURATION - (SECONDS - start_ts) ))
  if [ "$remaining" -le 0 ]; then break; fi
  sleep_for=$(( INTERVAL < remaining ? INTERVAL : remaining ))
  sleep "$sleep_for"
done

for svc in "$SERVER" "$CLIENT"; do
  if ! "${COMPOSE[@]}" exec -T "$svc" true >/dev/null 2>&1; then
    echo "[FAIL] $svc container exited during soak" >&2
    exit 1
  fi
done
echo "soak passed: duration=$(( SECONDS - start_ts ))s iterations=$iter restarts_every=${RESTART_EVERY}s"
