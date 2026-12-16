#!/usr/bin/env bash
# Verify REST token authentication (401/200) and /health on Rust and C servers.
set -euo pipefail
cd "$(dirname "$0")/../.."

IMAGE="${WG_ROAD_IMAGE:-wg-road-local}"
PRIV="rFmF/eGFE+S2rbUn9SYo0z+3GB7ZhiFoobJ/YOgQSAw="
PEER="w9EiQ1PgGQjBsjm8NvSKOo3aVJgNU6rIHFedaYWX2Sk="
TOKEN="wg-road-rest-test"

cleanup() {
    docker rm -f wg-rest-auth-test >/dev/null 2>&1 || true
}
trap cleanup EXIT

http_code() {
    docker exec wg-rest-auth-test sh -c \
        "curl -s -o /dev/null -w '%{http_code}' --max-time 2 $*" 2>/dev/null || true
}

for bin in /app/wg-road/build/wg-server-rust /app/wg-road/build/wg-server-c; do
    cleanup
    echo "== REST auth check: $bin =="
    docker run -d --name wg-rest-auth-test --privileged \
        --device /dev/net/tun "$IMAGE" \
        "$bin" --private-key "$PRIV" --peer-public-key "$PEER" \
        --listen 127.0.0.1:0 --allowed-ips 10.99.0.1/32 \
        --tun wgrest0 --rest 127.0.0.1:9090 --rest-token "$TOKEN" \
        >/dev/null
    ok=0
    for _ in $(seq 1 100); do
        code="$(http_code "-H 'X-API-Key: $TOKEN' http://127.0.0.1:9090/health")"
        if [ "$code" = "200" ]; then
            ok=1
            break
        fi
        sleep 0.1
    done
    if [ "$ok" != 1 ]; then
        echo "[FAIL] $bin: REST server did not become ready" >&2
        docker logs wg-rest-auth-test >&2 || true
        exit 1
    fi
    code="$(http_code "http://127.0.0.1:9090/health")"
    if [ "$code" != "401" ]; then
        echo "[FAIL] $bin: unauthenticated /health returned $code (expected 401)" >&2
        exit 1
    fi
    code="$(http_code "-H 'Authorization: Bearer $TOKEN' http://127.0.0.1:9090/analytics")"
    if [ "$code" != "200" ]; then
        echo "[FAIL] $bin: authenticated /analytics returned $code (expected 200)" >&2
        exit 1
    fi
    code="$(http_code "-H 'Authorization: Bearer wrong' http://127.0.0.1:9090/analytics")"
    if [ "$code" != "401" ]; then
        echo "[FAIL] $bin: wrong token returned $code (expected 401)" >&2
        exit 1
    fi
    code="$(http_code "-H 'X-API-Key: $TOKEN' http://127.0.0.1:9090/prometheus")"
    if [ "$code" != "200" ]; then
        echo "[FAIL] $bin: X-API-Key /prometheus returned $code (expected 200)" >&2
        exit 1
    fi
done

echo "REST auth checks OK"
