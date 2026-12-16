#!/usr/bin/env bash
# Verify REST token authentication (401/200) and /health on Rust and C servers.
set -euo pipefail
cd "$(dirname "$0")/../.."

IMAGE="${WG_ROAD_IMAGE:-wg-road-local}"
PRIV="rFmF/eGFE+S2rbUn9SYo0z+3GB7ZhiFoobJ/YOgQSAw="
PEER="w9EiQ1PgGQjBsjm8NvSKOo3aVJgNU6rIHFedaYWX2Sk="
TOKEN="wg-road-rest-test"
TOKEN_FILE="$(mktemp)"
printf '%s\n' "$TOKEN" > "$TOKEN_FILE"
chmod 0600 "$TOKEN_FILE"

cleanup() {
    docker rm -f wg-rest-auth-test >/dev/null 2>&1 || true
}
trap 'cleanup; rm -f "$TOKEN_FILE"' EXIT

http_code() {
    docker exec wg-rest-auth-test sh -c \
        "curl -s -o /dev/null -w '%{http_code}' --max-time 2 $*" 2>/dev/null || true
}

for bin in /app/wg-road/build/wg-server-rust /app/wg-road/build/wg-server-c; do
    cleanup
    echo "== REST missing-token rejection: $bin =="
    set +e
    out="$(docker run --rm --privileged --device /dev/net/tun "$IMAGE" \
        "$bin" --private-key "$PRIV" --peer-public-key "$PEER" \
        --listen 127.0.0.1:0 --allowed-ips 10.99.0.1/32 \
        --tun wgrest_reject --rest 127.0.0.1:9090 2>&1)"
    rc=$?
    set -e
    if [ "$rc" = "0" ]; then
        echo "[FAIL] $bin started REST without a token: $out" >&2
        exit 1
    fi
    if ! grep -qi 'rest-token\|WG_REST_TOKEN' <<<"$out"; then
        echo "[FAIL] $bin missing-token error was unexpected: $out" >&2
        exit 1
    fi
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
    code="$(http_code "-H 'X-API-Key: $TOKEN' http://127.0.0.1:9090/ready")"
    if [ "$code" != "200" ]; then
        echo "[FAIL] $bin: authenticated /ready returned $code (expected 200)"
        exit 1
    fi
    code="$(http_code "http://127.0.0.1:9090/ready")"
    if [ "$code" != "401" ]; then
        echo "[FAIL] $bin: unauthenticated /ready returned $code (expected 401)"
        exit 1
    fi
    code="$(http_code "-X POST --data-binary 'body' -H 'Authorization: Bearer $TOKEN' http://127.0.0.1:9090/analytics")"
    if [ "$code" != "405" ]; then
        echo "[FAIL] $bin: POST with body returned $code (expected 405)" >&2
        exit 1
    fi
    for q in "offset=" "offset=-1" "offset=abc" "limit=abc" "limit=-5" "peer=-1" "peer=abc"; do
        url="http://127.0.0.1:9090/analytics?$q"
        code="$(http_code "-H 'Authorization: Bearer $TOKEN' '$url'")"
        if [ "$code" != "400" ]; then
            echo "[FAIL] $bin: invalid query '$q' returned $code (expected 400)" >&2
            exit 1
        fi
    done
    cleanup

    # IPv6 literal bind for both Rust and C REST servers.
    echo "== REST IPv6 bind check: $bin =="
    docker run -d --name wg-rest-auth-test --privileged \
        --device /dev/net/tun "$IMAGE" \
        "$bin" --private-key "$PRIV" --peer-public-key "$PEER" \
        --listen 127.0.0.1:0 --allowed-ips 10.99.0.1/32 \
        --tun wgrest6 --rest '[::1]:9090' --rest-token "$TOKEN" \
        >/dev/null
    ok=0
    for _ in $(seq 1 100); do
        code="$(http_code "-g -H 'X-API-Key: $TOKEN' 'http://[::1]:9090/health'")"
        if [ "$code" = "200" ]; then
            ok=1
            break
        fi
        sleep 0.1
    done
    if [ "$ok" != 1 ]; then
        echo "[FAIL] $bin: IPv6 REST server did not become ready" >&2
        docker logs wg-rest-auth-test >&2 || true
        exit 1
    fi
    code="$(http_code "-g 'http://[::1]:9090/health'")"
    if [ "$code" != "401" ]; then
        echo "[FAIL] $bin: unauthenticated IPv6 /health returned $code (expected 401)"
        exit 1
    fi
    cleanup

    # Token file delivery (0600 file mounted read-only, no token in argv/env).
    echo "== REST token file check: $bin =="
    docker run -d --name wg-rest-auth-test --privileged \
        --device /dev/net/tun -v "$TOKEN_FILE:/tmp/rest-token:ro" "$IMAGE" \
        "$bin" --private-key "$PRIV" --peer-public-key "$PEER" \
        --listen 127.0.0.1:0 --allowed-ips 10.99.0.1/32 \
        --tun wgrestfile --rest 127.0.0.1:9090 \
        --rest-token-file /tmp/rest-token >/dev/null
    ok=0
    for _ in $(seq 1 100); do
        code="$(http_code "-H 'X-API-Key: $TOKEN' http://127.0.0.1:9090/ready")"
        if [ "$code" = "200" ]; then
            ok=1
            break
        fi
        sleep 0.1
    done
    if [ "$ok" != 1 ]; then
        echo "[FAIL] $bin: token-file REST server did not become ready"
        docker logs wg-rest-auth-test >&2 || true
        exit 1
    fi
done

echo "REST auth checks OK"
