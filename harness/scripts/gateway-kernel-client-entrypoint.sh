#!/usr/bin/env bash
set -euo pipefail
cd /app/wg-road

if [ "${1:-}" = "--child" ]; then
    TUN="${WG_TUN:-wg0}"
    # Ubuntu's AppArmor profile for wg may deny reading key files in /tmp.
    KEY_DIR="${WG_KEY_DIR:-/etc/wireguard}"
    PRIV_FILE="$KEY_DIR/wg-road-priv.$$.key"
    PSK_FILE="$KEY_DIR/wg-road-psk.$$.key"
    ENDPOINT_ROUTE=""
    ORIG_DEFAULT=""
    ORIG_DEFAULT6=""

    ip -4 route show > /run/wg-client-baseline-routes
    ip -4 rule show > /run/wg-client-baseline-rules
    ip -4 route show default > /run/wg-client-baseline-default || true
    ip -6 route show > /run/wg-client-baseline-routes6
    rm -f /run/wg-client-ready

    cleanup() {
        if [ -n "$ORIG_DEFAULT" ]; then
            # shellcheck disable=SC2086
            ip route replace $ORIG_DEFAULT 2>/dev/null || true
        else
            ip route del default dev "$TUN" 2>/dev/null || true
        fi
        if [ -n "$ENDPOINT_ROUTE" ]; then
            ip route del "$ENDPOINT_ROUTE" 2>/dev/null || true
        fi
        if [ -n "$ORIG_DEFAULT6" ]; then
            # shellcheck disable=SC2086
            ip -6 route replace $ORIG_DEFAULT6 2>/dev/null || true
        else
            ip -6 route del default dev "$TUN" 2>/dev/null || true
        fi
        ip link del dev "$TUN" 2>/dev/null || true
        rm -f "$PRIV_FILE" "$PSK_FILE"
    }
    trap cleanup EXIT
    trap 'exit 0' TERM INT

    ORIG_DEFAULT="$(ip -4 route show default | head -n 1 || true)"
    ip link add dev "$TUN" type wireguard
    mkdir -p "$KEY_DIR"
    chmod 700 "$KEY_DIR" 2>/dev/null || true
    printf '%s' "$WG_PRIVATE_KEY" > "$PRIV_FILE"
    chmod 600 "$PRIV_FILE"

    wg_args=(private-key "$PRIV_FILE")
    peer_args=(peer "$WG_PEER_PUBLIC_KEY" endpoint "$WG_ENDPOINT" allowed-ips "${WG_ALLOWED_IPS:-0.0.0.0/0}")
    if [ -n "${WG_PRESHARED_KEY:-}" ]; then
        printf '%s' "$WG_PRESHARED_KEY" > "$PSK_FILE"
        chmod 600 "$PSK_FILE"
        peer_args+=(preshared-key "$PSK_FILE")
    fi
    if [ -n "${WG_PERSISTENT_KEEPALIVE:-}" ]; then
        peer_args+=(persistent-keepalive "$WG_PERSISTENT_KEEPALIVE")
    fi
    wg set "$TUN" "${wg_args[@]}" "${peer_args[@]}"
    ip addr add "$WG_ADDRESS" dev "$TUN"
    if [ -n "${WG_ADDRESS6:-}" ]; then
        ip -6 addr add "$WG_ADDRESS6" dev "$TUN"
    fi
    ip link set dev "$TUN" mtu "${WG_MTU:-1420}" up

    # Preserve a /32 host route to the endpoint before replacing default.
    if [ -n "$ORIG_DEFAULT" ]; then
        VIA="$(awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}' <<< "$ORIG_DEFAULT")"
        DEV="$(awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' <<< "$ORIG_DEFAULT")"
        EP_IP="${WG_ENDPOINT%:*}"
        if [ -n "$VIA" ] && [ -n "$DEV" ]; then
            ENDPOINT_ROUTE="$EP_IP/32"
            ip route replace "$ENDPOINT_ROUTE" via "$VIA" dev "$DEV"
        elif [ -n "$DEV" ]; then
            ENDPOINT_ROUTE="$EP_IP/32"
            ip route replace "$ENDPOINT_ROUTE" dev "$DEV"
        fi
    fi
    ip route replace default dev "$TUN"
    if [ -n "${WG_ADDRESS6:-}" ]; then
        ORIG_DEFAULT6="$(ip -6 route show default | head -n 1 || true)"
        ip -6 route replace default dev "$TUN"
    fi
    touch /run/wg-client-ready
    while true; do
        sleep 0.5
    done
fi

# Supervisor process: keeps the container alive after the child exits so tests
# can inspect route cleanup.
/app/wg-road/harness/scripts/gateway-kernel-client-entrypoint.sh --child &
CHILD_PID=$!
echo "$CHILD_PID" > /run/wg-kernel-client.pid
cleanup() {
    kill -TERM "$CHILD_PID" 2>/dev/null || true
    wait "$CHILD_PID" 2>/dev/null || true
}
trap 'cleanup; exit 0' TERM INT
wait "$CHILD_PID" 2>/dev/null || true
while true; do
    sleep 0.5
done
