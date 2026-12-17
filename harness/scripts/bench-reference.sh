#!/usr/bin/env bash
# Optional reproducible iperf3 benchmark for a standard WireGuard userspace
# implementation (wireguard-go / boringtun-cli) using two Docker containers on
# a private underlay bridge. Requires the wg-road-local image, Docker access,
# NET_ADMIN + /dev/net/tun privileges on the host.
#
# Usage: bench-reference.sh <name> <binary> [output.csv]
set -euo pipefail
cd "$(dirname "$0")/../.."

NAME="${1:?usage: bench-reference.sh <name> <binary> [output.csv]}"
BIN="$(realpath "${2:?missing implementation binary}")"
OUT="${3:-}"
DURATION="${BENCH_DURATION:-3}"
STREAMS="${BENCH_STREAMS:-4}"
NET="wg-bench-net-$$"
CLIENT="wg-bench-client-$$"
SERVER="wg-bench-server-$$"
IMAGE="${WG_ROAD_IMAGE:-wg-road-local}"

if [ ! -x "$BIN" ]; then
    echo "binary not executable: $BIN" >&2
    exit 2
fi
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "docker image $IMAGE not found; run: docker compose -f harness/docker-compose.yml build" >&2
    exit 2
fi

# Same identities used by the gateway test stack.
CLIENT_PRIV="rFmF/eGFE+S2rbUn9SYo0z+3GB7ZhiFoobJ/YOgQSAw="
CLIENT_PUB="w9EiQ1PgGQjBsjm8NvSKOo3aVJgNU6rIHFedaYWX2Sk="
SERVER_PRIV="jo6/iE7fWFpCXY/1hFzhoL8yq+qk8hlq4pkSFdX2OoQ="
SERVER_PUB="Y6N3XDMx2aJw/ldydAZZfyYqGdDEJFG5okZDhsSf7ws="

cleanup() {
    docker rm -f "$CLIENT" "$SERVER" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker network create --driver bridge --subnet 192.168.250.0/24 "$NET" >/dev/null

launch_container() {
    local role="$1" name="$2" ip="$3"
    local priv pub listen endpoint addr
    if [ "$role" = server ]; then
        priv="$SERVER_PRIV"; pub="$CLIENT_PUB"; listen=51820; endpoint=""; addr="10.99.0.2/24"
    else
        priv="$CLIENT_PRIV"; pub="$SERVER_PUB"; listen=0; endpoint="192.168.250.20:51820"; addr="10.99.0.1/24"
    fi
    local setup
    setup=$(cat <<SCRIPT
set -euo pipefail
mkdir -p /var/run/wireguard
mkdir -p /bench
cp /bench-in/impl /bench/impl
chmod +x /bench/impl
{
  echo "[Interface]"
  echo "PrivateKey = $priv"
  echo "ListenPort = $listen"
  echo "[Peer]"
  echo "PublicKey = $pub"
  if [ -n "$endpoint" ]; then echo "Endpoint = $endpoint"; fi
  echo "AllowedIPs = 10.99.0.0/24"
  echo "PersistentKeepalive = 25"
} > /tmp/wg.conf
if [ "${NAME}" = "wireguard-go" ]; then
    /bench/impl -f wg0 >/tmp/impl.log 2>&1 &
elif [ "${NAME}" = "wg-road" ]; then
    /bench/impl wg0 --foreground --uapi /var/run/wireguard/wg0.sock >/tmp/impl.log 2>&1 &
else
    # Containers have no login name, so boringtun-cli cannot drop privileges
    # and exits unless this is disabled.
    /bench/impl -f --disable-drop-privileges wg0 >/tmp/impl.log 2>&1 &
fi
for _ in \$(seq 1 200); do
    [ -S /var/run/wireguard/wg0.sock ] && break
    sleep 0.05
done
wg setconf wg0 /tmp/wg.conf
ip addr add $addr dev wg0
ip link set dev wg0 mtu 1420 up
SCRIPT
)
    docker run -d --name "$name" --network "$NET" --ip "$ip" \
        --cap-add NET_ADMIN --cap-add NET_RAW \
        --device /dev/net/tun \
        -v "$BIN:/bench-in/impl:ro" \
        "$IMAGE" bash -lc "$setup
if [ '$role' = server ]; then
  exec iperf3 -s -B 0.0.0.0 -p 5201
else
  sleep 1.2
  exec timeout $((DURATION + 10)) iperf3 -c 10.99.0.2 -p 5201 -t $DURATION -P $STREAMS -J
fi" >/dev/null
}

echo "== $NAME: starting reference pair in Docker ==" >&2
launch_container server "$SERVER" 192.168.250.20
launch_container client "$CLIENT" 192.168.250.10

# Wait for iperf3 client completion and extract JSON from its log.
ok=0
for _ in $(seq 1 $((DURATION + 15))); do
    if ! docker ps --format '{{.Names}}' | grep -qx "$CLIENT"; then
        ok=1
        break
    fi
    sleep 1
done
log="$(docker logs "$CLIENT" 2>&1 || true)"
if [ "$ok" != 1 ]; then
    echo "[FAIL] $NAME benchmark timed out" >&2
    echo "$log" | tail -30 >&2
    exit 1
fi
bits="$(printf '%s' "$log" | sed -n 's/.*"bits_per_second"[[:space:]]*:[[:space:]]*\([0-9.eE+-]*\).*/\1/p' | tail -n 1)"
if [ -z "$bits" ]; then
    echo "[FAIL] $NAME benchmark produced no bits_per_second" >&2
    echo "$log" | tail -30 >&2
    docker logs "$SERVER" >&2 || true
    exit 1
fi
gbps="$(awk -v b="$bits" 'BEGIN { printf "%.3f", b / 1000000000.0 }')"
if [ -n "$OUT" ]; then
    mkdir -p "$(dirname "$OUT")"
    printf 'implementation,streams,gbps\n%s,%s,%s\n' "$NAME" "$STREAMS" "$gbps" | tee "$OUT"
else
    printf 'implementation,streams,gbps\n%s,%s,%s\n' "$NAME" "$STREAMS" "$gbps"
fi
