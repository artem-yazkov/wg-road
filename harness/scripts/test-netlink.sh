#!/usr/bin/env bash
# Comparative CLI vs netlink backend test in network namespaces.
#
# Runs the client runtime with --redirect-gateway (link/address/route setup,
# endpoint route, default route override, state persistence, cleanup, crash
# reconciliation and reconcile fault injection) using both --network-backend
# cli and --network-backend netlink. The netlink run hides the `ip` binary in a
# private mount namespace to prove link/address/route no longer depend on ip.
set -euo pipefail
cd "$(dirname "$0")/../.."

BIN="${WG_CLIENT_BIN:-$PWD/build/wg-client-rust}"
if [ ! -x "$BIN" ]; then
    echo "missing client binary: $BIN (run cmake build first)" >&2
    exit 2
fi
BIN="$(readlink -f "$BIN")"
for tool in ip unshare; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "missing required tool: $tool" >&2
        exit 2
    }
done
if [ "$(id -u)" != "0" ]; then
    echo "test-netlink.sh must run as root (inside the privileged test container)" >&2
    exit 2
fi

BASE="$(mktemp -d /tmp/netlink-test.XXXXXX)"
NS_C="nl_c_$$"
NS_S="nl_s_$$"
VETH_C="nlvc$$"
VETH_S="nlvs$$"
UNDERLAY_C="172.31.96.2"
UNDERLAY_GW="172.31.96.1"
UNDERLAY_C6="fd00:96::2"
UNDERLAY_GW6="fd00:96::1"
RUN_SEQ=0
CURRENT_PID=""
WAIT_STATUS=0
RUN_DIR=""
trap cleanup EXIT

cleanup() {
    set +e
    if [ -n "$CURRENT_PID" ]; then
        kill -KILL "$CURRENT_PID" 2>/dev/null
        wait "$CURRENT_PID" 2>/dev/null
    fi
    ip netns del "$NS_C" 2>/dev/null
    ip netns del "$NS_S" 2>/dev/null
    rm -rf "$BASE"
}

new_run_base() {
    RUN_SEQ=$((RUN_SEQ + 1))
    RUN_DIR="$BASE/run-$RUN_SEQ"
    mkdir -m 700 "$RUN_DIR"
}

wait_for_state() {
    local dir="$1" pid="$2"
    local i file
    for i in $(seq 1 150); do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "runtime exited before creating state" >&2
            return 1
        fi
        file="$(find "$dir" -type f -name 'wg-rs-net-state-wg0' -print -quit 2>/dev/null || true)"
        if [ -n "$file" ] && \
            grep -q "^pid=$pid$" "$file" 2>/dev/null && \
            grep -q '^redirect4=1$' "$file" 2>/dev/null && \
            grep -q '^redirect6=1$' "$file" 2>/dev/null; then
            printf '%s' "$file"
            return 0
        fi
        sleep 0.05
    done
    echo "timed out waiting for network state file" >&2
    return 1
}

wait_pid_exit() {
    local pid="$1" timeout_ticks="${2:-100}"
    local i
    for i in $(seq 1 "$timeout_ticks"); do
        if ! kill -0 "$pid" 2>/dev/null; then
            if wait "$pid" 2>/dev/null; then
                WAIT_STATUS=0
            else
                WAIT_STATUS=$?
            fi
            return 0
        fi
        sleep 0.05
    done
    echo "process $pid did not exit" >&2
    return 1
}

start_runtime() {
    local backend="$1" run_dir="$2" log="$3"
    local args=(
        --private-key "$PRIV"
        --peer-public-key "$PUB"
        --endpoint 198.51.100.1:51820
        --listen 0.0.0.0:0
        --address 10.99.0.1/24
        --address6 fd00:99::1/64
        --allowed-ips 0.0.0.0/0
        --redirect-gateway
        --workers 1
        --network-backend "$backend"
    )
    if [ "$backend" = "netlink" ]; then
        ip netns exec "$NS_C" unshare -m bash -c '
            set -e
            for p in /usr/sbin/ip /sbin/ip /usr/bin/ip /bin/ip; do
                if [ -e "$p" ]; then
                    mount --bind /dev/null "$p"
                fi
            done
            exec env WG_RUNTIME_DIR="$1" WG_LOG_LEVEL=info "$2" "${@:3}"
        ' _ "$run_dir" "$BIN" "${args[@]}" >"$log" 2>&1 &
    else
        ip netns exec "$NS_C" env WG_RUNTIME_DIR="$run_dir" WG_LOG_LEVEL=info \
            "$BIN" "${args[@]}" >"$log" 2>&1 &
    fi
    CURRENT_PID=$!
}

capture_observations() {
    local out="$1"
    {
        echo "== ipv4 addr =="
        ip netns exec "$NS_C" ip -4 -o addr show dev wg0 | sed -E 's/^[0-9]+: //; s/\\//g'
        echo "== ipv6 addr =="
        ip netns exec "$NS_C" ip -6 -o addr show dev wg0 | grep -F 'fd00:99::1/64' | sed -E 's/^[0-9]+: //; s/\\//g'
        echo "== default v4 =="
        ip netns exec "$NS_C" ip -4 route show default
        echo "== endpoint route =="
        ip netns exec "$NS_C" ip -4 route show 198.51.100.1/32
        echo "== default v6 =="
        ip netns exec "$NS_C" ip -6 route show default
        echo "== link =="
        ip netns exec "$NS_C" ip -o link show dev wg0 | sed -E 's/^[0-9]+: //; s/\\//g'
    } >"$out"
}

assert_runtime_ready() {
    local state="$1" backend="$2"
    grep -q '^orig4=default via ' "$state" || {
        echo "[$backend] state missing orig4: $(cat "$state")" >&2
        return 1
    }
    grep -q '^route4=198.51.100.1/32$' "$state" || {
        echo "[$backend] state missing endpoint route: $(cat "$state")" >&2
        return 1
    }
    grep -q '^route4_attrs=v6=0;dst=198.51.100.1;prefix=32;' "$state" || {
        echo "[$backend] state missing structured route attrs: $(cat "$state")" >&2
        return 1
    }
    ip netns exec "$NS_C" ip -4 -o addr show dev wg0 | grep -q '10.99.0.1/24'
    ip netns exec "$NS_C" ip -6 -o addr show dev wg0 | grep -q 'fd00:99::1/64'
    ip netns exec "$NS_C" ip -4 route show default | grep -q '^default dev wg0'
    ip netns exec "$NS_C" ip -4 route show 198.51.100.1/32 | grep -q "via $UNDERLAY_GW dev $VETH_C"
    ip netns exec "$NS_C" ip -6 route show default | grep -q '^default dev wg0'
}

assert_cleanup() {
    local backend="$1" state="$2" run_dir="$3"
    [ ! -e "$state" ] || {
        echo "[$backend] state file survived cleanup: $state" >&2
        return 1
    }
    ip netns exec "$NS_C" ip -4 route show default | grep -q "^default via $UNDERLAY_GW dev $VETH_C"
    ip netns exec "$NS_C" ip -6 route show default | grep -q "^default via $UNDERLAY_GW6 dev $VETH_C"
    if ip netns exec "$NS_C" ip -4 route show 198.51.100.1/32 | grep -q .; then
        echo "[$backend] endpoint route survived cleanup" >&2
        return 1
    fi
    if ip netns exec "$NS_C" ip link show dev wg0 >/dev/null 2>&1; then
        echo "[$backend] wg0 link survived cleanup" >&2
        return 1
    fi
    :
}

run_backend() {
    local backend="$1"
    local out="$BASE/out-$backend"
    mkdir -p "$out"
    local log="$out/runtime.log"

    echo "== [$backend] apply, state, cleanup =="
    local run_dir
    new_run_base
    run_dir="$RUN_DIR"
    start_runtime "$backend" "$run_dir" "$log"
    local pid="$CURRENT_PID"
    local state
    state="$(wait_for_state "$run_dir" "$pid")"
    assert_runtime_ready "$state" "$backend"
    grep -v -E '^(pid|starttime)=' "$state" >"$out/state-apply.txt"
    capture_observations "$out/observations-apply.txt"
    kill -TERM "$pid"
    wait_pid_exit "$pid"
    CURRENT_PID=""
    assert_cleanup "$backend" "$state" "$run_dir"

    echo "== [$backend] crash reconciliation =="
    new_run_base
    run_dir="$RUN_DIR"
    start_runtime "$backend" "$run_dir" "$log"
    pid="$CURRENT_PID"
    state="$(wait_for_state "$run_dir" "$pid")"
    assert_runtime_ready "$state" "$backend"
    kill -KILL "$pid"
    wait_pid_exit "$pid"
    CURRENT_PID=""
    [ -f "$state" ] || {
        echo "[$backend] stale state missing after SIGKILL" >&2
        return 1
    }
    start_runtime "$backend" "$run_dir" "$log"
    pid="$CURRENT_PID"
    state="$(wait_for_state "$run_dir" "$pid")"
    assert_runtime_ready "$state" "$backend"
    kill -TERM "$pid"
    wait_pid_exit "$pid"
    CURRENT_PID=""
    assert_cleanup "$backend" "$state" "$run_dir"

    echo "== [$backend] reconcile fault injection and retry =="
    new_run_base
    run_dir="$RUN_DIR"
    start_runtime "$backend" "$run_dir" "$log"
    pid="$CURRENT_PID"
    state="$(wait_for_state "$run_dir" "$pid")"
    assert_runtime_ready "$state" "$backend"
    cp "$state" "$out/state-before-fault.txt"
    kill -KILL "$pid"
    wait_pid_exit "$pid"
    CURRENT_PID=""
    sed -i "s/dev=$VETH_C/dev=missingdev0/g" "$state"
    start_runtime "$backend" "$run_dir" "$log"
    pid="$CURRENT_PID"
    if ! wait_pid_exit "$pid" 200; then
        kill -KILL "$pid" 2>/dev/null || true
        CURRENT_PID=""
        echo "[$backend] startup unexpectedly kept running with injected reconcile failure" >&2
        return 1
    fi
    CURRENT_PID=""
    if [ "$WAIT_STATUS" = "0" ]; then
        echo "[$backend] startup unexpectedly succeeded with injected reconcile failure" >&2
        return 1
    fi
    [ -f "$state" ] || {
        echo "[$backend] state was not preserved after failed reconcile" >&2
        return 1
    }
    grep -q 'missingdev0' "$state"
    cp "$out/state-before-fault.txt" "$state"
    start_runtime "$backend" "$run_dir" "$log"
    pid="$CURRENT_PID"
    state="$(wait_for_state "$run_dir" "$pid")"
    assert_runtime_ready "$state" "$backend"
    kill -TERM "$pid"
    wait_pid_exit "$pid"
    CURRENT_PID=""
    assert_cleanup "$backend" "$state" "$run_dir"

    echo "== [$backend] no-original-default cleanup =="
    ip netns exec "$NS_C" ip -4 route del default
    ip netns exec "$NS_C" ip -6 route del default
    new_run_base
    run_dir="$RUN_DIR"
    start_runtime "$backend" "$run_dir" "$log"
    pid="$CURRENT_PID"
    state="$(wait_for_state "$run_dir" "$pid")"
    ip netns exec "$NS_C" ip -4 route show default | grep -q '^default dev wg0'
    ip netns exec "$NS_C" ip -6 route show default | grep -q '^default dev wg0'
    kill -TERM "$pid"
    wait_pid_exit "$pid"
    CURRENT_PID=""
    [ ! -e "$state" ]
    if ip netns exec "$NS_C" ip -4 route show default | grep -q .; then
        echo "[$backend] default v4 route survived no-original cleanup" >&2
        return 1
    fi
    if ip netns exec "$NS_C" ip -6 route show default | grep -q .; then
        echo "[$backend] default v6 route survived no-original cleanup" >&2
        return 1
    fi
    ip netns exec "$NS_C" ip -4 route add default via "$UNDERLAY_GW" dev "$VETH_C"
    ip netns exec "$NS_C" ip -6 route add default via "$UNDERLAY_GW6" dev "$VETH_C"
}

echo "== setting up isolated netns/veth with IPv4+IPv6 defaults =="
ip netns add "$NS_C"
ip netns add "$NS_S"
ip link add "$VETH_C" type veth peer name "$VETH_S"
ip link set "$VETH_C" netns "$NS_C"
ip link set "$VETH_S" netns "$NS_S"
ip netns exec "$NS_C" ip link set lo up
ip netns exec "$NS_S" ip link set lo up
ip netns exec "$NS_C" ip addr add "$UNDERLAY_C/24" dev "$VETH_C"
ip netns exec "$NS_C" ip -6 addr add "$UNDERLAY_C6/64" dev "$VETH_C"
ip netns exec "$NS_C" ip link set "$VETH_C" up
ip netns exec "$NS_C" ip -4 route add default via "$UNDERLAY_GW" dev "$VETH_C"
ip netns exec "$NS_C" ip -6 route add default via "$UNDERLAY_GW6" dev "$VETH_C"
ip netns exec "$NS_S" ip addr add "$UNDERLAY_GW/24" dev "$VETH_S"
ip netns exec "$NS_S" ip -6 addr add "$UNDERLAY_GW6/64" dev "$VETH_S"
ip netns exec "$NS_S" ip link set "$VETH_S" up

read -r PRIV PUB < <("$BIN" --genkey)

run_backend cli
run_backend netlink

echo "== comparing CLI and netlink observations/state =="
diff -u "$BASE/out-cli/state-apply.txt" "$BASE/out-netlink/state-apply.txt"
diff -u "$BASE/out-cli/observations-apply.txt" "$BASE/out-netlink/observations-apply.txt"

echo "netlink CLI-vs-netlink comparative tests OK"
