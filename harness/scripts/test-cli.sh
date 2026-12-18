#!/usr/bin/env bash
# Non-privileged CLI parity and argument-parsing checks for Rust and C CLIs.
set -euo pipefail
cd "$(dirname "$0")/../.."

bins=(
    build/wg-road-cli
    build/wg-road-srv
    build/wg-road
    build/wg-road-c-cli
    build/wg-road-c-srv
)

for bin in "${bins[@]}"; do
    if [ ! -x "$bin" ]; then
        echo "missing binary: $bin (run cmake build first)" >&2
        exit 1
    fi
done

value_flags=(
    --private-key --peer-public-key --preshared-key --endpoint --listen --tun
    --allowed-ips --persistent-keepalive --address --address6 --mtu --dns
    --rest --rest-token --rest-token-file --uapi --config --workers
    --network-backend
)
bool_flags=(
    --under-load --auto-under-load --no-auto-under-load --redirect-gateway --gateway
    --rest-allow-non-loopback --stats --print-stats --help -h
)

run_ok_help() {
    local bin="$1"
    shift
    if ! "$bin" "$@" --help >/dev/null 2>&1; then
        echo "[FAIL] $bin rejected documented options: $*" >&2
        return 1
    fi
}

# Rust and C client/server executables must expose the same CLI interface.
for role in cli srv; do
    rust_bin="build/wg-road-$role"
    c_bin="build/wg-road-c-$role"
    rust_help="$("$rust_bin" --help 2>&1 | sed '1s/^usage: [^ ]*/usage: PROG/')"
    c_help="$("$c_bin" --help 2>&1 | sed '1s/^usage: [^ ]*/usage: PROG/')"
    if [ "$rust_help" != "$c_help" ]; then
        echo "[FAIL] $role help differs between Rust and C:" >&2
        diff -u <(printf '%s\n' "$rust_help") <(printf '%s\n' "$c_help") >&2 || true
        exit 1
    fi
done

for bin in "${bins[@]}"; do
    if [ "$bin" = "build/wg-road" ]; then
        continue
    fi
    for flag in "${value_flags[@]}"; do
        case "$flag" in
            --private-key|--peer-public-key|--preshared-key)
                value="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                ;;
            --endpoint) value="127.0.0.1:51820" ;;
            --listen) value="127.0.0.1:51820" ;;
            --persistent-keepalive) value="25" ;;
            --address) value="10.99.0.1/24" ;;
            --address6) value="fd00:99::1/64" ;;
            --mtu) value="1420" ;;
            --dns) value="1.1.1.1" ;;
            --rest) value="127.0.0.1:9090" ;;
            --rest-token) value="secret" ;;
            --rest-token-file) value="/tmp/wg-road-cli-test.token" ;;
            --uapi) value="/tmp/wg-road-cli-test.sock" ;;
            --config) value="/tmp/wg-road-cli-test.conf" ;;
            --workers) value="2" ;;
            --network-backend) value="netlink" ;;
            --tun) value="wg-test" ;;
            --allowed-ips) value="0.0.0.0/0" ;;
        esac
        run_ok_help "$bin" "$flag" "$value"
    done
    for flag in "${bool_flags[@]}"; do
        run_ok_help "$bin" "$flag"
    done

    # --genkey prints a base64 private/public pair (same format in Rust and C).
    out="$("$bin" --genkey)"
    if ! grep -Eq '^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$' <<<"$out"; then
        echo "[FAIL] $bin --genkey produced unexpected output: $out" >&2
        exit 1
    fi

    # Unknown options and invalid numeric values must be rejected.
    if "$bin" --bogus >/dev/null 2>&1; then
        echo "[FAIL] $bin accepted unknown option --bogus" >&2
        exit 1
    fi
    if "$bin" --mtu 10 >/dev/null 2>&1; then
        echo "[FAIL] $bin accepted invalid --mtu 10" >&2
        exit 1
    fi
    if "$bin" --workers 0 >/dev/null 2>&1; then
        echo "[FAIL] $bin accepted invalid --workers 0" >&2
        exit 1
    fi
    if "$bin" --workers 65 >/dev/null 2>&1; then
        echo "[FAIL] $bin accepted invalid --workers 65" >&2
        exit 1
    fi
done

# wg-road interface mode CLI checks.
build/wg-road --help >/dev/null
wg_out="$(build/wg-road --genkey)"
if ! grep -Eq '^[A-Za-z0-9+/]{43}= [A-Za-z0-9+/]{43}=$' <<<"$wg_out"; then
    echo "[FAIL] wg-road --genkey produced unexpected output: $wg_out" >&2
    exit 1
fi
if build/wg-road >/dev/null 2>&1; then
    echo "[FAIL] wg-road accepted missing interface name" >&2
    exit 1
fi
if build/wg-road 'bad/name' >/dev/null 2>&1; then
    echo "[FAIL] wg-road accepted invalid interface name" >&2
    exit 1
fi
if build/wg-road --bogus wg0 >/dev/null 2>&1; then
    echo "[FAIL] wg-road accepted unknown option" >&2
    exit 1
fi
if build/wg-road --workers 0 wg0 >/dev/null 2>&1; then
    echo "[FAIL] wg-road accepted invalid --workers 0" >&2
    exit 1
fi

# Config-file mode must not silently ignore conflicting tunnel options.
conf="$(mktemp)"
trap 'rm -f "$conf"' EXIT
cat >"$conf" <<'EOF'
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Listen = 0.0.0.0:51820
[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
AllowedIPs = 10.99.0.1/32
EOF
for bin in "${bins[@]}"; do
    if [ "$bin" = "build/wg-road" ]; then
        continue
    fi
    if out="$("$bin" --config "$conf" --workers 2 2>&1)"; then
        echo "[FAIL] $bin accepted --config with --workers" >&2
        exit 1
    fi
    if ! grep -qi 'config-file' <<<"$out"; then
        echo "[FAIL] $bin: unexpected --config conflict error: $out" >&2
        exit 1
    fi
done

# --network-backend is an operational option and may accompany --config.
for bin in build/wg-road-cli build/wg-road-srv build/wg-road-c-cli build/wg-road-c-srv; do
    if "$bin" --config "$conf" --network-backend invalid >/dev/null 2>&1; then
        echo "[FAIL] $bin accepted invalid --network-backend" >&2
        exit 1
    fi
done

echo "CLI parity checks OK"
