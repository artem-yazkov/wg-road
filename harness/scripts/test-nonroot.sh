#!/usr/bin/env bash
# Privilege-separation checks run inside a root container (CI runs the image
# with --privileged --device /dev/net/tun). Verifies:
# - root-only / loose config and token permissions are rejected;
# - non-root without CAP_NET_ADMIN cannot create the TUN device;
# - non-root with CAP_NET_ADMIN can start and stop a tunnel;
# - non-loopback REST binds are rejected without --rest-allow-non-loopback;
# - root-owned runtime directories are rejected for the service user.
set -euo pipefail
cd "$(dirname "$0")/../.."

if [ "$(id -u)" != "0" ]; then
    echo "test-nonroot.sh must run as root (inside the test container)" >&2
    exit 2
fi
for bin in build/wg-server-rust build/wg-client-rust build/wg-server-c build/wg-client-c; do
    if [ ! -x "$bin" ]; then
        echo "missing binary: $bin (run cmake build first)" >&2
        exit 2
    fi
done

WG_UID="$(id -u nobody)"
WG_GID="$(id -g nogroup 2>/dev/null || id -g nobody)"
BASE="$(mktemp -d /tmp/wg-nonroot.XXXXXX)"
trap 'rm -rf "$BASE"' EXIT
chmod 755 "$BASE"

read_as_user() {
    setpriv --reuid="$WG_UID" --regid="$WG_GID" --clear-groups -- "$@"
}
read_as_user_cap_net_admin() {
    setpriv --reuid="$WG_UID" --regid="$WG_GID" --clear-groups \
        --inh-caps=+net_admin --ambient-caps=+net_admin -- "$@"
}

make_run_dir() {
    local dir="$1"
    mkdir -p "$dir"
    chown "$WG_UID:$WG_GID" "$dir"
    chmod 700 "$dir"
}

read -r PRIV PUB < <(build/wg-client-rust --genkey)

write_config() {
    local path="$1"
    local tun="$2"
    local rest="${3:-}"
    {
        echo "[Interface]"
        echo "PrivateKey = $PRIV"
        echo "Listen = 127.0.0.1:0"
        echo "Tun = $tun"
        if [ -n "$rest" ]; then
            echo "Rest = $rest"
        fi
        echo "[Peer]"
        echo "PublicKey = $PUB"
        echo "AllowedIPs = 10.200.0.1/32"
    } >"$path"
}

expect_failure() {
    local desc="$1"
    shift
    local out
    if out="$("$@" 2>&1)"; then
        echo "[FAIL] $desc: command unexpectedly succeeded: $out" >&2
        exit 1
    fi
    echo "$out"
}

echo "== root-owned 0600 config is denied to non-root =="
ROOT_DIR="$BASE/root-only"
mkdir -m 700 "$ROOT_DIR"
write_config "$ROOT_DIR/root.conf" wgnr0
chmod 600 "$ROOT_DIR/root.conf"
out="$(expect_failure "root-owned config" read_as_user \
    env WG_RUNTIME_DIR="$BASE/run-denied" build/wg-server-rust \
    --config "$ROOT_DIR/root.conf")"
grep -qiE 'permission denied|read config|stat config' <<<"$out" || {
    echo "[FAIL] unexpected permission error: $out" >&2
    exit 1
}

echo "== group/world-readable config is rejected =="
LOOSE_CONF="$BASE/loose.conf"
write_config "$LOOSE_CONF" wgnr0
chown "$WG_UID:$WG_GID" "$LOOSE_CONF"
chmod 644 "$LOOSE_CONF"
out="$(expect_failure "loose config" read_as_user \
    env WG_RUNTIME_DIR="$BASE/run-loose" build/wg-server-rust \
    --config "$LOOSE_CONF")"
grep -q 'chmod 600' <<<"$out" || {
    echo "[FAIL] unexpected loose-config error: $out" >&2
    exit 1
}

echo "== group/world-readable REST token file is rejected =="
LOOSE_TOKEN="$BASE/loose.token"
printf 'secret-token\n' >"$LOOSE_TOKEN"
chown "$WG_UID:$WG_GID" "$LOOSE_TOKEN"
chmod 644 "$LOOSE_TOKEN"
out="$(expect_failure "loose token file" read_as_user \
    env WG_RUNTIME_DIR="$BASE/run-token" build/wg-server-rust \
    --private-key "$PRIV" --peer-public-key "$PUB" \
    --listen 127.0.0.1:0 --allowed-ips 10.200.0.1/32 \
    --tun wgnr0 --rest 127.0.0.1:0 --rest-token-file "$LOOSE_TOKEN")"
grep -q 'chmod 600' <<<"$out" || {
    echo "[FAIL] unexpected loose-token error: $out" >&2
    exit 1
}

echo "== non-loopback REST requires explicit opt-in (Rust and C) =="
REST_CONF="$BASE/rest.conf"
write_config "$REST_CONF" wgnr0 "0.0.0.0:19090"
chown "$WG_UID:$WG_GID" "$REST_CONF"
chmod 600 "$REST_CONF"
TOKEN_FILE="$BASE/rest.token"
printf 'secret-token\n' >"$TOKEN_FILE"
chown "$WG_UID:$WG_GID" "$TOKEN_FILE"
chmod 600 "$TOKEN_FILE"
for bin in build/wg-server-rust build/wg-server-c; do
    out="$(expect_failure "$bin non-loopback REST" read_as_user \
        env WG_RUNTIME_DIR="$BASE/run-rest" "$bin" \
        --config "$REST_CONF" --rest-token-file "$TOKEN_FILE")"
    grep -q -- '--rest-allow-non-loopback' <<<"$out" || {
        echo "[FAIL] $bin missing opt-in error: $out" >&2
        exit 1
    }
done

echo "== root-owned runtime directory is rejected =="
ROOT_RUN="$BASE/root-run"
mkdir -m 755 "$ROOT_RUN"
NO_REST_CONF="$BASE/norest.conf"
write_config "$NO_REST_CONF" wgnr0
chown "$WG_UID:$WG_GID" "$NO_REST_CONF"
chmod 600 "$NO_REST_CONF"
out="$(expect_failure "root-owned runtime dir" read_as_user \
    env WG_RUNTIME_DIR="$ROOT_RUN" build/wg-server-rust \
    --config "$NO_REST_CONF")"
grep -qiE 'runtime dir|permission denied|create runtime' <<<"$out" || {
    echo "[FAIL] unexpected runtime-dir error: $out" >&2
    exit 1
}

echo "== non-root without CAP_NET_ADMIN cannot create TUN =="
make_run_dir "$BASE/run-nocap"
CONF="$BASE/server.conf"
write_config "$CONF" wgnr1
chown "$WG_UID:$WG_GID" "$CONF"
chmod 600 "$CONF"
out="$(expect_failure "TUN without CAP_NET_ADMIN" read_as_user \
    env WG_RUNTIME_DIR="$BASE/run-nocap" build/wg-server-rust \
    --config "$CONF")"
grep -qiE 'TUNSETIFF|Operation not permitted|Permission denied|/dev/net/tun' <<<"$out" || {
    echo "[FAIL] unexpected non-root TUN error: $out" >&2
    exit 1
}

echo "== non-root with CAP_NET_ADMIN can run the tunnel =="
if [ ! -e /dev/net/tun ] || [ ! -e /sys/class/net ]; then
    echo "warning: /dev/net/tun unavailable; skipping non-root allow test" >&2
else
    make_run_dir "$BASE/run-cap"
    CAP_CONF="$BASE/cap.conf"
    write_config "$CAP_CONF" wgnr2
    chown "$WG_UID:$WG_GID" "$CAP_CONF"
    chmod 600 "$CAP_CONF"
    CAP_LOG="$BASE/cap.log"
    set +e
    read_as_user_cap_net_admin env WG_RUNTIME_DIR="$BASE/run-cap" \
        timeout -s TERM 1 build/wg-server-rust --config "$CAP_CONF" \
        >/dev/null 2>"$CAP_LOG"
    rc=$?
    set -e
    if ! grep -q 'event=runtime_start' "$CAP_LOG" || ! grep -q 'event=runtime_stop' "$CAP_LOG"; then
        echo "[FAIL] non-root with CAP_NET_ADMIN runtime did not start/stop (rc=$rc)" >&2
        cat "$CAP_LOG" >&2 || true
        exit 1
    fi
    if grep -qiE 'permission denied|operation not permitted' "$CAP_LOG"; then
        echo "[FAIL] unexpected permission error for cap test:" >&2
        cat "$CAP_LOG" >&2
        exit 1
    fi
fi

echo "non-root privilege checks OK"
