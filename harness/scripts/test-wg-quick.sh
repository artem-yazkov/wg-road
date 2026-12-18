#!/usr/bin/env bash
# End-to-end wg-quick lifecycle test for the `wg-road <interface>` userspace
# implementation mode. Must run as root in a container with /dev/net/tun and
# CAP_SYS_ADMIN and /dev/net/tun; requires ip, iputils-ping,
# nftables and wireguard-tools (wg + wg-quick).
set -euo pipefail
cd "$(dirname "$0")/../.."

WG_ROAD="${WG_ROAD:-$PWD/build/wg-road}"
if [ ! -x "$WG_ROAD" ]; then
    echo "missing wg-road binary: $WG_ROAD (run cmake build first)" >&2
    exit 2
fi
WG_ROAD="$(readlink -f "$WG_ROAD")"
for tool in ip ping wg wg-quick nft; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "missing required tool: $tool" >&2
        exit 2
    }
done
if [ "$(id -u)" != "0" ]; then
    echo "test-wg-quick.sh must run as root (inside the test container)" >&2
    exit 2
fi

BASE="$(mktemp -d /tmp/wgquick-test.XXXXXX)"
WRAP="$BASE/bin"
mkdir -p "$WRAP"
REAL_IP="$(command -v ip)"
REAL_WG="$(command -v wg)"
REAL_SYSCTL="$(command -v sysctl || true)"
WG_QUICK_REAL="$(command -v wg-quick)"

# wg-quick only falls back to a userspace implementation when `ip link add type
# wireguard` fails and /sys/module/wireguard is absent. The test host may have
# the kernel module loaded, so provide a controlled ip wrapper and hide /sys
# inside a private mount namespace. The wrapper delegates every other command
# to the real ip binary.
cp "$WG_QUICK_REAL" "$WRAP/wg-quick"
chmod +x "$WRAP/wg-quick"
cat >"$WRAP/ip" <<EOF
#!/bin/bash
if [[ "\$1" == "link" && "\$2" == "add" && " \$* " == *" type wireguard "* ]]; then
  echo "kernel wireguard disabled for userspace fallback test" >&2
  exit 1
fi
exec "$REAL_IP" "\$@"
EOF
chmod +x "$WRAP/ip"

if [ -n "$REAL_SYSCTL" ]; then
cat >"$WRAP/sysctl" <<EOF
#!/bin/bash
# Non-privileged CI containers mount /proc/sys read-only. The loopback
# tunnel test does not require src_valid_mark, so tolerate that write failing.
"$REAL_SYSCTL" "\$@" 2>/dev/null || true
EOF
chmod +x "$WRAP/sysctl"
fi

cp "$REAL_WG" "$WRAP/wg.copy"
chmod +x "$WRAP/wg.copy"
cat >"$WRAP/wg" <<EOF
#!/bin/bash
"$WRAP/wg.copy" "\$@"
rc=\$?
if [ \$rc -ne 0 ]; then
    chmod 0755 /run/wireguard 2>/dev/null || true
    chmod 0666 /run/wireguard/*.sock 2>/dev/null || true
    trace=""
    if command -v strace >/dev/null 2>&1; then
        trace="\$(strace -f -e trace=connect,socket,stat,newfstatat,openat -s 200 -o /tmp/wg.trace "$WRAP/wg.copy" "\$@" >/dev/null 2>&1 || true; tail -n 20 /tmp/wg.trace 2>/dev/null | tr '\n' ' ' | head -c 1800)"
    fi
    diag="\$(id; grep -E '^(Uid|Gid|CapEff|Seccomp):' /proc/self/status; cat /proc/self/attr/current 2>/dev/null; ls -ld /run /run/wireguard /var/run /var/run/wireguard 2>&1; ls -la /run/wireguard 2>&1; python3 -c "
import glob, socket
for p in glob.glob('/run/wireguard/*.sock'):
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(1)
        s.connect(p)
        s.sendall(b'get=1\\n\\n')
        print(p, 'python-ok', len(s.recv(4096)))
    except Exception as e:
        print(p, 'python-err', repr(e))
" 2>&1)"
    diag="\$(printf '%s' "\$diag" | tr '\n' ' ' | head -c 1200)"
    echo "::error title=wg-quick::wg \$* failed rc=\$rc: \$diag trace: \$trace" >&2
fi
exit \$rc
EOF
chmod +x "$WRAP/wg"
export PATH="$WRAP:$PATH"

NS_C="wgq_c_$$"
NS_S="wgq_s_$$"
IF_C="wqc$$"
IF_S="wqs$$"
UNDERLAY_C="172.31.91.1"
UNDERLAY_S="172.31.91.2"
OVERLAY_C="10.88.0.1"
OVERLAY_S="10.88.0.2"
SOCK_DIR="/run/wireguard"

cleanup() {
    set +e
    for ns in "$NS_C" "$NS_S"; do
        ip netns del "$ns" 2>/dev/null
    done
    # If the test failed midway, stop daemons and wait for their UAPI cleanup.
    pkill -f "$WG_ROAD $IF_C" 2>/dev/null
    pkill -f "$WG_ROAD $IF_S" 2>/dev/null
    for _ in $(seq 1 50); do
        [ ! -e "$SOCK_DIR/$IF_C.sock" ] && [ ! -e "$SOCK_DIR/$IF_S.sock" ] && break
        sleep 0.1
    done
    rm -f "$SOCK_DIR/$IF_C.sock" "$SOCK_DIR/$IF_S.sock"
    rm -rf "$BASE"
}
trap cleanup EXIT

run_wgquick() {
    local ns="$1"
    shift
    # Enter the network namespace first (ip netns exec may remount /sys),
    # then hide /sys/module/wireguard in a private mount namespace and run
    # wg-quick with the wrapper ip in PATH.
    ip netns exec "$ns" env PATH="$WRAP:$PATH" \
        WG_QUICK_USERSPACE_IMPLEMENTATION="$WG_ROAD" \
        unshare -m bash -c '
            set -e
            mount -t tmpfs tmpfs /sys
            exec wg-quick "$@"
        ' _ "$@"
}

# Wait briefly for an interface's UAPI socket to appear before invoking wg.
wait_socket() {
    local iface="$1"
    for _ in $(seq 1 100); do
        [ -S "$SOCK_DIR/$iface.sock" ] && return 0
        sleep 0.05
    done
    echo "UAPI socket $SOCK_DIR/$iface.sock did not appear" >&2
    return 1
}

wait_socket_gone() {
    local iface="$1"
    for _ in $(seq 1 100); do
        [ ! -e "$SOCK_DIR/$iface.sock" ] && return 0
        sleep 0.05
    done
    echo "UAPI socket $SOCK_DIR/$iface.sock still exists after down" >&2
    return 1
}

ping_until_ok() {
    local ns="$1" target="$2"
    local i
    for i in $(seq 1 40); do
        if ip netns exec "$ns" ping -c 1 -W 1 "$target" >/dev/null 2>&1; then
            ip netns exec "$ns" ping -c 2 -W 2 "$target" >/dev/null
            return 0
        fi
        sleep 0.25
    done
    echo "ping $target from $ns failed" >&2
    ip netns exec "$ns" ping -c 1 -W 2 "$target" || true
    return 1
}

echo "== setting up isolated network namespaces =="
ip netns add "$NS_C"
ip netns add "$NS_S"
ip link add "${NS_C}_veth" type veth peer name "${NS_S}_veth"
ip link set "${NS_C}_veth" netns "$NS_C"
ip link set "${NS_S}_veth" netns "$NS_S"
ip netns exec "$NS_C" ip addr add "$UNDERLAY_C/24" dev "${NS_C}_veth"
ip netns exec "$NS_C" ip link set "${NS_C}_veth" up
ip netns exec "$NS_C" ip link set lo up
ip netns exec "$NS_S" ip addr add "$UNDERLAY_S/24" dev "${NS_S}_veth"
ip netns exec "$NS_S" ip link set "${NS_S}_veth" up
ip netns exec "$NS_S" ip link set lo up

spriv="$(wg genkey)"
spub="$(wg pubkey <<<"$spriv")"
cpriv="$(wg genkey)"
cpub="$(wg pubkey <<<"$cpriv")"
CONF_S="$BASE/$IF_S.conf"
CONF_C="$BASE/$IF_C.conf"

write_split_configs() {
    cat >"$CONF_S" <<EOF
[Interface]
PrivateKey = $spriv
Address = $OVERLAY_S/24
ListenPort = 51820

[Peer]
PublicKey = $cpub
AllowedIPs = $OVERLAY_C/32
EOF
    cat >"$CONF_C" <<EOF
[Interface]
PrivateKey = $cpriv
Address = $OVERLAY_C/24

[Peer]
PublicKey = $spub
Endpoint = $UNDERLAY_S:51820
AllowedIPs = 10.88.0.0/24
PersistentKeepalive = 1
EOF
}

echo "== wg-quick up (split tunnel config) =="
write_split_configs
run_wgquick "$NS_S" up "$CONF_S"
wait_socket "$IF_S"
run_wgquick "$NS_C" up "$CONF_C"
wait_socket "$IF_C"
ip netns exec "$NS_S" wg show "$IF_S" >/dev/null
ip netns exec "$NS_C" wg show "$IF_C" >/dev/null
showconf="$(ip netns exec "$NS_C" wg showconf "$IF_C")"
grep -q 'PrivateKey = ' <<<"$showconf"
grep -q 'AllowedIPs = 10.88.0.0/24' <<<"$showconf"
grep -q "Endpoint = $UNDERLAY_S:51820" <<<"$showconf"
ping_until_ok "$NS_C" "$OVERLAY_S"

echo "== dynamic UAPI listen_port rebind =="
ip netns exec "$NS_S" wg set "$IF_S" listen-port 51821
[ "$(ip netns exec "$NS_S" wg show "$IF_S" listen-port)" = "51821" ]
ip netns exec "$NS_C" wg set "$IF_C" peer "$spub" endpoint "$UNDERLAY_S:51821"
ping_until_ok "$NS_C" "$OVERLAY_S"

echo "== dynamic UAPI private_key rotation =="
new_cpriv="$(wg genkey)"
new_cpub="$(wg pubkey <<<"$new_cpriv")"
printf '%s\n' "$new_cpriv" >"$BASE/new-client.key"
chmod 600 "$BASE/new-client.key"
ip netns exec "$NS_C" wg set "$IF_C" private-key "$BASE/new-client.key"
ip netns exec "$NS_S" wg set "$IF_S" peer "$cpub" remove
ip netns exec "$NS_S" wg set "$IF_S" peer "$new_cpub" allowed-ips "$OVERLAY_C/32"
# Force rehandshake and verify the new identity works end-to-end.
ip netns exec "$NS_C" wg set "$IF_C" peer "$spub" endpoint "$UNDERLAY_S:51821"
ping_until_ok "$NS_C" "$OVERLAY_S"
ip netns exec "$NS_S" wg show "$IF_S" allowed-ips | grep -q '10.88.0.1/32'
[ "$(ip netns exec "$NS_C" wg show "$IF_C" public-key)" = "$new_cpub" ]

echo "== dynamic UAPI fwmark / SO_MARK =="
ip netns exec "$NS_C" wg set "$IF_C" fwmark 4660
[ "$(ip netns exec "$NS_C" wg show "$IF_C" fwmark)" = "0x1234" ]
ping_until_ok "$NS_C" "$OVERLAY_S"

echo "== wg-quick down cleanup (split tunnel) =="
run_wgquick "$NS_C" down "$CONF_C"
wait_socket_gone "$IF_C"
if ip netns exec "$NS_C" ip link show dev "$IF_C" >/dev/null 2>&1; then
    echo "client TUN interface survived wg-quick down" >&2
    exit 1
fi
run_wgquick "$NS_S" down "$CONF_S"
wait_socket_gone "$IF_S"
if ip netns exec "$NS_S" ip link show dev "$IF_S" >/dev/null 2>&1; then
    echo "server TUN interface survived wg-quick down" >&2
    exit 1
fi

echo "== wg-quick up (full tunnel / auto default route + wg set fwmark) =="
cat >"$CONF_S" <<EOF
[Interface]
PrivateKey = $spriv
Address = $OVERLAY_S/24
ListenPort = 51820

[Peer]
PublicKey = $new_cpub
AllowedIPs = $OVERLAY_C/32
EOF
cat >"$CONF_C" <<EOF
[Interface]
PrivateKey = $new_cpriv
Address = $OVERLAY_C/24

[Peer]
PublicKey = $spub
Endpoint = $UNDERLAY_S:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 1
EOF
run_wgquick "$NS_S" up "$CONF_S"
wait_socket "$IF_S"
run_wgquick "$NS_C" up "$CONF_C"
wait_socket "$IF_C"
# wg-quick's add_default picks fwmark 51820 (0xca6c) via `wg set ... fwmark`.
mark="$(ip netns exec "$NS_C" wg show "$IF_C" fwmark)"
[ "$mark" = "0xca6c" ]
ping_until_ok "$NS_C" "$OVERLAY_S"
echo "== wg-quick down cleanup (full tunnel) =="
run_wgquick "$NS_C" down "$CONF_C"
wait_socket_gone "$IF_C"
run_wgquick "$NS_S" down "$CONF_S"
wait_socket_gone "$IF_S"

echo "wg-quick lifecycle tests OK"
