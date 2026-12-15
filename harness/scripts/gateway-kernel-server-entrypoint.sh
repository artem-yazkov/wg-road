#!/usr/bin/env bash
set -euo pipefail

TUN="${WG_TUN:-wg0}"
# Ubuntu's AppArmor profile for wg may deny reading key files in /tmp.
KEY_DIR="${WG_KEY_DIR:-/etc/wireguard}"
PRIV_FILE="$KEY_DIR/wg-road-priv.$$.key"
PSK_FILE="$KEY_DIR/wg-road-psk.$$.key"
NAT_INSTALLED=0

cleanup() {
    if [ "$NAT_INSTALLED" = "1" ]; then
        nft delete table ip wg_rs_nat 2>/dev/null || true
    fi
    ip link del dev "$TUN" 2>/dev/null || true
    rm -f "$PRIV_FILE" "$PSK_FILE"
}

ip link del dev "$TUN" 2>/dev/null || true
ip link add dev "$TUN" type wireguard
mkdir -p "$KEY_DIR"
chmod 700 "$KEY_DIR" 2>/dev/null || true
printf '%s' "$WG_PRIVATE_KEY" > "$PRIV_FILE"
chmod 600 "$PRIV_FILE"
if [ -n "${WG_PRESHARED_KEY:-}" ]; then
    printf '%s' "$WG_PRESHARED_KEY" > "$PSK_FILE"
    chmod 600 "$PSK_FILE"
fi

port="${WG_LISTEN##*:}"
wg set "$TUN" private-key "$PRIV_FILE" listen-port "$port" peer "$WG_PEER_PUBLIC_KEY" allowed-ips "$WG_ALLOWED_IPS"
if [ -n "${WG_PRESHARED_KEY:-}" ]; then
    wg set "$TUN" peer "$WG_PEER_PUBLIC_KEY" preshared-key "$PSK_FILE"
fi
ip addr add "$WG_ADDRESS" dev "$TUN"
if [ -n "${WG_ADDRESS6:-}" ]; then
    ip -6 addr add "$WG_ADDRESS6" dev "$TUN"
    echo 1 > /proc/sys/net/ipv6/conf/all/forwarding || true
fi
ip link set dev "$TUN" mtu "${WG_MTU:-1420}" up

# Gateway: forwarding + masquerade to the egress interface.
echo 1 > /proc/sys/net/ipv4/ip_forward || true
EGRESS="$(ip -4 route show default | awk '$0 !~ ("dev " tun) {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' tun="$TUN")"
if [ -z "$EGRESS" ]; then
    echo "kernel-server: no egress default route" >&2
    exit 1
fi
OVERLAY_NET="$(python3 - "$WG_ADDRESS" <<'PY'
import ipaddress, sys
print(ipaddress.ip_interface(sys.argv[1]).network)
PY
)"
nft delete table ip wg_rs_nat 2>/dev/null || true
nft -f - <<NFT
table ip wg_rs_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr $OVERLAY_NET oifname "$EGRESS" masquerade
  }
}
NFT
NAT_INSTALLED=1

trap 'exit 0' TERM INT
trap cleanup EXIT
echo "kernel-server ready on $TUN (egress $EGRESS, overlay $OVERLAY_NET)" >&2
while true; do
    sleep 0.5
done
