#!/usr/bin/env bash
# Verify stale network state left by SIGKILL is reconciled on the next start.
set -euo pipefail
cd "$(dirname "$0")/../.."

IMAGE="${WG_ROAD_IMAGE:-wg-road-local}"
NAME="wg-crash-reconcile-test"
PRIV="rFmF/eGFE+S2rbUn9SYo0z+3GB7ZhiFoobJ/YOgQSAw="
PEER="w9EiQ1PgGQjBsjm8NvSKOo3aVJgNU6rIHFedaYWX2Sk="

cleanup() {
    docker rm -f "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'rc=$?; echo "::error title=crash-reconcile::crash reconcile test failed at line $LINENO (exit $rc)" >&2' ERR
cleanup

docker run -d --name "$NAME" --privileged --device /dev/net/tun "$IMAGE" \
    sleep infinity >/dev/null
RUNDIR="/run/wg-rs-netns-$(docker exec "$NAME" sh -c 'stat -Lc %i /proc/self/ns/net')"
FORWARD_WRITABLE=0
if docker exec "$NAME" sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward' >/dev/null 2>&1; then
    FORWARD_WRITABLE=1
fi

wait_proc_gone() {
    pidfile="$1"
    for _ in $(seq 1 100); do
        if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c '
            pid=$(cat "$1" 2>/dev/null) || exit 0
            [ -n "$pid" ] || exit 0
            [ -r "/proc/$pid/status" ] || exit 0
            grep -qE "^State:[[:space:]]+[ZX]" "/proc/$pid/status"
        ' _ "$pidfile" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.05
    done
    return 1
}

docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'ip -4 route show default | head -n1 > /tmp/orig_default'

# Start a redirect-gateway client, then kill it with SIGKILL so cleanup does
# not run and /run/wg-rs-netns-<inode>/wg-rs-net-state-<tun> remains.
docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c '
    echo $$ > /tmp/client.pid
    exec /app/wg-road/build/wg-client-rust \
        --private-key "'"$PRIV"'" \
        --peer-public-key "'"$PEER"'" \
        --endpoint 192.0.2.1:51820 \
        --listen 127.0.0.1:0 \
        --tun wgcrash0 --address 10.99.0.1/24 \
        --allowed-ips 0.0.0.0/0 --redirect-gateway
' >/dev/null

ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c \
        'test -e $RUNDIR/wg-rs-net-state-wgcrash0 && ip -4 route show default | grep -q "dev wgcrash0"' \
        >/dev/null 2>&1; then
        ok=1
        break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::redirect client did not create state/route" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" ip -4 route show >&2 || true
    exit 1
fi

docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -9 "$(cat /tmp/client.pid)"'
if ! wait_proc_gone /tmp/client.pid; then
    echo "::error title=crash-reconcile::redirect client did not exit after SIGKILL" >&2
    exit 1
fi
if ! docker exec -e "RUNDIR=$RUNDIR" "$NAME" test -e $RUNDIR/wg-rs-net-state-wgcrash0; then
    echo "::error title=crash-reconcile::state file missing after SIGKILL" >&2
    exit 1
fi

# A subsequent non-redirect server start must reconcile the stale state and
# restore the original default route.
docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c '
    echo $$ > /tmp/reconcile.pid
    exec /app/wg-road/build/wg-server-rust \
        --private-key "'"$PRIV"'" \
        --peer-public-key "'"$PEER"'" \
        --listen 127.0.0.1:0 \
        --tun wgcrash0 --address 10.99.0.1/24 \
        --allowed-ips 10.99.0.2/32
' >/dev/null

ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c '! test -e /run/wg-rs-netns-$(stat -Lc %i /proc/self/ns/net)/wg-rs-net-state-wgcrash0' >/dev/null 2>&1; then
        ok=1
        break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::stale state file was not reconciled/removed" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" cat $RUNDIR/wg-rs-net-state-wgcrash0 >&2 || true
    exit 1
fi

docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'ip -4 route show default | head -n1 > /tmp/restored_default'
normalize_default_route() {
    awk '{
        via=""; dev="";
        for (i=1; i<=NF; i++) {
            if ($i == "via" && i+1 <= NF) via=$(i+1);
            if ($i == "dev" && i+1 <= NF) dev=$(i+1);
        }
        print via, dev;
    }'
}
orig_route="$(docker exec -e "RUNDIR=$RUNDIR" "$NAME" cat /tmp/orig_default 2>/dev/null || true)"
restored_route="$(docker exec -e "RUNDIR=$RUNDIR" "$NAME" cat /tmp/restored_default 2>/dev/null || true)"
if [ -z "$restored_route" ] || echo "$restored_route" | grep -q 'dev wgcrash0' || \
   [ "$(printf '%s\n' "$orig_route" | normalize_default_route)" != "$(printf '%s\n' "$restored_route" | normalize_default_route)" ]; then
    echo "::error title=crash-reconcile::default route was not restored after crash reconcile" >&2
    echo "orig: $orig_route" >&2
    echo "new:  $restored_route" >&2
    exit 1
fi

docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -TERM "$(cat /tmp/reconcile.pid)" 2>/dev/null || true'
if ! wait_proc_gone /tmp/reconcile.pid; then
    echo "::error title=crash-reconcile::reconcile server did not stop on SIGTERM" >&2
    exit 1
fi

# DNS fallback crash reconciliation.
docker exec -e "RUNDIR=$RUNDIR" "$NAME" cp /etc/resolv.conf /tmp/orig_resolv
docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c '
    echo $$ > /tmp/dns.pid
    exec /app/wg-road/build/wg-server-rust \
        --private-key "'"$PRIV"'" --peer-public-key "'"$PEER"'" \
        --listen 127.0.0.1:0 --tun wgdns0 --address 10.99.3.1/24 \
        --allowed-ips 10.99.3.2/32 --dns 1.1.1.1
' >/dev/null
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c \
        'test -e $RUNDIR/wg-rs-net-state-wgdns0 && grep -q "nameserver 1.1.1.1" /etc/resolv.conf && test -e $RUNDIR/wg-rs-resolv-backup-wgdns0' \
        >/dev/null 2>&1; then
        ok=1
        break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::DNS state/backup not created" >&2
    exit 1
fi
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -9 "$(cat /tmp/dns.pid)"'
if ! wait_proc_gone /tmp/dns.pid; then
    echo "::error title=crash-reconcile::DNS server did not exit after SIGKILL" >&2
    exit 1
fi
if ! docker exec -e "RUNDIR=$RUNDIR" "$NAME" test -e $RUNDIR/wg-rs-net-state-wgdns0; then
    echo "::error title=crash-reconcile::DNS state file missing after SIGKILL" >&2
    exit 1
fi
docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c '
    echo $$ > /tmp/dns-reconcile.pid
    exec /app/wg-road/build/wg-server-rust \
        --private-key "'"$PRIV"'" --peer-public-key "'"$PEER"'" \
        --listen 127.0.0.1:0 --tun wgdns0 --address 10.99.3.1/24 \
        --allowed-ips 10.99.3.2/32
' >/dev/null
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c \
        '! test -e $RUNDIR/wg-rs-net-state-wgdns0 && cmp -s /etc/resolv.conf /tmp/orig_resolv && ! test -e $RUNDIR/wg-rs-resolv-backup-wgdns0' \
        >/dev/null 2>&1; then
        ok=1
        break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::DNS state was not reconciled after SIGKILL" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" cat /etc/resolv.conf >&2 || true
    exit 1
fi
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -TERM "$(cat /tmp/dns-reconcile.pid)" 2>/dev/null || true'
if ! wait_proc_gone /tmp/dns-reconcile.pid; then
    echo "::error title=crash-reconcile::DNS reconcile server did not stop on SIGTERM" >&2
    exit 1
fi

if [ "$FORWARD_WRITABLE" = 1 ]; then
# Gateway NAT/forwarding crash reconciliation.
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward'
docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c '
    echo $$ > /tmp/gw.pid
    exec /app/wg-road/build/wg-server-rust \
        --private-key "'"$PRIV"'" --peer-public-key "'"$PEER"'" \
        --listen 127.0.0.1:0 --tun wgcrash2 --address 10.99.4.1/24 \
        --allowed-ips 10.99.4.2/32 --gateway
' >/dev/null
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c \
        'test -e $RUNDIR/wg-rs-net-state-wgcrash2 && nft list table ip wg_rs_nat_wgcrash2 >/dev/null 2>&1 && test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1' \
        >/dev/null 2>&1; then
        ok=1
        break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::gateway state/NAT/forwarding not created" >&2
    exit 1
fi
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -9 "$(cat /tmp/gw.pid)"'
if ! wait_proc_gone /tmp/gw.pid; then
    echo "::error title=crash-reconcile::gateway server did not exit after SIGKILL" >&2
    exit 1
fi
docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c '
    echo $$ > /tmp/gw-reconcile.pid
    exec /app/wg-road/build/wg-server-rust \
        --private-key "'"$PRIV"'" --peer-public-key "'"$PEER"'" \
        --listen 127.0.0.1:0 --tun wgcrash2 --address 10.99.4.1/24 \
        --allowed-ips 10.99.4.2/32
' >/dev/null
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c \
        '! test -e $RUNDIR/wg-rs-net-state-wgcrash2 && ! nft list table ip wg_rs_nat_wgcrash2 >/dev/null 2>&1 && test "$(cat /proc/sys/net/ipv4/ip_forward)" = 0' \
        >/dev/null 2>&1; then
        ok=1
        break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::gateway NAT/forwarding state was not reconciled after SIGKILL" >&2
    exit 1
fi
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -TERM "$(cat /tmp/gw-reconcile.pid)" 2>/dev/null || true'
if ! wait_proc_gone /tmp/gw-reconcile.pid; then
    echo "::error title=crash-reconcile::gateway reconcile server did not stop on SIGTERM" >&2
    exit 1
fi
else
    echo "[SKIP] gateway forwarding crash-reconcile check (ip_forward is not writable in this container)" >&2
fi

# Multi-instance redirect cleanup: A stops while B is active, then B restores
# the original host default (A's tunnel device is already gone).
docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c '
    echo $$ > /tmp/multiA.pid
    exec /app/wg-road/build/wg-client-rust \
        --private-key "'"$PRIV"'" --peer-public-key "'"$PEER"'" \
        --endpoint 192.0.2.1:51820 --listen 127.0.0.1:0 \
        --tun wgmultiA --address 10.99.5.1/24 --allowed-ips 0.0.0.0/0 --redirect-gateway
' >/dev/null
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c \
        'test -e $RUNDIR/wg-rs-net-state-wgmultiA && ip -4 route show default | grep -q "dev wgmultiA"' \
        >/dev/null 2>&1; then ok=1; break; fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then echo "::error title=crash-reconcile::multi-instance A did not start" >&2; exit 1; fi
docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c '
    echo $$ > /tmp/multiB.pid
    exec /app/wg-road/build/wg-client-rust \
        --private-key "'"$PRIV"'" --peer-public-key "'"$PEER"'" \
        --endpoint 192.0.2.1:51820 --listen 127.0.0.1:0 \
        --tun wgmultiB --address 10.99.6.1/24 --allowed-ips 0.0.0.0/0 --redirect-gateway
' >/dev/null
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c \
        'test -e $RUNDIR/wg-rs-net-state-wgmultiB && ip -4 route show default | grep -q "dev wgmultiB"' \
        >/dev/null 2>&1; then ok=1; break; fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then echo "::error title=crash-reconcile::multi-instance B did not start" >&2; exit 1; fi
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -TERM "$(cat /tmp/multiA.pid)" 2>/dev/null || true'
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c '! test -e /run/wg-rs-netns-$(stat -Lc %i /proc/self/ns/net)/wg-rs-net-state-wgmultiA && ip -4 route show default | grep -q "dev wgmultiB" && ip -4 route show 192.0.2.1/32 | grep -q "192.0.2.1"' >/dev/null 2>&1; then
        ok=1; break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::stopping A disturbed active B/default/endpoint route" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'ip -4 route show' >&2 || true
    exit 1
fi
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -TERM "$(cat /tmp/multiB.pid)" 2>/dev/null || true'
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c '! test -e /run/wg-rs-netns-$(stat -Lc %i /proc/self/ns/net)/wg-rs-net-state-wgmultiB && ip -4 route show default | grep -q "dev eth0"' >/dev/null 2>&1; then
        ok=1; break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::multi-instance cleanup did not restore original host default route" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" ip -4 route show >&2 || true
    exit 1
fi

# Reverse stop order for stacked redirect clients: B stops first while A is
# still active, so A's route must become default again.
start_redirect_client() {
    tun="$1"
    pidfile="$2"
    endpoint="$3"
    docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c "
        echo \$\$ > $pidfile
        exec /app/wg-road/build/wg-client-rust \
            --private-key '$PRIV' --peer-public-key '$PEER' \
            --endpoint $endpoint --listen 127.0.0.1:0 \
            --tun $tun --address 10.99.7.1/24 --allowed-ips 0.0.0.0/0 --redirect-gateway
    " >/dev/null
}

wait_default_dev() {
    tun="$1"
    for _ in $(seq 1 100); do
        if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c "test -e \$RUNDIR/wg-rs-net-state-$tun && ip -4 route show default | grep -q 'dev $tun'" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.1
    done
    return 1
}

start_redirect_client wgrevA /tmp/revA.pid 192.0.2.1:51820
wait_default_dev wgrevA || { echo "::error title=crash-reconcile::reverse-order A did not start" >&2; exit 1; }
start_redirect_client wgrevB /tmp/revB.pid 192.0.2.1:51820
wait_default_dev wgrevB || { echo "::error title=crash-reconcile::reverse-order B did not start" >&2; exit 1; }
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -TERM "$(cat /tmp/revB.pid)" 2>/dev/null || true'
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c '! test -e /run/wg-rs-netns-$(stat -Lc %i /proc/self/ns/net)/wg-rs-net-state-wgrevB && ip -4 route show default | grep -q "dev wgrevA"' >/dev/null 2>&1; then
        ok=1; break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::stopping B did not restore active A default route" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" ip -4 route show >&2 || true
    exit 1
fi
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -TERM "$(cat /tmp/revA.pid)" 2>/dev/null || true'
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c '! test -e /run/wg-rs-netns-$(stat -Lc %i /proc/self/ns/net)/wg-rs-net-state-wgrevA && ip -4 route show default | grep -q "dev eth0"' >/dev/null 2>&1; then
        ok=1; break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::reverse-order cleanup did not restore original default" >&2
    exit 1
fi

# DNS fallback stacking in both stop orders.
start_dns_server() {
    tun="$1"
    pidfile="$2"
    dns="$3"
    docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c "
        echo \$\$ > $pidfile
        exec /app/wg-road/build/wg-server-rust \
            --private-key '$PRIV' --peer-public-key '$PEER' \
            --listen 127.0.0.1:0 --tun $tun --address 10.99.8.1/24 \
            --allowed-ips 10.99.8.2/32 --dns $dns
    " >/dev/null
}

start_dns_server wgdnsA /tmp/dnsA.pid 1.1.1.1
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'test -e $RUNDIR/wg-rs-net-state-wgdnsA && test -e $RUNDIR/wg-rs-resolv-backup-wgdnsA && grep -q "nameserver 1.1.1.1" /etc/resolv.conf' >/dev/null 2>&1; then
        ok=1; break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::stacked DNS A did not finish setup" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'cat /etc/resolv.conf; ls -la $RUNDIR' >&2 || true
    exit 1
fi
start_dns_server wgdnsB /tmp/dnsB.pid 8.8.8.8
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'test -e $RUNDIR/wg-rs-net-state-wgdnsB && test -e $RUNDIR/wg-rs-resolv-backup-wgdnsB && grep -q "nameserver 8.8.8.8" /etc/resolv.conf' >/dev/null 2>&1; then
        ok=1; break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::stacked DNS B did not finish setup" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'cat /etc/resolv.conf; ls -la $RUNDIR' >&2 || true
    exit 1
fi
if ! docker exec -e "RUNDIR=$RUNDIR" "$NAME" cmp -s $RUNDIR/wg-rs-resolv-backup-wgdnsB /tmp/orig_resolv; then
    echo "::error title=crash-reconcile::stacked DNS backup did not preserve original resolv.conf" >&2
    exit 1
fi
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -TERM "$(cat /tmp/dnsA.pid)" 2>/dev/null || true'
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'grep -q "nameserver 8.8.8.8" /etc/resolv.conf && ! test -e /run/wg-rs-netns-$(stat -Lc %i /proc/self/ns/net)/wg-rs-resolv-backup-wgdnsA && ! test -e /run/wg-rs-netns-$(stat -Lc %i /proc/self/ns/net)/wg-rs-net-state-wgdnsA' >/dev/null 2>&1; then
        ok=1; break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::stopping A disturbed active B DNS" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" cat /etc/resolv.conf >&2 || true
    exit 1
fi
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -TERM "$(cat /tmp/dnsB.pid)" 2>/dev/null || true'
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'cmp -s /etc/resolv.conf /tmp/orig_resolv && ! test -e /run/wg-rs-netns-$(stat -Lc %i /proc/self/ns/net)/wg-rs-net-state-wgdnsB' >/dev/null 2>&1; then
        ok=1; break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ] || ! docker exec -e "RUNDIR=$RUNDIR" "$NAME" cmp -s /etc/resolv.conf /tmp/orig_resolv; then
    echo "::error title=crash-reconcile::stacked DNS did not restore original resolv.conf" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'cat /etc/resolv.conf; ls -la $RUNDIR' >&2 || true
    exit 1
fi

if [ "$FORWARD_WRITABLE" = 1 ]; then
# Gateway forwarding stack: A starts gateway, B starts second gateway; stopping
# A then B must restore ip_forward=0.
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'echo 0 > /proc/sys/net/ipv4/ip_forward'
start_gateway_server() {
    tun="$1"
    pidfile="$2"
    addr="$3"
    docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c "
        echo \$\$ > $pidfile
        exec /app/wg-road/build/wg-server-rust \
            --private-key '$PRIV' --peer-public-key '$PEER' \
            --listen 127.0.0.1:0 --tun $tun --address $addr \
            --allowed-ips 10.99.9.2/32 --gateway
    " >/dev/null
}
start_gateway_server wggwA /tmp/gwA.pid 10.99.9.1/24
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'test -e $RUNDIR/wg-rs-net-state-wggwA && test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1' >/dev/null 2>&1; then
        ok=1; break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::first gateway did not finish setup" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'cat /proc/sys/net/ipv4/ip_forward; ls -la $RUNDIR' >&2 || true
    exit 1
fi
start_gateway_server wggwB /tmp/gwB.pid 10.99.10.1/24
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'test -e /run/wg-rs-netns-$(stat -Lc %i /proc/self/ns/net)/wg-rs-net-state-wggwB && test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1' >/dev/null 2>&1; then ok=1; break; fi
    sleep 0.1
done
if [ "$ok" != 1 ] || ! docker exec -e "RUNDIR=$RUNDIR" "$NAME" grep -q '^fwd4=0$' $RUNDIR/wg-rs-net-state-wggwB; then
    echo "::error title=crash-reconcile::second gateway did not inherit original forwarding value" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'cat /proc/sys/net/ipv4/ip_forward; ls -la $RUNDIR; cat $RUNDIR/wg-rs-net-state-wggwB 2>/dev/null' >&2 || true
    exit 1
fi
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -TERM "$(cat /tmp/gwA.pid)" 2>/dev/null || true'
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 && ! test -e /run/wg-rs-netns-$(stat -Lc %i /proc/self/ns/net)/wg-rs-net-state-wggwA' >/dev/null 2>&1; then
        ok=1; break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::stopping first gateway disabled forwarding while second is active" >&2
    exit 1
fi
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -TERM "$(cat /tmp/gwB.pid)" 2>/dev/null || true'
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c '! test -e /run/wg-rs-netns-$(stat -Lc %i /proc/self/ns/net)/wg-rs-net-state-wggwB && test "$(cat /proc/sys/net/ipv4/ip_forward)" = 0' >/dev/null 2>&1; then
        ok=1; break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::gateway forwarding was not restored after last gateway stopped" >&2
    exit 1
fi
else
    echo "[SKIP] gateway forwarding stack check (ip_forward is not writable in this container)" >&2
fi

# Same-TUN multi-instance: a second process attaches as an additional
# TUN-queue helper without reconfiguring network state, and exits when the
# primary goes away.
docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c '
    echo $$ > /tmp/sameA.pid
    exec /app/wg-road/build/wg-client-rust \
        --private-key "'"$PRIV"'" --peer-public-key "'"$PEER"'" \
        --endpoint 192.0.2.1:51820 --listen 127.0.0.1:0 \
        --tun wgsame0 --address 10.99.11.1/24 --allowed-ips 0.0.0.0/0 --redirect-gateway
' >/dev/null
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c \
        'test -e $RUNDIR/wg-rs-net-state-wgsame0 && ip -4 route show default | grep -q "dev wgsame0"' \
        >/dev/null 2>&1; then ok=1; break; fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then echo "::error title=crash-reconcile::same-TUN primary did not start" >&2; exit 1; fi
primary_pid="$(docker exec -e "RUNDIR=$RUNDIR" "$NAME" cat /tmp/sameA.pid)"
docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c '
    echo $$ > /tmp/sameB.pid
    exec /app/wg-road/build/wg-client-rust \
        --private-key "'"$PRIV"'" --peer-public-key "'"$PEER"'" \
        --endpoint 192.0.2.1:51820 --listen 127.0.0.1:0 \
        --tun wgsame0 --address 10.99.11.1/24 --allowed-ips 0.0.0.0/0 --redirect-gateway
' >/dev/null
secondary_pid=""
for _ in $(seq 1 100); do
    if secondary_pid="$(docker exec -e "RUNDIR=$RUNDIR" "$NAME" cat /tmp/sameB.pid 2>/dev/null)" && [ -n "$secondary_pid" ]; then
        break
    fi
    secondary_pid=""
    sleep 0.05
done
if [ -z "$secondary_pid" ]; then
    echo "::error title=crash-reconcile::same-TUN secondary did not write pidfile" >&2
    exit 1
fi
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c \
        "test -S $RUNDIR/wg-rs-tun-wgsame0.sock && kill -0 $primary_pid && kill -0 $secondary_pid && test -e $RUNDIR/wg-rs-net-state-wgsame0" \
        >/dev/null 2>&1; then ok=1; break; fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then
    echo "::error title=crash-reconcile::same-TUN secondary helper did not attach" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'cat /tmp/sameA.pid /tmp/sameB.pid; ps -ef; ls -l /run/wg-rs-netns-$(stat -Lc %i /proc/self/ns/net)/wg-rs-tun-*' >&2 || true
    exit 1
fi
if ! docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c \
    "grep -q '^pid=$primary_pid$' $RUNDIR/wg-rs-net-state-wgsame0 && ip -4 route show default | grep -q 'dev wgsame0'" \
    >/dev/null 2>&1; then
    echo "::error title=crash-reconcile::same-TUN secondary disturbed primary state/route" >&2
    exit 1
fi
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'kill -TERM "$(cat /tmp/sameA.pid)" 2>/dev/null || true'
ok=0
for _ in $(seq 1 100); do
    if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c '! test -e /run/wg-rs-netns-$(stat -Lc %i /proc/self/ns/net)/wg-rs-net-state-wgsame0 && ip -4 route show default | grep -q "dev eth0"' >/dev/null 2>&1; then
        ok=1; break
    fi
    sleep 0.1
done
if [ "$ok" != 1 ]; then echo "::error title=crash-reconcile::primary cleanup failed with secondary attached" >&2; exit 1; fi
if ! wait_proc_gone /tmp/sameB.pid; then
    echo "::error title=crash-reconcile::secondary helper did not exit after primary stopped" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" kill -9 "$secondary_pid" >/dev/null 2>&1 || true
    exit 1
fi

# Dynamic UAPI peers persist across a process restart (and removals persist too).
PERSIST_DIR=/tmp/wg-persist-state
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c "rm -rf $PERSIST_DIR /var/run/wireguard"
# Small standalone UAPI client: avoids depending on the wg CLI socket path
# behavior inside nested/privileged CI containers while exercising the same
# protocol commands (get=1 / set=1) our server exposes to wg.
docker exec -i -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'cat > /tmp/wg-uapi.py' <<'PY'
import base64
import socket
import sys

sock_path, cmd = sys.argv[1], sys.argv[2]
if cmd == "hexkey":
    print(base64.b64decode(sys.argv[3]).hex())
    sys.exit(0)
if cmd == "get":
    req = b"get=1\n\n"
elif cmd == "set":
    lines = []
    for arg in sys.argv[3:]:
        key, sep, val = arg.partition("=")
        if not sep:
            raise SystemExit(f"bad set argument: {arg}")
        if key in ("public_key", "preshared_key") and val:
            val = base64.b64decode(val).hex()
        lines.append(f"{key}={val}")
    req = ("set=1\n" + "\n".join(lines) + "\n\n").encode()
else:
    raise SystemExit(f"unknown command: {cmd}")

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3)
s.connect(sock_path)
s.sendall(req)
out = bytearray()
while True:
    try:
        chunk = s.recv(65536)
    except socket.timeout:
        break
    if not chunk:
        break
    out.extend(chunk)
sys.stdout.write(out.decode("utf-8", "replace"))
sys.exit(0 if b"errno=0" in out else 1)
PY
uapi_py() {
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" \
        python3 /tmp/wg-uapi.py /var/run/wireguard/wgpersist0.sock "$@"
}
dummy_pub="$(docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'wg genkey | wg pubkey' | tr -d '\r\n')"
if [ -z "$dummy_pub" ]; then echo "::error title=crash-reconcile::failed to generate persistence test peer" >&2; exit 1; fi
dummy_hex="$(uapi_py hexkey "$dummy_pub" | tr -d '\r\n')"
peer_hex="$(uapi_py hexkey "$PEER" | tr -d '\r\n')"
if [ -z "$dummy_hex" ] || [ -z "$peer_hex" ]; then
    echo "::error title=crash-reconcile::failed to encode persistence test keys" >&2
    exit 1
fi
start_persist_server() {
    tag="$1"
    docker exec -e "RUNDIR=$RUNDIR" -d "$NAME" sh -c "
        echo \$\$ > /tmp/persist-$tag.pid
        export WG_STATE_DIR=$PERSIST_DIR
        exec /app/wg-road/build/wg-server-rust \
            --private-key '$PRIV' --peer-public-key '$PEER' \
            --listen 127.0.0.1:0 --tun wgpersist0 --address 10.99.20.1/24 \
            --allowed-ips 10.99.20.2/32 --uapi /var/run/wireguard/wgpersist0.sock \
            >/tmp/persist-$tag.log 2>&1
    " >/dev/null
    for _ in $(seq 1 200); do
        if docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c \
            'test -S /var/run/wireguard/wgpersist0.sock' >/dev/null 2>&1 \
            && uapi_py get >/dev/null 2>&1; then
            return 0
        fi
        if ! docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c \
            "test -e /proc/\$(cat /tmp/persist-$tag.pid)" >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
    done
    diag="$(docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c 'cat /tmp/persist-'"$tag"'.log 2>/dev/null | tail -n 3; id; grep -E "^(Uid|Gid|CapEff|Seccomp):" /proc/self/status; cat /proc/self/attr/current 2>/dev/null; ls -ld /var/run /var/run/wireguard 2>&1; ls -la /var/run/wireguard 2>&1; echo UAPI:; python3 /tmp/wg-uapi.py /var/run/wireguard/wgpersist0.sock get 2>&1 | head -c 200' | tr '\n' ' ' | head -c 1000)"
    echo "::error title=crash-reconcile::persistence server $tag did not become ready: $diag" >&2
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c "
        cat /tmp/persist-$tag.log 2>/dev/null || true
        echo '--- processes ---'
        ps -ef || true
        echo '--- uapi ---'
        ls -la /var/run/wireguard 2>/dev/null || true
        python3 /tmp/wg-uapi.py /var/run/wireguard/wgpersist0.sock get 2>&1 || true
        echo '--- links/addrs/routes ---'
        ip -o link 2>/dev/null || true
        ip -4 addr 2>/dev/null || true
        ip -4 route 2>/dev/null || true
        echo '--- runtime dir ---'
        ls -la $RUNDIR 2>/dev/null || true
    " >&2 || true
    return 1
}
stop_persist_server() {
    tag="$1"
    docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c "kill -TERM \$(cat /tmp/persist-$tag.pid) 2>/dev/null || true"
    wait_proc_gone "/tmp/persist-$tag.pid"
}
start_persist_server A || { echo "::error title=crash-reconcile::persistence server A did not start" >&2; exit 1; }
if ! uapi_py set "public_key=$dummy_pub" "allowed_ip=10.99.20.5/32" \
    "endpoint=192.0.2.9:51820" "persistent_keepalive_interval=25" >/dev/null; then
    echo "::error title=crash-reconcile::failed to add dynamic UAPI peer" >&2
    exit 1
fi
show="$(uapi_py get)" || { echo "::error title=crash-reconcile::failed to read UAPI peers" >&2; exit 1; }
if ! grep -q "public_key=$dummy_hex" <<<"$show"; then
    echo "::error title=crash-reconcile::dynamic peer not visible before restart" >&2; exit 1
fi
if ! docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c "ls $PERSIST_DIR/wgpersist0.*.peers >/dev/null 2>&1"; then
    echo "::error title=crash-reconcile::persisted peer state file was not written" >&2; exit 1
fi
stop_persist_server A || { echo "::error title=crash-reconcile::persistence server A did not stop" >&2; exit 1; }
start_persist_server B || { echo "::error title=crash-reconcile::persistence server B did not start" >&2; exit 1; }
show="$(uapi_py get)" || { echo "::error title=crash-reconcile::failed to read UAPI peers after restart" >&2; exit 1; }
if ! grep -q "public_key=$dummy_hex" <<<"$show" || ! grep -q "public_key=$peer_hex" <<<"$show"; then
    echo "::error title=crash-reconcile::dynamic peer did not survive restart" >&2
    printf '%s\n' "$show" >&2
    exit 1
fi
if ! uapi_py set "public_key=$dummy_pub" "remove=true" >/dev/null; then
    echo "::error title=crash-reconcile::failed to remove dynamic UAPI peer" >&2
    exit 1
fi
stop_persist_server B || { echo "::error title=crash-reconcile::persistence server B did not stop" >&2; exit 1; }
start_persist_server C || { echo "::error title=crash-reconcile::persistence server C did not start" >&2; exit 1; }
show="$(uapi_py get)" || { echo "::error title=crash-reconcile::failed to read UAPI peers after removal" >&2; exit 1; }
if grep -q "public_key=$dummy_hex" <<<"$show"; then
    echo "::error title=crash-reconcile::removed dynamic peer reappeared after restart" >&2; exit 1
fi
if ! grep -q "public_key=$peer_hex" <<<"$show"; then
    echo "::error title=crash-reconcile::static config peer missing after persistence restart" >&2; exit 1
fi
stop_persist_server C || { echo "::error title=crash-reconcile::persistence server C did not stop" >&2; exit 1; }
docker exec -e "RUNDIR=$RUNDIR" "$NAME" sh -c "rm -rf $PERSIST_DIR /var/run/wireguard/wgpersist0.sock" >/dev/null 2>&1 || true

echo "crash reconcile check OK"
