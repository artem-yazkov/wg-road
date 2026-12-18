#!/usr/bin/env bash
# Build and run the C CLI parser/keygen path under ASan/UBSan.
set -euo pipefail
cd "$(dirname "$0")/../.."

need=(build/wg-road.so cli-c/src/common.c cli-c/src/client.c cli-c/src/server.c)
for f in "${need[@]}"; do
    if [ ! -e "$f" ]; then
        echo "missing $f (run cmake build first)" >&2
        exit 1
    fi
done

cc="$(command -v cc || command -v gcc || true)"
if [ -z "$cc" ]; then
    echo "C compiler not found; skipping C sanitizer check" >&2
    exit 0
fi

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

"$cc" -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Werror \
    -fsanitize=address,undefined -fno-omit-frame-pointer -g \
    -Icore-rs/include -Icli-c/third_party/microhttpd \
    -o "$out/wg-road-c-cli-asan" \
    cli-c/src/client.c cli-c/src/common.c \
    -Lbuild -l:wg-road.so -lmicrohttpd -lpthread -ldl -lm \
    -Wl,-rpath,"$PWD/build"

"$cc" -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Werror \
    -fsanitize=address,undefined -fno-omit-frame-pointer -g \
    -Icore-rs/include -Icli-c/third_party/microhttpd \
    -o "$out/wg-road-c-srv-asan" \
    cli-c/src/server.c cli-c/src/common.c \
    -Lbuild -l:wg-road.so -lmicrohttpd -lpthread -ldl -lm \
    -Wl,-rpath,"$PWD/build"

ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    "$out/wg-road-c-cli-asan" --genkey >/dev/null
ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    "$out/wg-road-c-cli-asan" --rest-token secret --help >/dev/null 2>&1
ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    "$out/wg-road-c-srv-asan" --genkey >/dev/null
if ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
    "$out/wg-road-c-srv-asan" --mtu 10 >/dev/null 2>&1; then
    echo "C server CLI unexpectedly accepted invalid --mtu" >&2
    exit 1
fi
ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    "$out/wg-road-c-cli-asan" --mtu 10 >/dev/null 2>&1 && {
        echo "invalid --mtu unexpectedly accepted" >&2
        exit 1
    } || true

PRIV="rFmF/eGFE+S2rbUn9SYo0z+3GB7ZhiFoobJ/YOgQSAw="
PEER="w9EiQ1PgGQjBsjm8NvSKOo3aVJgNU6rIHFedaYWX2Sk="
# Missing REST token must fail before touching TUN.
if ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
    "$out/wg-road-c-cli-asan" --private-key "$PRIV" --peer-public-key "$PEER" \
    --endpoint 127.0.0.1:51820 --rest 127.0.0.1:0 >/dev/null 2>&1; then
    echo "C CLI unexpectedly started REST without a token" >&2
    exit 1
fi
# Insecure or missing token files must be rejected cleanly.
token_file="$out/token"
printf 'secret\n' > "$token_file"
chmod 0644 "$token_file"
if ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
    "$out/wg-road-c-cli-asan" --private-key "$PRIV" --peer-public-key "$PEER" \
    --endpoint 127.0.0.1:51820 --rest 127.0.0.1:0 \
    --rest-token-file "$token_file" >/dev/null 2>&1; then
    echo "C CLI accepted group/world-readable token file" >&2
    exit 1
fi
if ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
    "$out/wg-road-c-cli-asan" --private-key "$PRIV" --peer-public-key "$PEER" \
    --endpoint 127.0.0.1:51820 --rest 127.0.0.1:0 \
    --rest-token-file "$out/does-not-exist" >/dev/null 2>&1; then
    echo "C CLI accepted missing token file" >&2
    exit 1
fi
# Config file with loose permissions must be rejected before TUN setup.
conf="$out/loose.conf"
cat >"$conf" <<EOF
[Interface]
PrivateKey = $PRIV
Listen = 127.0.0.1:0
[Peer]
PublicKey = $PEER
AllowedIPs = 10.0.0.0/24
EOF
chmod 0644 "$conf"
if ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
    "$out/wg-road-c-cli-asan" --config "$conf" >/dev/null 2>&1; then
    echo "C CLI accepted loose config file permissions" >&2
    exit 1
fi

# Compile and run the C REST/auth helper test under ASan/UBSan. It includes
# common.c directly so the static REST handler runs against a fake context.
"$cc" -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Wno-unused-function \
    -fsanitize=address,undefined -fno-omit-frame-pointer -g \
    -Icore-rs/include -Icli-c/src -Icli-c/third_party/microhttpd \
    -o "$out/test-rest" \
    cli-c/test_rest.c -Lbuild -l:wg-road.so -lmicrohttpd -lpthread -ldl -lm \
    -Wl,-rpath,"$PWD/build" || exit 1
ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    "$out/test-rest" || exit 1

echo "C sanitizer checks OK"
