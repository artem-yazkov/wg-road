#!/usr/bin/env bash
# Build and run the C CLI parser/keygen path under ASan/UBSan.
set -euo pipefail
cd "$(dirname "$0")/../.."

need=(build/libcore_rs.so cli-c/src/common.c cli-c/src/client.c)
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
    -o "$out/wg-client-c-asan" \
    cli-c/src/client.c cli-c/src/common.c \
    build/libcore_rs.so -lmicrohttpd -lpthread -ldl -lm \
    -Wl,-rpath,"$PWD/build"

ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    "$out/wg-client-c-asan" --genkey >/dev/null
ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    "$out/wg-client-c-asan" --rest-token secret --help >/dev/null 2>&1
ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    "$out/wg-client-c-asan" --mtu 10 >/dev/null 2>&1 && {
        echo "invalid --mtu unexpectedly accepted" >&2
        exit 1
    } || true

echo "C sanitizer checks OK"
