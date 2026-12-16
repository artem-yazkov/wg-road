#!/usr/bin/env bash
# Build release artifacts, checksums and SBOM. Set WG_SIGN_KEY to a GPG key id
# to also produce a detached ASCII-armored signature for SHA256SUMS.
set -euo pipefail
cd "$(dirname "$0")/../.."

if [ "${SKIP_TESTS:-0}" != "1" ]; then
    bash harness/scripts/test-unit.sh
    bash harness/scripts/test-stress.sh
fi

mkdir -p dist
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build --parallel >/dev/null
bash harness/scripts/build-static.sh
cp build/static/wg-client-rust dist/wg-client-rust-linux-musl
cp build/static/wg-server-rust dist/wg-server-rust-linux-musl
cp build/static/wg-road dist/wg-road-linux-musl
bash harness/scripts/build-deb.sh
if command -v rpmbuild >/dev/null 2>&1; then
    bash harness/scripts/build-rpm.sh
else
    echo "rpmbuild not installed; skipping RPM" >&2
fi
bash harness/scripts/generate-sbom.sh dist/sbom.json

(
    cd dist
    rm -f SHA256SUMS SHA256SUMS.asc
    shopt -s nullglob
    files=()
    for f in *; do
        [ -f "$f" ] || continue
        [ "$f" = "SHA256SUMS" ] && continue
        [ "$f" = "SHA256SUMS.asc" ] && continue
        files+=("$f")
    done
    if [ "${#files[@]}" -eq 0 ]; then
        echo "no release artifacts found in dist/" >&2
        exit 1
    fi
    printf '%s\n' "${files[@]}" | sort | xargs sha256sum >SHA256SUMS
)

if [ -n "${WG_SIGN_KEY:-}" ]; then
    gpg --batch --yes --armor --detach-sign -u "$WG_SIGN_KEY" dist/SHA256SUMS
    echo "signed dist/SHA256SUMS -> dist/SHA256SUMS.asc"
fi
ls -l dist
