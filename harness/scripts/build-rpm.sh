#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
if ! command -v rpmbuild >/dev/null 2>&1; then
  echo "rpmbuild is required" >&2
  exit 2
fi
TOP="$(mktemp -d)"
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
NAME="wg-road-0.1.0"
mkdir -p "$TOP/SOURCES/$NAME"
# Copy only necessary project files into the source tarball.
tar --exclude=target --exclude=build --exclude=cmake-build-* --exclude=cli-c/bin \
    --exclude=harness/fuzz/corpus --exclude=harness/fuzz/artifacts \
    --exclude=harness/fuzz/target --exclude=dist -cf - . | tar -xf - -C "$TOP/SOURCES/$NAME"
tar -C "$TOP/SOURCES" -czf "$TOP/SOURCES/$NAME.tar.gz" "$NAME"
rpmbuild --define "_topdir $TOP" -bb harness/packaging/wg-road.spec
mkdir -p dist
find "$TOP/RPMS" -name '*.rpm' -exec cp {} dist/ \;
ls -l dist/*.rpm
