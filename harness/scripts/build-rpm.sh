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
VERSION="$(grep -m1 'version = ' Cargo.toml | sed 's/.*"\(.*\)"/\1/' || true)"
VERSION="${VERSION:-1.0.0}"
NAME="wg-road-$VERSION"
mkdir -p "$TOP/SOURCES/$NAME"
# Copy only necessary project files into the source tarball.
tar --exclude=target --exclude=build --exclude=cmake-build-* --exclude=cli-c/bin \
    --exclude=harness/fuzz/corpus --exclude=harness/fuzz/artifacts \
    --exclude=harness/fuzz/target --exclude=dist -cf - . | tar -xf - -C "$TOP/SOURCES/$NAME"
tar -C "$TOP/SOURCES" -czf "$TOP/SOURCES/$NAME.tar.gz" "$NAME"
cp harness/packaging/wg-road.spec "$TOP/SPECS/wg-road.spec"
sed -i "s/^Version:.*/Version:        $VERSION/" "$TOP/SPECS/wg-road.spec"
rpmbuild --nodeps --define "_topdir $TOP" -bb "$TOP/SPECS/wg-road.spec"
mkdir -p dist
find "$TOP/RPMS" -name '*.rpm' -exec cp {} dist/ \;
ls -l dist/*.rpm
