#!/bin/sh
# Build static ipfence binaries for Linux amd64 and arm64 into dist/.
#
#   VERSION=0.1.0 scripts/build.sh
#
# The build is reproducible for the same source, Go version, VERSION, COMMIT
# and SOURCE_DATE_EPOCH. It contacts no server beyond Go's module download.
set -eu

cd "$(dirname "$0")/.."

VERSION=${VERSION:-0.1.0-dev}
if [ -z "${COMMIT:-}" ]; then
	COMMIT=$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
	if [ "$COMMIT" != unknown ] && [ -n "$(git status --porcelain 2>/dev/null)" ]; then
		COMMIT="$COMMIT-modified"
	fi
fi
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
	DATE=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null ||
		date -u -r "$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ)
else
	DATE=unknown
fi

PKG=ipfence/internal/product
LDFLAGS="-s -w -buildid= -X $PKG.Version=$VERSION -X $PKG.Commit=$COMMIT -X $PKG.BuildDate=$DATE"

mkdir -p dist
for arch in amd64 arm64; do
	out="dist/ipfence-linux-$arch"
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch GOFLAGS=-mod=readonly \
		go build -trimpath -buildvcs=false -ldflags "$LDFLAGS" -o "$out" ./cmd/ipfence
	echo "built $out"
done

# Dependency licenses must accompany distributed binaries.
notices=dist/THIRD_PARTY_LICENSES.txt
: >"$notices"
GOOS=linux GOFLAGS=-mod=readonly go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}|{{.Dir}}{{end}}{{end}}' ./cmd/ipfence |
	sort -u |
	while IFS='|' read -r module dir; do
		found=
		for f in "$dir"/LICENSE* "$dir"/COPYING* "$dir"/NOTICE*; do
			[ -f "$f" ] || continue
			found=yes
			printf '\n===== %s: %s =====\n\n' "$module" "$(basename "$f")" >>"$notices"
			cat "$f" >>"$notices"
		done
		[ -n "$found" ] || { echo "no license file found for $module" >&2; exit 1; }
	done
echo "wrote $notices"

if command -v sha256sum >/dev/null 2>&1; then
	(cd dist && sha256sum ipfence-linux-amd64 ipfence-linux-arm64 >SHA256SUMS)
	cat dist/SHA256SUMS
fi
