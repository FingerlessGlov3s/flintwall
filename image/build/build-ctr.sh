#!/bin/sh
# Builds flintwall-ctr on the development PC for build-container-component.sh (A-2835), with exactly
# the toolchain go.mod names (A-162): the builders have no Go, and a toolchain a builder fetched would
# be a second, unrecorded way to build. The source is HEAD's, from git archive, as run-all.sh stages it.
#
#   OUT=<dir> sh build-ctr.sh        writes $OUT/flintwall-ctr and prints its sha256 and Go version
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$HERE/../..
: "${OUT:?set OUT to the directory the binary goes in}"
SRC=$(mktemp -d)
trap 'rm -rf "$SRC"' EXIT
git -C "$REPO" archive HEAD | tar -C "$SRC" -xf -
GOTOOLCHAIN=$(sed -n 's/^toolchain //p' "$SRC/go.mod")
[ -n "$GOTOOLCHAIN" ] || {
	echo "build-ctr: go.mod names no toolchain" >&2
	exit 1
}
export GOTOOLCHAIN GOOS=linux GOARCH=amd64 CGO_ENABLED=0
have=$(cd "$SRC" && go env GOVERSION)
[ "$have" = "$GOTOOLCHAIN" ] || {
	echo "build-ctr: go is $have, not the pinned $GOTOOLCHAIN" >&2
	exit 1
}
mkdir -p "$OUT"
(cd "$SRC" && go build -trimpath -ldflags "-s -w" -o "$OUT/flintwall-ctr" ./cmd/flintwall-ctr)
echo "$have $(sha256sum "$OUT/flintwall-ctr" | cut -d' ' -f1) $OUT/flintwall-ctr"
