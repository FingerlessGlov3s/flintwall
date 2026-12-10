#!/bin/sh
# Builds one of this repository's addons for the box and packs it as <name>.fwa: a static binary,
# CGO_ENABLED=0 and -trimpath, under bin/x86_64/, beside its manifest.json. Signed with KEY, the
# publisher's addon key, which is never in the repo (make one with `go run ./cmd/fw-addon keygen -o
# <name>`); with UNSIGNED=1, packed unsigned, for a box with allow-unsigned. Run from the top of the
# repo: sh addons/pack.sh ddns|port-mapping|vpn-manager
set -eu
name=${1:?which addon: ddns, port-mapping or vpn-manager}
[ -f "addons/$name/manifest.json" ] || { echo "no addons/$name/manifest.json" >&2; exit 1; }
OUT=${OUT:-$name.fwa}
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir -p "$d/bin/x86_64"
cp "addons/$name/manifest.json" "$d/"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags=-buildid= -o "$d/bin/x86_64/$name" "./addons/$name"
if [ "${UNSIGNED:-}" = 1 ]; then
	go run ./cmd/fw-addon pack -unsigned -o "$OUT" "$d"
else
	KEY=${KEY:?KEY is the publisher key file, or UNSIGNED=1}
	go run ./cmd/fw-addon pack -key "$KEY" -o "$OUT" "$d"
	# The project's key signs flintwall's addons; another publisher's key is checked as theirs.
	go run ./cmd/fw-addon verify -pub "${KEY%.key}.pub" ${PUBLISHER:+-publisher "$PUBLISHER"} "$OUT"
fi
go run ./cmd/fw-addon inspect "$OUT"
