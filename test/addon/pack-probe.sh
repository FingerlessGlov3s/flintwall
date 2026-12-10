#!/bin/sh
# Builds a test addon for the box and packs it, signed with the lab's addon key, which is never in the
# repo: make one with `go run ./cmd/fw-addon keygen -o <name>` and trust its .pub on the box as
# /system/addon/settings trusted-keys=lab:<key line>. Run from the top of the repo. NAME is the
# addon under test/addon: probe (the sandbox from inside) unless set, or boundicmp (bound ping
# sockets against the box's routing).
set -eu
KEY=${KEY:?KEY is the lab addon key file}
NAME=${NAME:-probe}
OUT=${OUT:-$NAME.fwa}
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir -p "$d/bin/x86_64"
cp "test/addon/$NAME/manifest.json" "$d/"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags=-buildid= -o "$d/bin/x86_64/$NAME" "./test/addon/$NAME"
go run ./cmd/fw-addon pack -key "$KEY" -o "$OUT" "$d"
go run ./cmd/fw-addon verify -pub "${KEY%.key}.pub" -publisher lab "$OUT"
