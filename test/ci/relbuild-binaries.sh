#!/bin/sh
# Builds the programs the image carries, on a Linux machine with Go and rustup, the way
# test/os/run-all.sh's binaries stage does: the Go ones with the toolchain go.mod pins, static, and the
# Rust ones with exactly the rustc rust/Cargo.toml names, static for musl and linked by rust-lld. The
# build workflow (.github/workflows/build-image.yml) runs it, then gives the result to the builder VM.
#
#   sh test/ci/relbuild-binaries.sh <output directory>
#
# Output: the programs, and go-version, rust-version and schema-version beside them, which
# image/build/build-rootfs.sh reads. fw-release is the build machine's tool and never in the image.
set -eu
REPO=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:?the output directory}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
cd "$REPO"

export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
GOTOOLCHAIN=$(sed -n 's/^toolchain //p' go.mod)
[ -n "$GOTOOLCHAIN" ] || {
	echo "go.mod names no toolchain" >&2
	exit 1
}
export GOTOOLCHAIN
have=$(go env GOVERSION)
[ "$have" = "$GOTOOLCHAIN" ] || {
	echo "go is $have, not the pinned $GOTOOLCHAIN" >&2
	exit 1
}
echo "$have" >"$OUT/go-version"
for c in flintwalld flint flint-auth flintwall-hook flintwall-kea-hook flintwall-web fw-update fw-notify fw-addon-run fw-release; do
	go build -trimpath -ldflags "-s -w" -o "$OUT/$c" "./cmd/$c"
done
go build -trimpath -ldflags "-s -w" -o "$OUT/fw-platform" ./image/fwplatform
GOOS= GOARCH= go run ./cmd/fw-release schema-version >"$OUT/schema-version"

want=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' rust/Cargo.toml)
[ -n "$want" ] || {
	echo "rust/Cargo.toml names no rust-version" >&2
	exit 1
}
rustup toolchain install "$want" --profile minimal --target x86_64-unknown-linux-musl --no-self-update
export RUSTUP_TOOLCHAIN=$want
have=$(rustc --version | cut -d' ' -f2)
[ "$have" = "$want" ] || {
	echo "rustc is $have, not the pinned $want" >&2
	exit 1
}
echo "$have" >"$OUT/rust-version"
# rust-lld is in the toolchain, beside rustc's own libraries, and not on PATH.
PATH="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin:$PATH"
export PATH
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld CARGO_TARGET_DIR="${RUST_TARGET_DIR:-${TMPDIR:-/tmp}/relbuild-rust-target}" \
	cargo build --locked --release --target x86_64-unknown-linux-musl --manifest-path rust/Cargo.toml
for b in flintwall-connlog flintwall-logd; do
	cp "${RUST_TARGET_DIR:-${TMPDIR:-/tmp}/relbuild-rust-target}/x86_64-unknown-linux-musl/release/$b" "$OUT/$b"
done
ls -l "$OUT"
