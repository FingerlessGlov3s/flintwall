#!/bin/sh
# What the Rust workspace's dependencies need checking for, run on a schedule or before a
# release; it needs the network for the advisory database, so the OS tests don't run it.
#
#   sh test/lab/rust-audit.sh
#
# 1. cargo audit over rust/Cargo.lock: known advisories against the pinned versions. The versions are
#    exact (=) pins, so a patched release is taken by hand: this says when to.
# 2. ring (and so a C compiler) must not be in the static musl build: A-801 chose a pure Rust TLS
#    provider so the image builder compiles no C. Cargo.lock lists ring, as rustls-webpki names it, but
#    nothing built uses it.
set -eu
command -v cargo >/dev/null 2>&1 || PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/../../rust"
rc=0
if cargo audit --version >/dev/null 2>&1; then
	cargo audit --file Cargo.lock || rc=1
else
	echo "cargo-audit is not installed: cargo install cargo-audit --locked" >&2
	rc=1
fi
# cargo tree prints nothing, and a warning on stderr, for a package that isn't in the build
if [ -n "$(cargo tree --locked --target x86_64-unknown-linux-musl -e normal -i ring 2>/dev/null)" ]; then
	echo "ring is in the musl build: the build now needs a C toolchain (A-801)" >&2
	rc=1
else
	echo "ring: not in the musl build"
fi
exit $rc
