#!/bin/sh
# flintwall-logd's Linux tests (A-801): builds the Rust binary and its own tests (cargo, for musl),
# and internal/logd's Go tests, which drive that binary with the core's client, then runs both on a
# lab VM as root: NFLOG in a network namespace of each test's own, /dev/kmsg, the privilege split,
# TLS against Go's crypto/tls, outages and crashes. Nothing outside the VM is touched.
#
#   VM=root@<address> JUMP=root@<proxmox-host> sh test/lab/run-logd-tests.sh [go test flags]
#
# The VM needs nftables and iproute2. DIR is where it all goes on the VM, /root/fw-logd unless set.
set -eu
: "${VM:?set VM to root@address}"
SSH=${SSH:-ssh}
SCP=${SCP:-scp}
DIR=${DIR:-/root/fw-logd}
OPTS="-o BatchMode=yes"
[ -n "${JUMP:-}" ] && OPTS="$OPTS -o ProxyJump=$JUMP"
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
command -v cargo >/dev/null 2>&1 || PATH="$HOME/.cargo/bin:$PATH"
(cd rust && cargo build --locked --release --target x86_64-unknown-linux-musl -p flintwall-logd)
cp rust/target/x86_64-unknown-linux-musl/release/flintwall-logd "$OUT/"
# cargo's test binaries, by the names it prints
(cd rust && cargo test --locked --target x86_64-unknown-linux-musl -p flintwall-logd --no-run 2>&1) | grep -v 'src.main.rs' |
	sed -n 's/.*(\(target[^)]*\)).*/\1/p' | tr '\134' '/' | while read -r b; do cp "rust/$b" "$OUT/cargo-$(basename "$b" | sed 's/-[0-9a-f]*$//')"; done
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o "$OUT/logdtest" ./internal/logd
mkdir -p "$OUT/testdata" && cp -r rust/logd/testdata/protocol "$OUT/testdata/"
mkdir -p "$OUT/rust/logd/testdata" && cp -r rust/logd/testdata/protocol "$OUT/rust/logd/testdata/"
# shellcheck disable=SC2086
$SSH $OPTS "$VM" "rm -rf $DIR && mkdir -p $DIR/internal/logd"
# shellcheck disable=SC2086
(cd "$OUT" && tar -cf - .) | $SSH $OPTS "$VM" "tar -C $DIR -xf -"
args=""
for a in "$@"; do args="$args '$(printf %s "$a" | sed "s/'/'\\''/g")'"; done
# The Go tests run from internal/logd, where they find rust/logd/testdata two levels up.
# shellcheck disable=SC2086
$SSH $OPTS "$VM" "set -e; cd $DIR; chmod +x flintwall-logd logdtest cargo-*; for b in cargo-*; do echo \"== \$b\"; ./\$b; done; cd internal/logd; echo '== internal/logd'; LOGD_BINARY=$DIR/flintwall-logd $DIR/logdtest -test.v -test.count=1 $args"
