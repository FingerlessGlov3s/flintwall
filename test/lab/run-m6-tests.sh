#!/bin/sh
# Builds the binaries and the M6 lab test here, copies them to a lab VM, and runs them there as
# root: real sshd with PAM, real logins over IPv4 and IPv6 from a client namespace, the CLI,
# the shell, safe mode and the login cache (test/e2e/m6_linux_test.go).
#
#   VM=root@<address> JUMP=root@<proxmox-host> sh test/lab/run-m6-tests.sh [go test flags]
#
# The VM needs openssh-server-pam, openssh-client, openssh-keygen, linux-pam and bash. The test
# runs in its own mount and UTS namespaces, with a copy of /etc, so the VM's own logins aren't
# touched.
set -eu
: "${VM:?set VM to root@address}"
SSH=${SSH:-ssh}
SCP=${SCP:-scp}
OPTS="-o BatchMode=yes"
[ -n "${JUMP:-}" ] && OPTS="$OPTS -o ProxyJump=$JUMP"
OUT=$(mktemp -d)
trap 'rm -rf "$OUT" "$OUT.skips" "$OUT.rc"' EXIT
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
go build -tags flintwall_test -o "$OUT/flintwalld" ./cmd/flintwalld
go build -o "$OUT/flint" ./cmd/flint
go build -o "$OUT/flint-auth" ./cmd/flint-auth
# The web process, which the web lab test (TestR8Perm1Lab) runs beside the core.
go build -o "$OUT/flintwall-web" ./cmd/flintwall-web
# flintwall-connlog, the connection log's helper (A-765, A-802), which TestM6Topology's firewall box runs
# from FLINTWALL_BIN: built from rust/ as test/lab/run-net-tests.sh does, static for musl.
command -v cargo >/dev/null 2>&1 || PATH="$HOME/.cargo/bin:$PATH"
(cd rust && cargo build --locked --release --target x86_64-unknown-linux-musl -p flintwall-connlog)
cp rust/target/x86_64-unknown-linux-musl/release/flintwall-connlog "$OUT/"
go test -c -o "$OUT/e2etest" ./test/e2e
# shellcheck disable=SC2086
$SSH $OPTS "$VM" 'mkdir -p /root/fw6 && rm -f /root/fw6/*'
# shellcheck disable=SC2086
$SCP $OPTS "$OUT"/* "$VM:/root/fw6/"
# shellcheck disable=SC2086
{ rc=0; $SSH $OPTS "$VM" "cd /root/fw6 && chmod +x /root/fw6/* && ${E2E_ENV:-} FLINTWALL_NETTEST=1${ALLOW_SKIPS:+ FLINTWALL_ALLOW_SKIPS=1} FLINTWALL_BIN=/root/fw6 ./e2etest -test.timeout=30m -test.v $*" || rc=$?; echo $rc >"$OUT.rc"; } | tee "$OUT.skips"
rc=$(cat "$OUT.rc")
# A skip that is not delegated is a prerequisite the VM lacks.
sh "$(dirname "$0")/skipcheck.sh" "$OUT.skips" || rc=1
exit "$rc"
