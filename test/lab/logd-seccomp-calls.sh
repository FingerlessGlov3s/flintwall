#!/bin/sh
# What flintwall-logd's worker calls outside its system call filter (A-3044): builds logd with the
# seccomp-log feature, where a call outside rust/logd/src/confine.rs's list is logged by the kernel
# (audit type 1326) instead of ending the process, runs internal/logd's tests with it on a lab VM as
# root, and prints each call number the kernel logged for it, with a count. Nothing printed under the
# heading, after the control line, is the list holding: every call the tests made is on it. The script fails
# when its positive control is not seen, or when no test reports ok. Run it when the worker changes what it does.
#
#   VM=root@<address> SSH=... SCP=... sh test/lab/logd-seccomp-calls.sh [go test -run pattern]
#
# The tests named "Measure" are left out unless given: they take minutes and call nothing the others
# don't. So are TestWorker*, which need the filter to end the worker, as this build's doesn't. DIR is where it all goes on the VM, /root/fw-logd-calls unless set. DROP=<n,n,...> leaves
# those call numbers off the list for the run, to see whether the tests make them at all: each one
# printed is made, and one not printed is not (by these tests).
set -eu
: "${VM:?set VM to root@address}"
SSH=${SSH:-ssh}
DIR=${DIR:-/root/fw-logd-calls}
RUNPAT=${1:-'^Test[^MW]'}
DROP=${DROP:-}
OPTS="-o BatchMode=yes"
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
command -v cargo >/dev/null 2>&1 || PATH="$HOME/.cargo/bin:$PATH"
(cd rust && cargo build --locked --release --target x86_64-unknown-linux-musl -p flintwall-logd --features seccomp-log)
cp rust/target/x86_64-unknown-linux-musl/release/flintwall-logd "$OUT/"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -o "$OUT/logdtest" ./internal/logd
mkdir -p "$OUT/rust/logd/testdata" "$OUT/internal/logd" && cp -r rust/logd/testdata/protocol "$OUT/rust/logd/testdata/"
# shellcheck disable=SC2086
$SSH $OPTS "$VM" "rm -rf $DIR && mkdir -p $DIR"
# shellcheck disable=SC2086
(cd "$OUT" && tar -cf - .) | $SSH $OPTS "$VM" "tar -C $DIR -xf -"
# The kernel's log from a marker on, so only this run's lines are read, copied as it comes, since a
# busy run overruns the ring dmesg reads. The kernel limits how fast it prints audit records and
# drops the rest, so the limit is lifted for the run (kernel.printk_ratelimit 0) and put back after:
# a call made is not missed.
# shellcheck disable=SC2086
$SSH $OPTS "$VM" "DIR='$DIR' DROP='$DROP' RUNPAT='$RUNPAT' sh -s" <<'EOF'
set -e
cd "$DIR"
chmod +x flintwall-logd logdtest
m="logd-seccomp-calls-$$-$(date +%s)"
(while :; do cat /dev/kmsg 2>/dev/null; done) > "$DIR/kmsg.out" &
copier=$!
rl=$(sysctl -n kernel.printk_ratelimit)
sysctl -qw kernel.printk_ratelimit=0
# the copier's loop, then the cat it is running, by pid
trap 'sysctl -qw kernel.printk_ratelimit=$rl; kids=$(cat /proc/$copier/task/*/children 2>/dev/null); kill $copier; kill $kids 2>/dev/null' EXIT
sleep 1
echo "<6>$m" > /dev/kmsg
cd internal/logd
# One run: the tests' own result lines go to $DIR/tests.out, and each call number the kernel logged
# for this binary, with its count, to $DIR/calls.out, from a marker made just before.
run_once() {
	mk="$m-$1"
	echo "<6>$mk" > /dev/kmsg
	LOGD_SECCOMP_DROP="$2" LOGD_BINARY="$DIR/flintwall-logd" "$DIR/logdtest" -test.count=1 -test.run "$3" > "$DIR/tests.full" 2>&1 || true
	grep -E '^(--- FAIL|FAIL|ok|PASS)' "$DIR/tests.full" > "$DIR/tests.out" || true
	sleep 1
	sed -n "/$mk/,\$p" "$DIR/kmsg.out" | grep 'type=1326' | grep "exe=\"$DIR/flintwall-logd\"" | sed -n 's/.* syscall=\([0-9]*\).*/\1/p' | sort -n | uniq -c > "$DIR/calls.out"
}
# The positive control: with write (1) left off the list, one test that starts the worker
# must be logged as calling it. If it is not, nothing printed below means nothing: the tests did not
# start the worker, the kernel's records did not reach its log (an audit daemon takes them, or audit
# is off), or the binary's path is not the one in the records.
run_once control 1 '^TestP6StatusUptimeAndMemoryLimit$'
if ! grep -q '^ok\|^PASS' "$DIR/tests.out"; then
	echo "CONTROL FAILED: the control test did not run or did not pass"; cat "$DIR/tests.full" | tail -20; exit 1
fi
if ! grep -qE '^ *[0-9]+ 1$' "$DIR/calls.out"; then
	echo "CONTROL FAILED: write (1) was left off the list and no record of it reached the kernel log; an empty result would not mean the list holds"; exit 1
fi
echo "== control: write left off the list was logged ($(grep -E '^ *[0-9]+ 1$' "$DIR/calls.out" | tr -s ' '))"
run_once real "$DROP" "$RUNPAT"
cat "$DIR/tests.out"
if ! grep -q '^ok\|^PASS' "$DIR/tests.out"; then
	echo "NO TEST REPORTED ok: an empty list of calls would mean nothing"; exit 1
fi
echo '== calls outside the list (number, times logged)'
cat "$DIR/calls.out"
echo "== kernel lines saying records were dropped: $(sed -n "/$m-real/,\$p" "$DIR/kmsg.out" | grep -c 'callbacks suppressed\|limit exceeded' || true)"
EOF
