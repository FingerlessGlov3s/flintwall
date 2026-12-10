#!/bin/sh
# Tests the lab runners' verdicts (run-net-tests.sh, run-m6-tests.sh, run-net-shards.sh) with a fake
# go, cargo, ssh and scp on PATH and no lab VM: a failing remote run must still be followed by the
# skip report, and either a failed test or an unexpected skip must fail the run.
#   sh test/lab/test-runners.sh
HERE=$(cd "$(dirname "$0")" && pwd)
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
bad=0
F=$D/tree
B=$D/bin
mkdir -p "$B" "$F/addons/ddns" "$F/addons/port-mapping" "$F/test/addon/boundicmp" "$F/internal/bird/conf/testdata" \
	"$F/test/net/testdata/bird-probes" "$F/internal/recon/disk/testdata" "$F/test/net" \
	"$F/rust/target/x86_64-unknown-linux-musl/release"
for f in addons/ddns/manifest.json addons/port-mapping/manifest.json test/addon/boundicmp/manifest.json \
	internal/bird/conf/testdata/a.conf test/net/testdata/bird-probes/a.conf internal/recon/disk/testdata/qemu-nvme.json \
	rust/target/x86_64-unknown-linux-musl/release/flintwall-connlog rust/target/x86_64-unknown-linux-musl/release/flintwall-logd; do
	echo x >"$F/$f"
done
echo 'func TestA(t *testing.T) {' >"$F/test/net/a_test.go"
# go build/test -c -o <file> makes the file.
cat >"$B/go" <<'X'
#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = -o ] && { echo x >"$2"; break; }; shift; done
exit 0
X
printf '#!/bin/sh\nexit 0\n' >"$B/cargo"
# The remote test run prints $FAKE_LOG and exits $FAKE_RC; every other remote command works.
cat >"$B/ssh" <<'X'
#!/bin/sh
for last; do :; done
case "$last" in
*./nettest*|*./e2etest*) cat "$FAKE_LOG"; exit "$FAKE_RC" ;;
esac
exit 0
X
printf '#!/bin/sh\nexit 0\n' >"$B/scp"
chmod +x "$B"/*

cat >"$D/clean.log" <<'X'
=== RUN   TestA
--- PASS: TestA (0.10s)
PASS
X
cat >"$D/failed.log" <<'X'
=== RUN   TestA
    a_test.go:5: wrong
--- FAIL: TestA (0.10s)
FAIL
X
cat >"$D/skip.log" <<'X'
=== RUN   TestA
    a_test.go:5: keepalived isn't installed
--- SKIP: TestA (0.00s)
PASS
X

# run <script> <log> <rc> [env]: output in $D/out, status in $got
run() {
	script=$1 FAKE_LOG=$D/$2 FAKE_RC=$3
	export FAKE_LOG FAKE_RC
	case "$script" in
	run-net-shards.sh) vars="VMS=root@192.0.2.1 LOGS=$D/logs" ;;
	*) vars="VM=root@192.0.2.1" ;;
	esac
	rm -rf "$D/logs"
	# shellcheck disable=SC2086
	(cd "$F" && env PATH="$B:$PATH" SSH="$B/ssh" SCP="$B/scp" $vars $4 sh "$HERE/$script") >"$D/out" 2>&1
	got=$?
}
expect() { # description, script, log, rc, wanted zero|nonzero, [env]
	run "$2" "$3" "$4" "$6"
	if { [ "$5" = zero ] && [ "$got" = 0 ]; } || { [ "$5" = nonzero ] && [ "$got" != 0 ]; }; then
		echo "ok: $1"
	else
		echo "NOT OK: $1: status $got, wanted $5"
		sed 's/^/    /' "$D/out"
		bad=1
	fi
}
reported() { # description: the skip report was printed by the last run
	grep -q '^skips: ' "$D/out" || { echo "NOT OK: $1: no skip report"; sed 's/^/    /' "$D/out"; bad=1; return; }
	echo "ok: $1"
}

for s in run-net-tests.sh run-m6-tests.sh run-net-shards.sh; do
	expect "$s control: tests pass, clean log" $s clean.log 0 zero
	expect "$s: tests fail" $s failed.log 1 nonzero
	reported "$s: a failing run still reports skips"
	expect "$s: tests fail with a clean log" $s clean.log 1 nonzero
	reported "$s: a failing run with a clean log still reports skips"
	expect "$s: unexpected skip fails a passing run" $s skip.log 0 nonzero
	grep -q 'UNEXPECTED' "$D/out" || { echo "NOT OK: $s: skip not listed"; bad=1; }
	expect "$s: failing tests and an unexpected skip" $s skip.log 1 nonzero
	reported "$s: skip report after a failure with a skip"
	expect "$s control: ALLOW_SKIPS=1 accepts the skip" $s skip.log 0 zero ALLOW_SKIPS=1
	expect "$s: ALLOW_SKIPS=1 does not hide a failure" $s skip.log 1 nonzero ALLOW_SKIPS=1
done
exit $bad
