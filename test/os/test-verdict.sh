#!/bin/sh
# Tests the run verdict against fake test logs, with no lab VM:
#   sh test/os/test-verdict.sh
# Each case makes a log directory the way stage_tests does and checks test_verdict's status. The
# cases that must fail have a clean control beside them.
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/verdict.sh"
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
bad=0

# expect <description> <0|1> <tests...>: the verdict's status for the logs in $D
expect() {
	desc=$1 want=$2
	shift 2
	out=$(test_verdict "$D" "$@")
	got=$?
	if [ "$got" = "$want" ]; then
		echo "ok: $desc"
	else
		echo "NOT OK: $desc: status $got, wanted $want"
		echo "$out" | sed 's/^/    /'
		bad=1
	fi
}
mk() { printf '%s\n' "$2" >"$D/$1.log"; }

mk good "PASS: x
RESULT: all passed"
mk failed "FAIL: x
RESULT: FAILED"
mk died "PASS: x
--- 12:00:00 doing the next thing"
mk gappy "GAP: no thing here
RESULT: all passed"
mk skipped "SKIPPED: no second VM
RESULT: SKIPPED"
: >"$D/empty.log"

expect "control: a passing test is clean" 0 good
expect "control: two passing tests are clean" 0 good good
expect "a test reporting FAILED fails the run" 1 failed
expect "a FAILED test among passing ones fails the run" 1 good failed good
expect "a test that died before RESULT fails the run" 1 died
expect "a test that died among passing ones fails the run" 1 good died
expect "a test with an empty log fails the run" 1 empty
expect "a test with no log fails the run" 1 never-ran
expect "a GAP fails the run" 1 gappy
ALLOW_GAPS=1 expect "ALLOW_GAPS=1 accepts a GAP" 0 gappy
ALLOW_GAPS=1 expect "ALLOW_GAPS=1 does not hide a death" 1 gappy died
expect "a skipped test is not a pass: it fails the run" 1 skipped
expect "a skipped test among passing ones fails the run" 1 good skipped
ALLOW_SKIPS=1 expect "ALLOW_SKIPS=1 accepts a skipped test" 0 good skipped
ALLOW_SKIPS=1 expect "ALLOW_SKIPS=1 does not hide a death" 1 skipped died

# The stage itself: run-all.sh's stage_tests, with the ssh replaced by a fake host that runs the
# test locally, must exit with the verdict's status.
mkdir -p "$D/tests"
printf 'echo "PASS: a"\necho "RESULT: all passed"\n' >"$D/tests/01-ok.sh"
printf 'echo "FAIL: a"\necho "RESULT: FAILED"\n' >"$D/tests/02-fail.sh"
printf 'echo "PASS: a"\nexit 3\n' >"$D/tests/03-dies.sh"
cat >"$D/fakessh" <<EOF
#!/bin/sh
# run-all.sh calls: ssh <options> root@host "<command>". Run the command here, with WORK as the test dir.
shift \$(( \$# - 1 ))
exec sh -c "\$(printf '%s' "\$1" | sed "s|cd /root/flintwall-m1;|cd $D;|; s|/root/flintwall-m1/|$D/|g")"
EOF
chmod +x "$D/fakessh"
stage() {
	env PVE_HOST=192.0.2.1 SSH_BIN="$D/fakessh" EVIDENCE_DIR="$D/ev$1" TESTS="$2" LOCAL_BUILD_DIR="$D/b" \
		sh "$HERE/run-all.sh" tests >"$D/stage$1.out" 2>&1
	echo $?
}
# TESTS names tests that exist in the real tests/ directory, so point HERE's tests at the fakes.
n=0
for case in "01-ok:0" "02-fail:1" "03-dies:1" "01-ok 02-fail:1" "01-ok 03-dies:1"; do
	want=${case##*:}
	names=${case%:*}
	n=$((n + 1))
	got=$(stage $n "$names")
	if [ "$got" = "$want" ]; then
		echo "ok: run-all.sh tests '$names' exits $want"
	else
		echo "NOT OK: run-all.sh tests '$names' exits $got, wanted $want"
		sed 's/^/    /' "$D/stage$n.out"
		bad=1
	fi
done
exit $bad
