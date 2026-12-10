#!/bin/sh
# The verdict on a run of OS tests, sourced by run-all.sh and by test-verdict.sh.
#
# A run is clean only when every test that was asked for left a log that ends in a RESULT line
# saying "all passed". A test with RESULT: FAILED, with no RESULT line at all (it died, its ssh
# dropped, a helper exited), or with no log, fails the run. So does a GAP line, which is neither
# a pass nor a failure and must not hide a test that tested nothing, unless ALLOW_GAPS=1 says the
# gaps are the known ones written down in the README.
#
#   test_verdict <log directory> <test name>...
#
# prints a summary, and returns 0 for a clean run and 1 otherwise.
test_verdict() {
	vdir=$1
	shift
	v_pass=0
	v_failed=""
	v_missing=""
	v_gaps=0
	v_skipped=""
	for vt in "$@"; do
		vlog=$vdir/$vt.log
		if [ ! -s "$vlog" ]; then
			v_missing="$v_missing $vt(no log)"
			continue
		fi
		vg=$(grep -c '^GAP:' "$vlog" || true)
		v_gaps=$((v_gaps + vg))
		if grep -q '^RESULT: FAILED' "$vlog"; then
			v_failed="$v_failed $vt"
		elif grep -q '^RESULT: SKIPPED' "$vlog"; then
			v_skipped="$v_skipped $vt"
		elif grep -q '^RESULT: all passed' "$vlog"; then
			v_pass=$((v_pass + 1))
		else
			v_missing="$v_missing $vt(no RESULT line)"
		fi
	done
	vstatus=0
	echo "=== verdict: $v_pass passed, $# asked for, $v_gaps GAP lines"
	if [ -n "$v_failed" ]; then
		echo "FAILED:$v_failed"
		vstatus=1
	fi
	if [ -n "$v_missing" ]; then
		echo "DID NOT FINISH (no RESULT: all passed):$v_missing"
		vstatus=1
	fi
	if [ -n "$v_skipped" ]; then
		if [ "${ALLOW_SKIPS:-0}" = 1 ]; then
			echo "skipped, allowed (ALLOW_SKIPS=1):$v_skipped"
		else
			echo "SKIPPED, which is not a pass (ALLOW_SKIPS=1 accepts it):$v_skipped"
			vstatus=1
		fi
	fi
	if [ "$v_gaps" -gt 0 ]; then
		if [ "${ALLOW_GAPS:-0}" = 1 ]; then
			echo "$v_gaps GAP lines allowed (ALLOW_GAPS=1)"
		else
			echo "$v_gaps GAP lines: tests that did not test. ALLOW_GAPS=1 accepts the known ones"
			vstatus=1
		fi
	fi
	[ "$vstatus" -ne 0 ] || echo "all tests passed"
	return $vstatus
}
