#!/bin/sh
# Lists and counts the skipped tests in go test -v logs, and fails on the unexpected ones.
#
#   sh test/lab/skipcheck.sh <log>...        status 1 if any skip is unexpected
#   ALLOW_SKIPS=1 ...                         lists them but accepts them
#
# Expected skips are the ones that are never a test of the product: a helper that the tests re-run
# in another process, a measurement that is asked for by a variable, and the outer half of a test that
# ran in its own namespace and passed there, and the peer tests' own absence: a run with no FW_PEER_NIC
# has no independent PPPoE/L2TP server to test against. Only that one reason is expected; the peer's
# other skips (no PD, no target, unset variables) say a piece of the setup is missing, and stay
# unexpected. The physical box's tests (test/lab/baremetal) are absent the same way, without FW_BM_NIC (A-2540). Any other skip is a prerequisite that was missing, so
# the run tested less than it says, and is not a clean pass. A skip with no reason line is unexpected.
# The reason is read from go test -v's real layout: log lines come before the "--- SKIP" line.
EXPECTED='^(a helper, |a measurement: |takes a while, and is asked for|set FIXTURES_OUT |DELEGATED: |no independent PPPoE/L2TP server here: FW_PEER_NIC names no NIC on its segment|no physical box here: FW_BM_NIC names no NIC on the far end.s segment)'
awk -v expected="$EXPECTED" '
	# go test -v prints "=== RUN Name", then the test'"'"'s log lines (indented), then "--- SKIP: Name".
	# The reason is the last log line under the run of that name. A skipped subtest is indented.
	/^=== (RUN|CONT|PAUSE|NAME) / { cur = $3; if ($2 == "RUN") reason[cur] = ""; next }
	/^ *--- SKIP: / {
		name = $3; r = reason[name]
		kind = (r != "" && r ~ expected) ? "expected" : "UNEXPECTED"
		if (r == "") r = "(no reason logged)"
		printf "SKIP %s: %s: %s\n", kind, name, r
		if (kind == "expected") exp_n++; else bad_n++
		next
	}
	/^ +[^ -]/ && cur != "" { r = $0; sub(/^ +[^ ]+: /, "", r); reason[cur] = r }
	END { printf "skips: %d expected, %d unexpected\n", exp_n, bad_n; exit bad_n > 0 }
' "$@"
rc=$?
if [ "$rc" -ne 0 ] && [ "${ALLOW_SKIPS:-0}" = 1 ]; then
	echo "unexpected skips allowed (ALLOW_SKIPS=1)"
	rc=0
fi
exit $rc
