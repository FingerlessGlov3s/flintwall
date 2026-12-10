#!/bin/sh
# Tests skipcheck.sh against logs in the layout go test -v really prints: a skip's reason line comes
# BEFORE its "--- SKIP" line, after "=== RUN". Run: sh test/lab/test-skipcheck.sh
HERE=$(cd "$(dirname "$0")" && pwd)
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
bad=0
expect() { # description, wanted status, log, [env]
	env $4 sh "$HERE/skipcheck.sh" "$D/$3" >"$D/out" 2>&1
	got=$?
	if [ "$got" = "$2" ]; then echo "ok: $1"; else echo "NOT OK: $1: status $got, wanted $2"; sed 's/^/    /' "$D/out"; bad=1; fi
}
has() { grep -q "$2" "$D/out" || { echo "NOT OK: $1"; sed 's/^/    /' "$D/out"; bad=1; }; }
cat >"$D/clean.log" <<'X'
=== RUN   TestA
--- PASS: TestA (0.10s)
=== RUN   TestHelper
    fw_helpers_linux_test.go:122: a helper, run by the firewall tests
--- SKIP: TestHelper (0.00s)
=== RUN   TestM6
    e2e_linux_test.go:59: DELEGATED: passed in the inner run, in its own namespace
--- SKIP: TestM6 (1.00s)
PASS
X
cat >"$D/missing.log" <<'X'
=== RUN   TestHelper
    fw_helpers_linux_test.go:122: a helper, run by the firewall tests
--- SKIP: TestHelper (0.00s)
=== RUN   TestHA
    ha_linux_test.go:32: keepalived isn't installed
--- SKIP: TestHA (0.00s)
=== RUN   TestB
    x_test.go:5: hi
--- PASS: TestB (0.00s)
X
cat >"$D/noreason.log" <<'X'
=== RUN   TestHA
--- SKIP: TestHA (0.00s)
=== RUN   TestB
    x_test.go:5: hi
--- PASS: TestB (0.00s)
X
cat >"$D/sub.log" <<'X'
=== RUN   TestSub
=== RUN   TestSub/inner
    x_test.go:8: sub reason
--- PASS: TestSub (0.00s)
    --- SKIP: TestSub/inner (0.00s)
X
cat >"$D/none.log" <<'X'
=== RUN   TestB
    x_test.go:5: hi
--- PASS: TestB (0.00s)
X
cat >"$D/peer-none.log" <<'X'
=== RUN   TestMultiWANPeerL2TP
    wan_peer_linux_test.go:59: no independent PPPoE/L2TP server here: FW_PEER_NIC names no NIC on its segment (test/net/README.md, The peer)
--- SKIP: TestMultiWANPeerL2TP (0.00s)
X
cat >"$D/peer-other.log" <<'X'
=== RUN   TestPeerTraffic
    wan_peer_linux_test.go:692: FW_PEER_TARGET4 unset: no address behind the peer to reach through the session
--- SKIP: TestPeerTraffic (0.00s)
X
expect "control: only expected skips are clean" 0 clean.log
expect "the peer being absent is expected" 0 peer-none.log
expect "another peer skip is not" 1 peer-other.log
has "the other peer skip is listed" "FW_PEER_TARGET4 unset"
expect "control: no skips are clean" 0 none.log
expect "a missing prerequisite skip fails" 1 missing.log
has "the reason is listed" "keepalived isn't installed"
expect "a skip with no reason fails" 1 noreason.log
has "no reason is said" "no reason logged"
expect "a skipped subtest of a passing test fails, with its reason" 1 sub.log
has "the subtest reason is listed" "sub reason"
expect "ALLOW_SKIPS=1 accepts a missing prerequisite" 0 missing.log ALLOW_SKIPS=1
if [ -f "$HERE/fixture-real.log" ]; then
	cp "$HERE/fixture-real.log" "$D/real.log"
	expect "a log copied from a real go test -v run fails on its prerequisite skip" 1 real.log
	has "real log: the reason is read" "keepalived not installed"
	if grep -q 'no reason logged' "$D/out"; then :; fi
fi
exit $bad
