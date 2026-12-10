#!/usr/bin/env bash
# Does a log search slow forwarding, or a small reply's time to first byte (A-834)? Run from the dev
# machine like run.sh, after `run.sh setup` and with the router configured (`run.sh configure rules`,
# with logd), on a 2-core router VM, with the same environment, plus:
#   LOGD_IDLE=<flintwall-logd built from the branch>  LOGD_NORMAL=<the same, built without SCHED_IDLE>
#   LOGDTEST=<internal/logd's tests: GOOS=linux go test -c -o logdtest ./internal/logd>
#   CLIENT=root@<client> ROUTER=root@<router> SERVER=root@<server> OUT=<dir outside the repo> \
#   LOGD_IDLE=... LOGD_NORMAL=... LOGDTEST=... bash logsearch.sh [run|clean]
# LOGD_NORMAL is made by putting `return (Err("normal".into()), Err("normal".into()));` first in
# rust/logd/src/search.rs's prio::lower and building as run-logd-tests.sh does; it is never committed.
#
# For each family, three windows of WINDOW seconds (60) each, in this order: no search; whole-history
# searches back to back by a logd built with SCHED_IDLE; the same by one without. In each: iperf3
# through the router at RATE, a rate for each stream with its unit (such as 560M; a bare number is bits
# a second), set near the router's limit from run.sh's case results (0 is
# unlimited) with STREAMS streams, and ttfb.py's probe, a new connection every 10 ms to a 64-byte
# reply, from the client to the server through the router. The searches run in a logd of their own on
# the router (TestMeasureSearchLoad), over 5 files of 50 MiB of firewall lines it writes under
# /tmp/logd-test-*, which it removes as it ends; `clean` removes anything a killed run left.
# What it says, per window: iperf3's Mb/s and retransmits, the probe's p50/p99/max and slow counts,
# and the searches' count and times. A measurement, not pass or fail; the comparison is the result.
set -u
: "${CLIENT:?}" "${ROUTER:?}" "${SERVER:?}" "${OUT:?a directory outside the repo}"
SSH=${SSH:-ssh}
WINDOW=${WINDOW:-60} RATE=${RATE:-0} STREAMS=${STREAMS:-8} PORT=${PORT:-5401}
SRV4=198.51.100.2 SRV6=2001:db8:b::2
export MSYS_NO_PATHCONV=1
mkdir -p "$OUT"
x() { local h=$1; shift; timeout "${XT:-900}" "$SSH" -o BatchMode=yes -o ConnectTimeout=15 "$h" "$@"; }
c() { x "$CLIENT" "$@"; }
r() { x "$ROUTER" "$@"; }
s() { x "$SERVER" "$@"; }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT/logsearch.log"; }
HERE=$(cd "$(dirname "$0")" && pwd)

clean() {
	# By pid file only, each checked to be what it says
	r 'cd /root/tp/ls 2>/dev/null && for f in *.pid; do [ -f "$f" ] && p=$(cat "$f") && grep -q logdtest /proc/$p/cmdline 2>/dev/null && kill "$p"; rm -f "$f"; done; sleep 2; rm -rf /tmp/logd-test-*; echo router clean'
	s 'cd /root/tp && [ -f ttfb.pid ] && p=$(cat ttfb.pid) && grep -q ttfb /proc/$p/cmdline 2>/dev/null && kill "$p"; rm -f ttfb.pid; echo server clean'
}

# window <fam> <target> <name> <logd or empty>: one window's probes, with searches by <logd> if given
window() {
	local fam=$1 t=$2 name=$3 bin=$4 pfx
	pfx=$OUT/ls-$name-v$fam
	if [ -n "$bin" ]; then
		r "cd /root/tp/ls && (LOGD_MEASURE=1 LOGD_SEARCH_SECS=$((WINDOW + 10)) LOGD_BINARY=/root/tp/ls/$bin setsid ./logdtest -test.v -test.count=1 -test.timeout=30m -test.run TestMeasureSearchLoad >search-$name-v$fam.log 2>&1 </dev/null & echo \$! >search.pid)"
		# The files are written first: the probes start once the searches have
		r "for i in \$(seq 1 300); do grep -q 'searching from' /root/tp/ls/search-$name-v$fam.log && break; sleep 1; done; grep 'searching from' /root/tp/ls/search-$name-v$fam.log"
	fi
	c "iperf3 -c $t -P $STREAMS -t $WINDOW -b $RATE -f m" >"$pfx.iperf" 2>&1 &
	c "python3 /root/tp/ttfb.py probe $t $PORT $WINDOW" >"$pfx.ttfb" 2>&1
	wait
	if [ -n "$bin" ]; then
		r "for i in \$(seq 1 120); do [ -f /root/tp/ls/search.pid ] && kill -0 \$(cat /root/tp/ls/search.pid) 2>/dev/null || break; sleep 1; done; rm -f /root/tp/ls/search.pid; cat /root/tp/ls/search-$name-v$fam.log" >"$pfx.search"
	fi
	log "IPv$fam $name: iperf3 $(awk '/SUM/ && /receiver/ {print $6" Mb/s"}' "$pfx.iperf") retr $(awk '/SUM/ && /sender/ {print $8}' "$pfx.iperf"); ttfb $(cat "$pfx.ttfb"); searches $(grep -c 'RESULT search [0-9]' "$pfx.search" 2>/dev/null || echo 0), $(grep 'searching until' "$pfx.search" 2>/dev/null | sed 's/.*RESULT //')"
}

run() {
	: "${LOGD_IDLE:?}" "${LOGD_NORMAL:?}" "${LOGDTEST:?}"
	r 'mkdir -p /root/tp/ls'
	for f in "$LOGD_IDLE:logd-idle" "$LOGD_NORMAL:logd-normal" "$LOGDTEST:logdtest"; do
		x "$ROUTER" "cat >/root/tp/ls/${f##*:} && chmod +x /root/tp/ls/${f##*:}" <"${f%:*}"
	done
	for h in "$CLIENT" "$SERVER"; do x "$h" 'cat >/root/tp/ttfb.py' <"$HERE/ttfb.py"; done
	s "cd /root/tp && (setsid python3 ttfb.py serve $PORT >ttfb.log 2>&1 </dev/null & echo \$! >ttfb.pid)"
	r 'nproc; grep -c processor /proc/cpuinfo' | tee -a "$OUT/logsearch.log"
	for fam in 4 6; do
		t=$SRV4
		[ "$fam" = 6 ] && t=$SRV6
		window "$fam" "$t" none ""
		window "$fam" "$t" idle logd-idle
		window "$fam" "$t" normal logd-normal
	done
	clean
	r 'rm -rf /root/tp/ls'
}

for cmd in "${@:-run}"; do "$cmd"; done
