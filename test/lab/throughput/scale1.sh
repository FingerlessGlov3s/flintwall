#!/usr/bin/env bash
# SCALE-1 (A-852): the two-hour long-lived-connection run. 80,000 held connections (20,000 a family
# that echo every 10 s, 20,000 a family that echo every 600 s, idle past a 120 s
# tcp-established-timeout), with the core's memory sampled every minute into a CSV, and heap profiles
# of the core at the start, middle and end. The core must be a test build (go build -tags
# flintwall_test) so it has --pprof-listen. Same environment as scale2b.sh, plus:
#   CSV=<file>      where the samples go (columns below)
#   MINS=120        how long
#   SETUP=1         run `run.sh setup` and `scale2b.sh setup` first
# CSV columns: elapsed_s, core_rss_kb, helper_rss_kb, conntrack, heap_inuse, heap_alloc, heap_sys,
# heap_objects, num_gc (bytes; empty if the profiler didn't answer)
set -u
: "${CLIENT:?}" "${ROUTER:?}" "${SERVER:?}" "${OUT:?}" "${CSV:?}"
SSH=${SSH:-ssh}
MINS=${MINS:-120}
HERE=$(cd "$(dirname "$0")" && pwd)
export MSYS_NO_PATHCONV=1 CORE_EXTRA="--pprof-listen 127.0.0.1:6060"
mkdir -p "$OUT"
r() { timeout 120 "$SSH" -o BatchMode=yes -o ConnectTimeout=15 "$ROUTER" "$@"; }
[ "${SETUP:-0}" = 1 ] && { bash "$HERE/run.sh" setup && bash "$HERE/scale2b.sh" setup; }

sampler() {
	local t0=$1
	echo "elapsed_s,core_rss_kb,helper_rss_kb,conntrack,heap_inuse,heap_alloc,heap_sys,heap_objects,num_gc" >"$CSV"
	local nprof=0
	while :; do
		local el=$(( $(date +%s) - t0 ))
		line=$(r 'pid=$(cat /root/tp/core.pid); hp=$(pidof flintwall-connlog | cut -d" " -f1)
			h=$(wget -q -T 20 -O - "http://127.0.0.1:6060/debug/pprof/heap?debug=1" 2>/dev/null | awk "/^# HeapInuse/ {a=\$4} /^# HeapAlloc/ {b=\$4} /^# HeapSys/ {c=\$4} /^# HeapObjects/ {d=\$4} /^# NumGC/ {e=\$4} END {print a\",\"b\",\"c\",\"d\",\"e}")
			echo "$(awk "/^VmRSS/ {print \$2}" /proc/$pid/status),$(awk "/^VmRSS/ {print \$2}" /proc/${hp:-0}/status 2>/dev/null),$(cat /proc/sys/net/netfilter/nf_conntrack_count),$h"' 2>/dev/null) || line=",,,,,,,"
		echo "$el,$line" >>"$CSV"
		# heap profiles at the start (after 3 min), middle and end
		for at in 3 $((MINS / 2)) $((MINS - 2)); do
			if [ "$el" -ge $((at * 60)) ] && [ ! -f "$OUT/heap-$at.done" ]; then
				r 'wget -q -T 30 -O - "http://127.0.0.1:6060/debug/pprof/heap?gc=1"' >"$OUT/heap-$at.pprof" 2>/dev/null
				touch "$OUT/heap-$at.done"
			fi
		done
		sleep 60
	done
}
T0=$(date +%s)
sampler $T0 &
SP=$!
echo "sampler pid $SP" | tee "$OUT/sampler.pid.txt"
bash "$HERE/scale2b.sh" longlived gen-n10+hold+ct1000000+est120 20000 "$MINS"
rc=$?
kill $SP 2>/dev/null
r 'wget -q -T 30 -O - "http://127.0.0.1:6060/debug/pprof/heap?gc=1"' >"$OUT/heap-end.pprof" 2>/dev/null
echo "done rc=$rc" >>"$OUT/scale1.done"
