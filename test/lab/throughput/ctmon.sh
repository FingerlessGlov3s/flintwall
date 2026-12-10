#!/bin/sh
# A line every <every> seconds of what the box is doing, for the full-table and soak runs (scaling
# round 2). Runs on the router, from /root/tp, against router.sh's core:
#   ctmon.sh <every> [count]       count 0 or none: until killed by the pid in ctmon.pid
# Each line: t= epoch; ct= conntrack's count and max; drop= and early-drop= the kernel's counters,
# summed over CPUs; then each daemon's pid, resident memory (kB) and open files: core, helper
# (flintwall-connlog), logd; api-ms= how long the core took to answer /rest/alarm on its socket, and
# alarms= the kinds it holds; records= and lost= the connection log's own counts; self4= and self6=
# whether the box's own new connection (a ping to the server) went out and came back. With AT=<epoch>,
# once that time has passed, how long the connection view takes, and what it says (view: lines).
D=/root/tp
R=$D/fwroot
every=${1:-2}
count=${2:-0}
proc() {
	p=$1
	if [ -n "$p" ] && [ -r "/proc/$p/status" ]; then
		printf '%s:%s:%s' "$p" "$(awk '/^VmRSS/ {print $2}' "/proc/$p/status")" "$(ls "/proc/$p/fd" 2>/dev/null | wc -l)"
	else
		printf 'gone'
	fi
}
i=0
while [ "$count" = 0 ] || [ "$i" -lt "$count" ]; do
	i=$((i + 1))
	# conntrack -S reads ctnetlink: the lab's kernel, as the image's, has no /proc/net/stat/nf_conntrack
	st=$(conntrack -S 2>/dev/null | awk '{ for (i = 1; i <= NF; i++) { split($i, kv, "="); if (kv[1] == "drop") d += kv[2]; if (kv[1] == "early_drop") e += kv[2] } }
		END { printf "drop=%d early-drop=%d", d, e }')
	t0=$(date +%s%N)
	al=$(curl -s -m 10 --unix-socket "$R/api.sock" http://x/rest/alarm)
	t1=$(date +%s%N)
	kinds=$(printf '%s' "$al" | grep -o '"kind": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/' | grep -v ntp-no-source | tr '\n' ',')
	cl=$("$D/flint" --socket "$R/api.sock" /firewall/connection-log stats 2>/dev/null | awk -F': *' '
		{ gsub(/^ +/, "", $1) } $1 == "records" { r = $2 } $1 ~ /^lost-(log-messages|events|starts)$/ { l += $2 } END { printf "records=%s lost=%d", r, l }')
	self4=$(ping -c 1 -W 1 198.51.100.2 >/dev/null 2>&1 && echo ok || echo fail)
	self6=$(ping -c 1 -W 1 2001:db8:b::2 >/dev/null 2>&1 && echo ok || echo fail)
	echo "t=$(date +%s) ct=$(cat /proc/sys/net/netfilter/nf_conntrack_count)/$(cat /proc/sys/net/netfilter/nf_conntrack_max) $st core=$(proc "$(cat $D/core.pid 2>/dev/null)") helper=$(proc "$(pidof flintwall-connlog | cut -d' ' -f1)") logd=$(proc "$(cat $D/logd.pid 2>/dev/null)") api-ms=$(( (t1 - t0) / 1000000 )) alarms=${kinds:-none} $cl self4=$self4 self6=$self6"
	if [ -n "${AT:-}" ] && [ "$(date +%s)" -ge "$AT" ]; then
		AT=
		for q in "count-only" "where dst-port=5201 count-only"; do
			t0=$(date +%s%N)
			# shellcheck disable=SC2086
			out=$(timeout 300 "$D/flint" --socket "$R/api.sock" /firewall/connection print $q 2>&1 | tail -1 | cut -c1-300)
			t1=$(date +%s%N)
			echo "view: print $q: $(( (t1 - t0) / 1000000 )) ms, said: $out; core now $(proc "$(cat $D/core.pid 2>/dev/null)") peak $(awk '/^VmHWM/ {print $2}' "/proc/$(cat $D/core.pid 2>/dev/null)/status" 2>/dev/null) kB"
		done
	fi
	sleep "$every"
done
