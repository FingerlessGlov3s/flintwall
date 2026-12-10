#!/bin/sh
# What the router did while traffic ran, read from /proc, so nothing depends on another tool's
# output format. Runs on the router.
#   sample.sh <delay> <seconds> [port] [family]
# Waits <delay> seconds for the flows to ramp up, then measures for <seconds>, and prints one line:
#   busy=  all CPUs, as a share of every CPU's time
#   softirq=  of that, packet processing in softirq
#   max1=  the busiest single CPU, which is what saturates first
#   in-kpps= out-kpps=  packets received on IN and sent on OUT (a GSO packet counts once)
#   core=  flintwalld's own CPU, as a share of one CPU (the connection log's reader is in it)
#   helper=  the Rust connection log's helper's (A-765), when the core runs one; logd= flintwall-logd's
# then, still during the traffic, what conntrack holds for the test's flows to <port>:
#   ct=  entries, offload=  of those with [OFFLOAD], nat=  of those whose reply goes to an
#   address other than the original source, which is source NAT.
set -u
IN=${IN:-eth1}
OUT=${OUT:-eth2}
PORT=${3:-5201}
FAM=${4:-4}
D=/root/tp

snap() {
	# per-CPU: total jiffies, not ours (idle, iowait, and steal, the host's), softirq
	awk '/^cpu[0-9]/ {t=0; for (i=2; i<=NF; i++) t+=$i; print $1, t, $5+$6+$9, $8}' /proc/stat
	echo "in $(cat "/sys/class/net/$IN/statistics/rx_packets")"
	echo "out $(cat "/sys/class/net/$OUT/statistics/tx_packets")"
	pid=$(cat "$D/core.pid" 2>/dev/null)
	if [ -n "$pid" ] && [ -r "/proc/$pid/stat" ]; then
		# utime and stime are fields 14 and 15, after the command name in brackets
		sed 's/^.*) //' "/proc/$pid/stat" | awk '{print "core", $12+$13}'
	else
		echo "core 0"
	fi
	# The Rust connection log's helper (A-765), when the core runs one
	pid=$(pidof flintwall-connlog 2>/dev/null | cut -d' ' -f1)
	if [ -n "$pid" ] && [ -r "/proc/$pid/stat" ]; then
		sed 's/^.*) //' "/proc/$pid/stat" | awk '{print "helper", $12+$13}'
	else
		echo "helper 0"
	fi
	# flintwall-logd, when it runs beside the core
	pid=$(cat "$D/logd.pid" 2>/dev/null)
	if [ -n "$pid" ] && [ -r "/proc/$pid/stat" ]; then
		sed 's/^.*) //' "/proc/$pid/stat" | awk '{print "logd", $12+$13}'
	else
		echo "logd 0"
	fi
}

sleep "$1"
snap >/tmp/tp-a
sleep "$2"
snap >/tmp/tp-b
hz=$(getconf CLK_TCK 2>/dev/null || echo 100)
awk -v s="$2" -v hz="$hz" '
	FNR == NR { a[$1] = $2; ai[$1] = $3; as[$1] = $4; next }
	/^cpu/ { t = $2 - a[$1]; if (t <= 0) next; tt += t; ti += $3 - ai[$1]; ts += $4 - as[$1]
		b = 100 * (t - ($3 - ai[$1])) / t; if (b > m) m = b; next }
	$1 == "in" { inp = ($2 - a["in"]) / s }
	$1 == "out" { outp = ($2 - a["out"]) / s }
	$1 == "core" { core = 100 * ($2 - a["core"]) / hz / s }
	$1 == "logd" { logd = 100 * ($2 - a["logd"]) / hz / s }
	$1 == "helper" { helper = 100 * ($2 - a["helper"]) / hz / s }
	END { printf "busy=%.1f softirq=%.1f max1=%.1f in-kpps=%.1f out-kpps=%.1f core=%.1f logd=%.1f helper=%.1f", \
		100 * (tt - ti) / tt, 100 * ts / tt, m, inp / 1000, outp / 1000, core, logd, helper }
' /tmp/tp-a /tmp/tp-b
conntrack -L -f "ipv$FAM" 2>/dev/null | awk -v p="dport=$PORT" '
	index($0, p) {
		n++
		if (index($0, "[OFFLOAD]") || index($0, "[HW_OFFLOAD]")) o++
		src = ""; rdst = ""; k = 0
		for (i = 1; i <= NF; i++) {
			if ($i ~ /^src=/ && src == "") src = substr($i, 5)
			if ($i ~ /^dst=/) { k++; if (k == 2) rdst = substr($i, 5) }
		}
		if (rdst != "" && rdst != src) nat++
	}
	END { printf " ct=%d offload=%d nat=%d\n", n, o, nat }'
