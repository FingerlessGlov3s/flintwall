#!/bin/sh
# The whole router while traffic runs, read from /proc, so nothing on the box is left out of the
# account: every process and thread's CPU, and each CPU's user, system, irq and softirq time.
#   boxview.sh <samples> <seconds>
# Takes <samples> samples, each over <seconds>, and prints for each the busiest tasks (threads, with
# their process) as a share of one CPU, then each CPU's split. Kernel threads (ksoftirqd, kworker)
# are tasks like any other. Runs on the router.
set -u
N=${1:-3}
S=${2:-2}
HZ=$(getconf CLK_TCK 2>/dev/null || echo 100)

tasks() {
	# pid tid comm utime+stime, for every thread of every process
	for t in /proc/[0-9]*/task/[0-9]*; do
		[ -r "$t/stat" ] || continue
		p=${t#/proc/}
		p=${p%%/*}
		sed 's/^\([0-9]*\) (\(.*\)) /\1 \2|/' "$t/stat" 2>/dev/null | awk -v p="$p" -F'|' '{
			split($1, a, " "); n = split($2, f, " "); comm = a[2]; for (i = 3; i <= length(a); i++) comm = comm "_" a[i]
			print p, a[1], comm, f[12] + f[13] }'
	done
}

cpus() { awk '/^cpu[0-9]/ { print $1, $2 + $3, $4, $7, $8, $9, $5 + $6 }' /proc/stat; }

pname() { tr '\0' ' ' <"/proc/$1/cmdline" 2>/dev/null | cut -c1-40; }

i=1
while [ "$i" -le "$N" ]; do
	tasks >/tmp/bv.a
	cpus >/tmp/bv.ca
	sleep "$S"
	tasks >/tmp/bv.b
	cpus >/tmp/bv.cb
	echo "== sample $i of $N, over $S s, $(date -u +%T)"
	echo "-- busiest tasks, % of one CPU (pid tid name process)"
	awk -v hz="$HZ" -v s="$S" 'NR == FNR { a[$2] = $4; next } { d = $4 - a[$2]; if (d > 0) printf "%6.1f %s %s %s\n", 100 * d / hz / s, $1, $2, $3 }' /tmp/bv.a /tmp/bv.b |
		sort -rn | head -15 | while read -r pct pid tid name; do echo "$pct $pid $tid $name [$(pname "$pid")]"; done
	echo "-- by process, % of one CPU"
	awk -v hz="$HZ" -v s="$S" 'NR == FNR { a[$2] = $4; next } { d = $4 - a[$2]; if (d > 0) t[$1] += d } END { for (p in t) printf "%6.1f %s\n", 100 * t[p] / hz / s, p }' /tmp/bv.a /tmp/bv.b |
		sort -rn | head -10 | while read -r pct pid; do echo "$pct $pid $(cat /proc/$pid/comm 2>/dev/null) [$(pname "$pid")]"; done
	echo "-- per CPU, % of that CPU: user sys irq softirq steal idle"
	awk 'NR == FNR { for (k = 2; k <= 7; k++) a[$1, k] = $k; next } {
		t = 0; for (k = 2; k <= 7; k++) { d[k] = $k - a[$1, k]; t += d[k] } if (t == 0) t = 1
		printf "%s %5.1f %5.1f %5.1f %5.1f %5.1f %5.1f\n", $1, 100 * d[2] / t, 100 * d[3] / t, 100 * d[4] / t, 100 * d[5] / t, 100 * d[6] / t, 100 * d[7] / t }' /tmp/bv.ca /tmp/bv.cb
	i=$((i + 1))
done
rm -f /tmp/bv.a /tmp/bv.b /tmp/bv.ca /tmp/bv.cb
