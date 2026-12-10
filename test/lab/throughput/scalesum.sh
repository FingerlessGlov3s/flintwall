#!/bin/sh
# The scaling runs in short: one line per label, case and family from $OUT/connrate.tsv and the small
# packet rows of $OUT/results.tsv. Runs anywhere with awk.
#   scalesum.sh <out dir> [case pattern]
# ceiling     the highest rate whose connections were at least 99.5% answered (">" when every rate was)
# us/conn     the router's CPU per new connection at 25,000 a second, which every case answers in full:
#             busy share x 4 CPUs over the rate, in microseconds of CPU
# p50, p99    setup time at 2,000 a second (one SYN at a time; 25,000 if that rate did not run), and
#             p50b at 25,000 (in bursts of 64), and p99 at 150,000, in microseconds
# helper, logd the connection log's helper and logd at 100,000 a second (75,000 if that ran), % of one CPU
# small       one-way UDP through the case's rules, kpps the server received (mean of the runs)
set -u
D=$1
printf "%-8s %-40s %-3s %9s %8s %6s %6s %6s %8s %8s %7s %6s %6s\n" label case fam ceiling us/conn p50 p99 p50b p99@150k ans@200k helper logd small
pat=${2:-.}
awk -F'\t' -v pat="$pat" '
FNR == 1 { file++; next }
file == 1 && $2 ~ pat {
	k = $1 "\t" $2 "\tv" $3; keys[k] = 1; r = $4 + 0
	if ($7 + 0 >= 99.5 && r > ceil[k]) ceil[k] = r
	if ($7 + 0 < 99.5 && (!(k in fail) || r < fail[k])) fail[k] = r
	if (r == 25000) us[k] = $15 * 4 * 10000 / r
	if (r == 100000 || (r == 75000 && !(k in helper))) { helper[k] = $19; logd[k] = $20 }
	if (r == 2000 || (r == 25000 && !(k in p50))) { p50[k] = $8; p99lo[k] = $10 }
	if (r == 25000) p50b[k] = $8
	if (r == 150000) p99hi[k] = $10
	if (r == 200000) ans200[k] = $7
	next
}
file == 2 && $16 == "pktgen" && $2 ~ ("small-" pat) {
	c = $2; sub(/^small-/, "", c); k = $1 "\t" c "\tv" $3
	split($5, a, "="); sk[k] += a[2]; sn[k]++
}
END {
	for (k in keys) {
		split(k, f, "\t")
		c = (k in fail) ? ceil[k] : ">" ceil[k]
		printf "%-8s %-40s %-3s %9s %8.1f %6s %6s %6s %8s %8s %7s %6s %6s\n", f[1], f[2], f[3], c, us[k], p50[k], p99lo[k], p50b[k], p99hi[k], ans200[k], helper[k], logd[k], (k in sn) ? int(sk[k] / sn[k]) : "-"
	}
}' "$D/connrate.tsv" "$D/results.tsv" | sort -k1,1 -k2,2 -k3,3
