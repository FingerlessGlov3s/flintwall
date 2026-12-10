#!/bin/sh
# What do large aliases cost on the minimum hardware, and how should they be updated?
#   diff:    delete 1% and add 1% in one transaction
#   replace: flush the set and load it all again, in one transaction
# Traffic runs throughout: a source inside the set must never get through, and a source outside
# it must never be blocked, which shows whether an update is really atomic.
#
# The data is synthetic: separated /24s, so nothing merges. Real country lists merge neighbouring
# prefixes, so treat this as a worst case for a given count. Run as root. See README.md.
. "$(dirname "$0")/lib.sh"
umask 077

for ns in fwt-fw fwt-client fwt-net; do newns "$ns"; done
in_fw sysctl -qw net.ipv4.ip_forward=1
link fwt-fw lan0 10.1.0.1/24 fwt-client c0 10.1.0.2/24
link fwt-fw wan0 10.2.0.1/24 fwt-net n0 10.2.0.2/24
ip -n fwt-client addr add 10.1.0.200/24 dev c0
ip -n fwt-client route add default via 10.1.0.1
ip -n fwt-net route add 10.1.0.0/24 via 10.2.0.1

# N separated /24s, from first octet $2, comma separated
elements() {
	awk -v n="$1" -v start="$2" 'BEGIN {
		a = start; b = 0; c = 0;
		for (i = 0; i < n; i++) {
			printf "%d.%d.%d.0/24,\n", a, b, c;
			c += 2; if (c > 254) { c = 0; b++; if (b > 255) { b = 0; a++ } }
		}
	}'
}
mem_kb() { awk '/^Slab:/ {s=$2} /^VmallocUsed:/ {v=$2} /^Percpu:/ {p=$2} END {print s+v+p}' /proc/meminfo; }
ms() { date +%s%3N; }

load_rules <<'NFT'
flush ruleset
table inet t {
	set big { type ipv4_addr; flags interval; }
	counter hit { }
	chain forward { type filter hook forward priority 0; policy accept;
		ip saddr @big counter name hit drop
	}
}
NFT

F=/tmp/fwt-set.$$
# The whole set, in one transaction. 10.1.0.128/25 holds the test source that must stay blocked.
whole() { # count start-octet
	echo "flush set inet t big"
	echo "add element inet t big {"; echo "10.1.0.128/25,"; elements "$1" "$2"; echo "}"
}

printf '%-9s %-9s %-9s %-11s %-11s %-13s %-10s %s\n' COUNT LOAD_MS KB_USED BYTES_EACH REPLACE_MS PASS_LOSS BLOCKED_OK DIFF_MS
for n in 1000 10000 50000 100000 200000 400000; do
	in_fw nft flush set inet t big; sleep 1
	before=$(mem_kb)
	whole "$n" 11 >"$F"
	t0=$(ms); in_fw nft -f "$F" || { fail "load of $n failed"; break; }; t1=$(ms)
	sleep 1
	used=$(( $(mem_kb) - before ))

	# Replace everything, moving 1% of the entries, as a database update would
	d=$((n / 100)); [ "$d" -lt 1 ] && d=1
	{ echo "flush set inet t big"; echo "add element inet t big {"; echo "10.1.0.128/25,"; elements "$((n - d))" 11; elements "$d" 120; echo "}"; } >"$F"

	# Traffic through the whole replacement
	ip netns exec fwt-client ping -i 0.02 -w 12 -q 10.2.0.2 >"$F.pass" 2>&1 &
	PP=$!
	ip netns exec fwt-client ping -I 10.1.0.200 -i 0.02 -w 12 -q 10.2.0.2 >"$F.block" 2>&1 &
	PB=$!
	sleep 0.5
	t2=$(ms); in_fw nft -f "$F" || fail "replace of $n failed"; t3=$(ms)
	wait "$PP" "$PB"
	pl=$(awk -F', ' '/packet loss/ {print $3}' "$F.pass" | cut -d' ' -f1)
	got=$(awk -F', ' '/packets transmitted/ {print $2}' "$F.block" | cut -d' ' -f1)
	[ "${got:-1}" = "0" ] && ok=yes || ok="no($got)"

	# Diff, only at sizes where it finishes in reasonable time
	dm=skipped
	if [ "$n" -le 10000 ]; then
		{ echo "delete element inet t big {"; elements "$d" 120; echo "}"; echo "add element inet t big {"; elements "$d" 130; echo "}"; } >"$F.d"
		t4=$(ms); in_fw nft -f "$F.d" && dm=$(( $(ms) - t4 )) || dm=failed
	fi
	printf '%-9s %-9s %-9s %-11s %-11s %-13s %-10s %s\n' "$n" "$((t1 - t0))" "$used" "$((used * 1024 / n))" "$((t3 - t2))" "$pl" "$ok" "$dm"
	[ "$ok" = "yes" ] && [ "$pl" = "0%" ] || FAILED=1
done
rm -f "$F" "$F".*

# Positive control: the blocked source really was hitting the set
h=$(packets hit)
[ "${h:-0}" -gt 0 ] && pass "the set matched $h packets, so 'blocked' was the set doing it" || fail "the set never matched"
results
