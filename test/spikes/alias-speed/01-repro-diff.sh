#!/bin/sh
# Q1: why is a 1% difference through nft -f so slow, and what was the error at 200,000?
# Uses 06's generator with its start octets moved into 240.0.0.0/4, which is nobody's.
# usage: 01-repro-diff.sh "<counts>" <repeats>
. "$(dirname "$0")/lib.sh"
COUNTS=${1:-"10000 50000 100000"}
REPS=${2:-3}
topology
elements() {
	awk -v n="$1" -v start="$2" 'BEGIN {
		a = start; b = 0; c = 0;
		for (i = 0; i < n; i++) {
			printf "%d.%d.%d.0/24,\n", a, b, c;
			c += 2; if (c > 254) { c = 0; b++; if (b > 255) { b = 0; a++ } }
		}
	}'
}
in_fw nft -f - <<'NFT'
table inet t {
	set big { type ipv4_addr; flags interval; }
	chain forward { type filter hook forward priority 0; policy accept;
		ip saddr @big drop
	}
}
NFT
F=$OUT/repro
echo "# count rep load(wall user sys rss status) diff(wall user sys rss status) stderr"
for n in $COUNTS; do
	d=$((n / 100))
	{ echo "flush set inet t big"; echo "add element inet t big {"; echo "10.1.0.128/25,"; elements "$((n - d))" 240; elements "$d" 250; echo "}"; } >"$F.load"
	{ echo "delete element inet t big {"; elements "$d" 250; echo "}"; echo "add element inet t big {"; elements "$d" 252; echo "}"; } >"$F.diff"
	r=0
	while [ "$r" -lt "$REPS" ]; do
		r=$((r + 1))
		tm "$F.t1" ip netns exec fwa-fw nft -f "$F.load" 2>"$F.e1"
		tm "$F.t2" ip netns exec fwa-fw nft -f "$F.diff" 2>"$F.e2"
		echo "$n $r load: $(tail -1 "$F.t1") diff: $(tail -1 "$F.t2") err: $(head -c 300 "$F.e2" | tr '\n' ' ' | cut -c1-200)"
	done
done
rm -f "$F".*
