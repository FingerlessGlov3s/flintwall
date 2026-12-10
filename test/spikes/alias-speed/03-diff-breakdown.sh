#!/bin/sh
# Q1: which part of an nft -f difference is slow? Times add-only, delete-only and both, at several
# set sizes and delta sizes, then runs perf on the slow case.
# usage: 03-diff-breakdown.sh
. "$(dirname "$0")/lib.sh"
topology
FW="ip netns exec fwa-fw"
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
F=$OUT/bd
reload() { # n d
	{ echo "flush set inet t big"; echo "add element inet t big {"; elements "$(($1 - $2))" 240; elements "$2" 250; echo "}"; } >"$F.load"
	$FW nft -f "$F.load"
}
echo "# n delta op wall user sys rss status"
for n in 10000 50000 100000; do
	for d in 1 10 100 $((n / 100)); do
		{ echo "delete element inet t big {"; elements "$d" 250; echo "}"; } >"$F.del"
		{ echo "add element inet t big {"; elements "$d" 252; echo "}"; } >"$F.add"
		{ cat "$F.del" "$F.add"; } >"$F.both"
		for op in add del both; do
			for r in 1 2 3; do
				reload "$n" "$((n / 100 > d ? n / 100 : d))"
				tm "$F.t" $FW nft -f "$F.$op" 2>"$F.e"
				echo "$n $d $op $(tail -1 "$F.t") $(head -c 120 "$F.e" | tr '\n' ' ')"
			done
		done
	done
	# What a read costs: list the set, and an unrelated no-op
	for r in 1 2 3; do
		tm "$F.t" $FW nft list set inet t big >/dev/null
		echo "$n - list $(tail -1 "$F.t")"
	done
done
# perf: where nft spends it, at 50,000 with a 1% delete and add
n=50000; d=500
{ echo "delete element inet t big {"; elements "$d" 250; echo "}"; echo "add element inet t big {"; elements "$d" 252; echo "}"; } >"$F.both"
reload "$n" "$d"
perf record -q -g -F 999 -o "$F.perf" $FW nft -f "$F.both" 2>/dev/null
echo "== perf report, by binary and symbol, no call graph"
perf report -q -i "$F.perf" --no-children --sort dso,symbol -g none 2>/dev/null | head -25
echo "== perf report, callers of the top symbol"
perf report -q -i "$F.perf" --no-children --sort symbol -g caller,0.5,callee --max-stack 12 2>/dev/null | head -45
reload "$n" "$d"
echo "== syscalls"
strace -c -o "$F.st" $FW nft -f "$F.both"; head -12 "$F.st"
rm -f "$F".*
