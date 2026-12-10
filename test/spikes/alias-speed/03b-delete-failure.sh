#!/bin/sh
# Q1: the "No such file or directory" on a delete at 200,000. Is the element really missing from the
# kernel, does the kernel refuse it from anything but nft, and is it the generator?
# usage: 03b-delete-failure.sh [count] [delta] [from]
. "$(dirname "$0")/lib.sh"
N=${1:-200000}; D=${2:-2000}; FROM=${3:-240}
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
rules_plain() {
	in_fw nft -f - <<'NFT'
flush ruleset
table inet t {
	set big { type ipv4_addr; flags interval; }
	chain forward { type filter hook forward priority 0; policy accept;
		ip saddr @big drop
	}
}
NFT
}
F=$OUT/fail
{ echo "flush set inet t big"; echo "add element inet t big {"; echo "10.1.0.128/25,"; elements "$((N - D))" "$FROM"; elements "$D" 250; echo "}"; } >"$F.load"
{ echo "10.1.0.128/25"; elements "$((N - D))" "$FROM" | tr -d ,; elements "$D" 250 | tr -d ,; } >"$F.list"
{ echo "delete element inet t big {"; elements "$D" 250; echo "}"; } >"$F.del"
{ echo "add element inet t big {"; elements "$D" 252; echo "}"; } >"$F.add"
# The generator on its own: any duplicates, and any overlap between the three blocks?
echo "== generator check"
awk 'NR>0' "$F.list" | sort | uniq -d | wc -l | sed 's/^/duplicates in the loaded list: /'
{ elements "$D" 250; elements "$D" 252; elements "$((N - D))" "$FROM"; } | sort | uniq -d | wc -l | sed 's/^/duplicates across all three blocks: /'
elements "$((N - D))" "$FROM" | tail -1 | sed 's/^/last entry of the main block: /'
elements "$D" 250 | tail -1 | sed 's/^/last entry of the delete block: /'
elements "$D" 252 | tail -1 | sed 's/^/last entry of the add block: /'

rules_plain
$FWX nft -f "$F.load" || echo "load failed"
echo "== is everything in the kernel after the load?"
$FWX "$BIN" nl -op verify -new "$F.list" 2>&1 | cut -c1-200

echo "== delete only, nft -f, full error text"
tm "$F.t" $FWX nft -f "$F.del" 2>"$F.e"
echo "time: $(cat "$F.t" | tail -1)"; echo "error lines: $(grep -c Error "$F.e")"; grep -A1 Error "$F.e" | head -12 | cut -c1-120

echo "== after that failed transaction, is the set unchanged?"
$FWX "$BIN" nl -op verify -new "$F.list" 2>&1 | cut -c1-200

echo "== the same delete and add through netlink from Go, same set"
{ elements "$D" 250 | tr -d ,; } >"$F.d"
{ elements "$D" 252 | tr -d ,; } >"$F.a"
{ echo "10.1.0.128/25"; elements "$((N - D))" "$FROM" | tr -d ,; elements "$D" 252 | tr -d ,; } >"$F.next"
$FWX "$BIN" nl -op diff -old "$F.list" -new "$F.next" 2>&1 | cut -c1-220
$FWX "$BIN" nl -op verify -new "$F.next" 2>&1 | cut -c1-200

# Packed into a smaller kernel element size, or with the delete only on the failing one?
rules_plain
$FWX nft -f "$F.load"
FAILING=$(grep -A1 Error "$F.e" | sed -n 2p | tr -d ', ')
if [ -n "$FAILING" ]; then
	echo "== the first failing element alone, nft: $FAILING"
	tm "$F.t" $FWX nft delete element inet t big "{ $FAILING }" 2>"$F.e2"
	echo "time: $(tail -1 "$F.t") err: $(head -c 200 "$F.e2" | tr '\n' ' ')"
	$FWX nft list set inet t big | grep -c "$FAILING" | sed 's/^/still listed: /'
	{ echo "delete element inet t big {"; elements 1700 250; echo "}"; } >"$F.d1700"
	rules_plain
	$FWX nft -f "$F.load"
	echo "== the first 1,700 deletes, nft"
	tm "$F.t" $FWX nft -f "$F.d1700" 2>"$F.e3"
	echo "time: $(tail -1 "$F.t") errors: $(grep -c Error "$F.e3")"; grep -A1 Error "$F.e3" | head -6 | cut -c1-120
fi

rm -f "$F".*
