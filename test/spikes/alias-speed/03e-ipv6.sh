#!/bin/sh
# IPv6 counterparts of 03 to 04b: nft's delete cost and failure boundary, what nft sends at the
# boundary, a real list crossing it, and the kernel's handling of element order.
# usage: 03e-ipv6.sh [real-list-name]   (a list in $DATA with more than 1,100 ranges)
. "$(dirname "$0")/lib.sh"
REAL=${1:-}
topology
F=$OUT/six
mkdir -p "$F"
in_fw nft -f - <<'NFT'
table inet t {
	set big { type ipv6_addr; flags interval; }
	chain forward { type filter hook forward priority 0; policy accept;
		ip6 saddr @big drop
	}
}
NFT
GO="$FWX $BIN"
el6() { awk -v n="$1" -v from="${2:-0}" 'BEGIN { for (i = from; i < from + n; i++) printf "2001:db8:%x:%x::/64,\n", int(i / 32768), (i % 32768) * 2 }'; }
loadn() { { echo "flush set inet t big"; echo "add element inet t big {"; el6 "$1"; echo "}"; } >"$F/l"; $FWX nft -f "$F/l"; }

echo "== nft: where the time goes. n in set, d changed, three runs each (wall user sys rss status)"
for n in 10000 50000 100000; do
	d=$((n / 100))
	for op in add del; do
		for r in 1 2 3; do
			loadn "$n"
			if [ "$op" = add ]; then
				{ echo "add element inet t big {"; el6 "$d" "$n"; echo "}"; } >"$F/o"
			else
				{ echo "delete element inet t big {"; el6 "$d"; echo "}"; } >"$F/o"
			fi
			tm "$F/t" $FWX nft -f "$F/o" 2>"$F/e"
			echo "$n $d $op $(tail -1 "$F/t")"
		done
	done
done

echo "== delete boundary: ranges in one delete statement (set of 6,000)"
for d in 1000 1020 1022 1023 1024 1025 1026 1030 1050 1100 2000; do
	loadn 6000
	{ echo "delete element inet t big {"; el6 "$d"; echo "}"; } >"$F/o"
	$FWX nft -f "$F/o" 2>"$F/e"; st=$?
	echo "6 $d status=$st $(sed -n 2p "$F/e" | cut -c1-40)"
done
echo "== what nft sends for 1,100 deletes"
loadn 6000
{ echo "delete element inet t big {"; el6 1100; echo "}"; } >"$F/o"
strace -f -e trace=sendmsg -e write=all -o "$F/st" $FWX nft -f "$F/o" 2>"$F/e"
"$BIN" nlparse "$F/st" | cut -c1-140 | head -12
echo "== 4,500 deletes split into statements of 500, one file, one transaction"
loadn 6000
el6 4500 | awk 'BEGIN { print "delete element inet t big {" } { print; if (NR % 500 == 0 && NR < 4500) print "}\ndelete element inet t big {" } END { print "}" }' >"$F/o"
$FWX nft -f "$F/o" 2>"$F/e"; echo "status=$? $(sed -n 2p "$F/e" | cut -c1-40)"

if [ -n "$REAL" ]; then
	echo "== real list $REAL: 8% changed, so more deletes than the boundary"
	"$BIN" mutate -in "$DATA/$REAL" -out "$F/next" -pct 8
	"$BIN" render -op diff -old "$DATA/$REAL" -new "$F/next" -out "$F/diff.nft"
	for r in 1 2 3; do
		in_fw nft flush set inet t big
		$GO nl -op load -new "$DATA/$REAL" -family 6 >/dev/null
		tm "$F/t" $FWX nft -f "$F/diff.nft" 2>"$F/e"
		echo "nft -f: $(tail -1 "$F/t") $(sed -n 1p "$F/e" | cut -c1-90 | sed 's|.*Error|Error|')"
		$GO nl -op verify -new "$DATA/$REAL" -family 6 2>&1 | cut -c1-120 | sed 's/^/after refusal: /'
		$GO nl -op diff -old "$DATA/$REAL" -new "$F/next" -family 6 | cut -c1-120
		$GO nl -op verify -new "$F/next" -family 6 2>&1 | cut -c1-120
	done
fi

echo "== element order (flush_ms). empty set, then full set"
fl() { awk -F'flush_ms=' '{split($2, a, " "); print a[1]}'; }
for n in 10000 100000; do
	"$BIN" gen -profile sep -family 6 -n "$n" -out "$F/s" >/dev/null
	for o in asc desc rand; do
		for r in 1 2 3; do
			in_fw nft flush set inet t big
			a=$($GO nl -op load -new "$F/s" -order "$o" -family 6 2>&1)
			case "$a" in *flush_ms*) echo "$n empty $o flush_ms=$(echo "$a" | fl)" ;; *) echo "$n empty $o REFUSED: $(echo "$a" | head -1 | cut -c1-70)" ;; esac
		done
	done
done
for n in 10000 30000; do
	"$BIN" gen -profile sep -family 6 -n "$n" -out "$F/s" >/dev/null
	for o in asc desc; do
		for r in 1 2 3; do
			in_fw nft flush set inet t big
			$GO nl -op load -new "$F/s" -family 6 >/dev/null
			a=$($GO nl -op replace -new "$F/s" -order "$o" -family 6 2>&1)
			echo "$n full $o flush_ms=$(echo "$a" | fl)"
		done
	done
done
rm -rf "$F"
